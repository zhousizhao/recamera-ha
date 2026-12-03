"""Custom-only discovery recovery and live multi-interface mDNS resolver."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from ipaddress import ip_address
import logging
import re
import select
import socket
import time
from typing import Any

import ifaddr
from zeroconf import (
    DNSAddress,
    DNSIncoming,
    DNSOutgoing,
    DNSPointer,
    DNSQuestion,
    DNSService,
    DNSText,
    IPVersion,
    ServiceStateChange,
)
from zeroconf._exceptions import NotRunningException
from zeroconf.asyncio import (
    AsyncServiceBrowser,
    AsyncServiceInfo,
    AsyncZeroconf,
)
from zeroconf.const import (
    _CLASS_IN,
    _FLAGS_QR_QUERY,
    _TYPE_A,
    _TYPE_PTR,
    _TYPE_SRV,
    _TYPE_TXT,
)

from homeassistant.components import network
from homeassistant.components import zeroconf as ha_zeroconf
from homeassistant.const import (
    CONF_HOST,
    CONF_PASSWORD,
    CONF_USERNAME,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import discovery_flow
from homeassistant.helpers.discovery_flow import DiscoveryKey
from homeassistant.helpers.service_info.zeroconf import ZeroconfServiceInfo
from recamera_protocol import (
    RecameraError,
    async_probe_device,
    normalize_mac_address,
    normalize_serial_number,
)

from .const import (
    CONF_DEVICE_ID,
    CONF_DISCOVERY_ID,
    CONF_MAC_ADDRESS,
    CONF_MODEL,
    CONF_SERIAL_NUMBER,
    DOMAIN,
    SERVICE_TYPE,
)
from .identity import device_title

_LOGGER = logging.getLogger(__name__)
_DATA_KEY = "discovery_watchdog"
_REFRESH_SECONDS = 2.0
_RESOLVE_TIMEOUT_SECONDS = 3.0
_MDNS_QUERY_TIMEOUT_SECONDS = 0.35
_MDNS_MULTICAST_GROUP = "224.0.0.251"
_MDNS_PORT = 5353
_ZEROCONF_DOMAIN = "zeroconf"
_IGNORED_ADAPTER_PREFIXES = (
    "lo",
    "docker",
    "hassio",
    "br-",
    "veth",
    "virbr",
    "tailscale",
    "zt",
    "tun",
    "tap",
    "wg",
    "meta",
)
_KNOWN_MDNS_HOSTS: set[str] = set()
_LAST_SERVICE_PROPERTIES: dict[str, dict[str, str]] = {}


@dataclass(slots=True)
class MdnsServiceRecord:
    """Resolved mDNS service record from a live interface query."""

    service_type: str
    service_name: str
    server: str
    port: int
    properties: dict[str, str]
    addresses: list[str]


def _decode_txt_bytes(raw: bytes) -> dict[str, str]:
    """Decode RFC 6763 DNS TXT wire bytes into string key/value pairs."""
    properties: dict[str, str] = {}
    index = 0
    length = len(raw)
    while index < length:
        size = raw[index]
        index += 1
        if size <= 0 or index + size > length:
            break
        chunk = raw[index : index + size]
        index += size
        if b"=" in chunk:
            key, value = chunk.split(b"=", 1)
            properties[key.decode("utf-8", errors="replace").strip()] = (
                value.decode("utf-8", errors="replace").strip()
            )
    return properties


def _fallback_properties_from_service_name(
    service_name: str,
    service_type: str = SERVICE_TYPE,
) -> dict[str, str]:
    """Synthesize fallback TXT properties from a reCamera service name."""
    cached = _LAST_SERVICE_PROPERTIES.get(service_name)
    if cached:
        return dict(cached)
    suffix = f".{service_type}"
    display_name = service_name.removesuffix(suffix)
    props: dict[str, str] = {
        "api": "1",
        "model": "reCamera-Pro",
        "display_name": display_name,
    }
    match = re.search(r"\(([^()]+)\)\s*$", display_name)
    if match:
        token = match.group(1).strip()
        mac = normalize_mac_address(token)
        if mac:
            props["mac"] = mac
            props["id"] = mac.replace(":", "").upper()
            props["identity_source"] = "mac"
        else:
            serial = normalize_serial_number(token)
            if serial:
                props["serial"] = serial
                props["id"] = serial
                props["identity_source"] = "serial"
    return props


def _collect_ipv4_interfaces_sync(
    enabled_ips: set[str],
) -> tuple[list[str], dict[str, tuple[int, int, str]]]:
    """Return active IPv4 source IPs and subnet metadata for sorting."""
    source_ips: list[str] = []
    subnets: dict[str, tuple[int, int, str]] = {}
    try:
        adapters = ifaddr.get_adapters()
    except Exception:
        adapters = []
    for adapter in adapters:
        name = str(getattr(adapter, "name", "") or "")
        lower_name = name.lower()
        for ip_info in getattr(adapter, "ips", ()):
            if not getattr(ip_info, "is_IPv4", False):
                continue
            ip_str = str(ip_info.ip)
            try:
                addr = ip_address(ip_str)
            except ValueError:
                continue
            if (
                addr.version != 4
                or addr.is_loopback
                or addr.is_link_local
                or addr.is_unspecified
            ):
                continue
            if (
                ip_str not in enabled_ips
                and lower_name.startswith(_IGNORED_ADAPTER_PREFIXES)
            ):
                continue
            if ip_str not in source_ips:
                source_ips.append(ip_str)
            prefix = int(getattr(ip_info, "network_prefix", 24) or 24)
            mask = (
                (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
                if 0 < prefix <= 32
                else 0xFFFFFF00
            )
            net_int = int(addr) & mask
            subnets[ip_str] = (net_int, mask, lower_name)
    for ip_str in sorted(enabled_ips):
        if ip_str not in source_ips:
            source_ips.append(ip_str)
    return source_ips, subnets


def _address_sort_key(
    addr_str: str,
    subnets: dict[str, tuple[int, int, str]],
) -> tuple[int, str]:
    """Order wired/USB NCM interfaces before wireless interfaces."""
    try:
        addr_int = int(ip_address(addr_str))
    except ValueError:
        return (2, addr_str)
    for net_int, mask, adapter_name in subnets.values():
        if (addr_int & mask) == net_int:
            is_wireless = (
                1
                if adapter_name.startswith(("wl", "wlan", "wifi"))
                else 0
            )
            return (is_wireless, addr_str)
    return (1, addr_str)


def _ip_in_active_subnets(
    addr_str: str,
    subnets: dict[str, tuple[int, int, str]],
) -> bool:
    """Return whether addr_str belongs to any active host IPv4 subnet."""
    if not subnets:
        return True
    try:
        addr_int = int(ip_address(addr_str))
    except ValueError:
        return False
    return any(
        (addr_int & mask) == net_int
        for net_int, mask, _ in subnets.values()
    )


def _arp_neighbor_ips(
    subnets: dict[str, tuple[int, int, str]],
) -> set[str]:
    """Return reachable IPv4 neighbor IPs from /proc/net/arp in active subnets."""
    neighbors: set[str] = set()
    try:
        with open("/proc/net/arp", encoding="utf-8") as arp_file:
            lines = arp_file.readlines()[1:]
    except OSError:
        return neighbors
    for line in lines:
        parts = line.split()
        if len(parts) < 6:
            continue
        ip_str, _hw_type, flags, hw_addr, _mask, _device = parts[:6]
        if flags == "0x0" or hw_addr == "00:00:00:00:00:00":
            continue
        if _ip_in_active_subnets(ip_str, subnets):
            neighbors.add(ip_str)
    return neighbors


def query_mdns_services_sync(
    enabled_ips: set[str],
    service_type: str = SERVICE_TYPE,
    target_service_name: str | None = None,
    timeout: float = _MDNS_QUERY_TIMEOUT_SECONDS,
    candidate_hosts: set[str] | None = None,
) -> list[MdnsServiceRecord]:
    """Query mDNS directly across all active IPv4 interfaces."""
    source_ips, subnets = _collect_ipv4_interfaces_sync(enabled_ips)
    if not source_ips:
        return []

    mcast_sock = socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP
    )
    ucast_sock = socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP
    )
    try:
        mcast_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                mcast_sock.setsockopt(
                    socket.SOL_SOCKET, socket.SO_REUSEPORT, 1
                )
            except OSError:
                pass
        try:
            mcast_sock.bind(("0.0.0.0", _MDNS_PORT))
        except OSError:
            mcast_sock.bind(("0.0.0.0", 0))
        ucast_sock.bind(("0.0.0.0", 0))

        active_source_ips: list[str] = []
        for ip_str in source_ips:
            try:
                mreq = socket.inet_aton(_MDNS_MULTICAST_GROUP) + (
                    socket.inet_aton(ip_str)
                )
                mcast_sock.setsockopt(
                    socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq
                )
                active_source_ips.append(ip_str)
            except OSError:
                active_source_ips.append(ip_str)

        unicast_targets = (
            set(candidate_hosts or set()) | set(_KNOWN_MDNS_HOSTS)
        ) - set(source_ips)
        unicast_targets = {
            target
            for target in unicast_targets
            if _ip_in_active_subnets(target, subnets)
        }

        def _send_queries(extra_names: set[str], extra_servers: set[str]) -> None:
            outgoing = DNSOutgoing(_FLAGS_QR_QUERY)
            outgoing.add_question(
                DNSQuestion(
                    service_type,
                    _TYPE_PTR,
                    _CLASS_IN,
                )
            )
            names = set(extra_names)
            if target_service_name:
                names.add(target_service_name)
            for name in sorted(names):
                outgoing.add_question(
                    DNSQuestion(
                        name,
                        _TYPE_SRV,
                        _CLASS_IN,
                    )
                )
                outgoing.add_question(
                    DNSQuestion(
                        name,
                        _TYPE_TXT,
                        _CLASS_IN,
                    )
                )
            servers = {"reCamera-Pro.local."} | set(extra_servers)
            for srv in sorted(servers):
                outgoing.add_question(
                    DNSQuestion(
                        srv,
                        _TYPE_A,
                        _CLASS_IN,
                    )
                )
            packets = outgoing.packets()
            if not packets:
                return
            for ip_str in active_source_ips:
                try:
                    mcast_sock.setsockopt(
                        socket.IPPROTO_IP,
                        socket.IP_MULTICAST_IF,
                        socket.inet_aton(ip_str),
                    )
                    for packet in packets:
                        mcast_sock.sendto(
                            packet, (_MDNS_MULTICAST_GROUP, _MDNS_PORT)
                        )
                except OSError:
                    continue
            for target_ip in sorted(unicast_targets):
                try:
                    for packet in packets:
                        ucast_sock.sendto(
                            packet, (target_ip, _MDNS_PORT)
                        )
                except OSError:
                    continue

        services: dict[str, dict[str, Any]] = {}
        host_ips: dict[str, set[str]] = {}
        goodbye_host_ips: dict[str, set[str]] = {}

        def _ensure_service(name: str) -> dict[str, Any]:
            return services.setdefault(
                name,
                {
                    "server": "",
                    "port": 80,
                    "properties": {},
                    "sender_ips": set(),
                    "goodbye_ips": set(),
                },
            )

        _send_queries(set(), set())
        start = time.monotonic()
        resend_at = start + (timeout * 0.4)
        deadline = start + timeout
        resent = False
        service_suffix = f".{service_type.lower()}"

        while True:
            now = time.monotonic()
            if not resent and now >= resend_at:
                resent = True
                known_servers = {
                    info["server"]
                    for info in services.values()
                    if info.get("server")
                }
                _send_queries(set(services.keys()), known_servers)
            remaining = deadline - now
            if remaining <= 0:
                break
            wait = (
                min(remaining, max(0.05, resend_at - now))
                if not resent
                else remaining
            )
            try:
                readable, _, _ = select.select(
                    [mcast_sock, ucast_sock], [], [], wait
                )
            except OSError:
                break
            if not readable:
                continue

            for ready_sock in readable:
                try:
                    data, addr = ready_sock.recvfrom(9000)
                except OSError:
                    continue

                sender_ip = str(addr[0])
                try:
                    parsed_sender = ip_address(sender_ip)
                except ValueError:
                    continue
                if (
                    parsed_sender.version != 4
                    or parsed_sender.is_loopback
                    or parsed_sender.is_link_local
                    or parsed_sender.is_unspecified
                ):
                    continue
                if not _ip_in_active_subnets(sender_ip, subnets):
                    continue

                try:
                    incoming = DNSIncoming(data)
                except Exception:
                    continue

                for answer in incoming.answers():
                    if (
                        isinstance(answer, DNSPointer)
                        and answer.name.lower() == service_type.lower()
                    ):
                        svc = _ensure_service(answer.alias)
                        if answer.ttl > 0:
                            svc["sender_ips"].add(sender_ip)
                            svc["goodbye_ips"].discard(sender_ip)
                            _KNOWN_MDNS_HOSTS.add(sender_ip)
                        else:
                            svc["goodbye_ips"].add(sender_ip)
                    elif (
                        isinstance(answer, DNSService)
                        and answer.name.lower().endswith(service_suffix)
                    ):
                        svc = _ensure_service(answer.name)
                        if answer.ttl > 0:
                            svc["server"] = str(answer.server or "")
                            svc["port"] = int(answer.port or 80)
                            svc["sender_ips"].add(sender_ip)
                            svc["goodbye_ips"].discard(sender_ip)
                            _KNOWN_MDNS_HOSTS.add(sender_ip)
                        else:
                            svc["goodbye_ips"].add(sender_ip)
                    elif (
                        isinstance(answer, DNSText)
                        and answer.name.lower().endswith(service_suffix)
                    ):
                        svc = _ensure_service(answer.name)
                        if answer.ttl > 0:
                            decoded = _decode_txt_bytes(answer.text)
                            svc["properties"].update(decoded)
                            if decoded:
                                _LAST_SERVICE_PROPERTIES[
                                    answer.name
                                ] = dict(svc["properties"])
                            svc["sender_ips"].add(sender_ip)
                            svc["goodbye_ips"].discard(sender_ip)
                            _KNOWN_MDNS_HOSTS.add(sender_ip)
                    elif isinstance(answer, DNSAddress):
                        try:
                            rec_ip = ip_address(answer.address)
                        except ValueError:
                            continue
                        if (
                            rec_ip.version != 4
                            or rec_ip.is_loopback
                            or rec_ip.is_link_local
                            or rec_ip.is_unspecified
                        ):
                            continue
                        rec_ip_str = str(rec_ip)
                        if rec_ip_str != sender_ip:
                            continue
                        host_key = answer.name.lower()
                        if answer.ttl > 0:
                            host_ips.setdefault(host_key, set()).add(
                                rec_ip_str
                            )
                            goodbye_host_ips.setdefault(
                                host_key, set()
                            ).discard(rec_ip_str)
                        else:
                            goodbye_host_ips.setdefault(
                                host_key, set()
                            ).add(rec_ip_str)

        results: list[MdnsServiceRecord] = []
        for svc_name, info in services.items():
            if (
                target_service_name is not None
                and svc_name != target_service_name
            ):
                continue
            server = str(info.get("server") or "reCamera-Pro.local.")
            server_key = server.lower()
            candidates = (
                set(info["sender_ips"])
                | set(host_ips.get(server_key, set()))
            ) - set(info["goodbye_ips"]) - set(
                goodbye_host_ips.get(server_key, set())
            )
            ordered = sorted(
                candidates,
                key=lambda ip_str: _address_sort_key(ip_str, subnets),
            )
            if not ordered:
                continue
            props = dict(info.get("properties") or {})
            if not props:
                props = _fallback_properties_from_service_name(
                    svc_name, service_type
                )
            else:
                _LAST_SERVICE_PROPERTIES[svc_name] = dict(props)
            results.append(
                MdnsServiceRecord(
                    service_type=service_type,
                    service_name=svc_name,
                    server=server,
                    port=int(info.get("port") or 80),
                    properties=props,
                    addresses=ordered,
                )
            )
        return results
    finally:
        mcast_sock.close()
        ucast_sock.close()


async def async_query_mdns_services(
    hass: HomeAssistant,
    service_type: str = SERVICE_TYPE,
    target_service_name: str | None = None,
    timeout: float = _MDNS_QUERY_TIMEOUT_SECONDS,
    candidate_hosts: set[str] | list[str] | None = None,
) -> list[MdnsServiceRecord]:
    """Run a live mDNS query across all active IPv4 interfaces."""
    enabled_ips: set[str] = set()
    try:
        enabled_ips = {
            str(address)
            for address in await network.async_get_enabled_source_ips(
                hass
            )
            if address.version == 4 and not address.is_loopback
        }
    except Exception:
        pass
    extra_candidates = {
        str(host).strip()
        for host in (candidate_hosts or ())
        if str(host).strip()
    }
    try:
        shared = await ha_zeroconf.async_get_async_instance(hass)
        if not shared.zeroconf.done:
            for record in shared.zeroconf.cache.async_all_by_details(
                "recamera-pro.local.", _TYPE_A, _CLASS_IN
            ):
                addr = getattr(record, "address", None)
                if addr:
                    extra_candidates.add(str(ip_address(addr)))
    except Exception:
        pass
    executor = getattr(hass, "async_add_executor_job", None)
    if executor is not None:
        return await executor(
            query_mdns_services_sync,
            enabled_ips,
            service_type,
            target_service_name,
            timeout,
            extra_candidates,
        )
    return query_mdns_services_sync(
        enabled_ips,
        service_type,
        target_service_name,
        timeout,
        extra_candidates,
    )


async def async_start_discovery_watchdog(
    hass: HomeAssistant,
) -> RecameraDiscoveryWatchdog:
    """Start one recovery browser for the lifetime of Home Assistant."""
    data = hass.data.setdefault(DOMAIN, {})
    watchdog = data.get(_DATA_KEY)
    if watchdog is None:
        watchdog = RecameraDiscoveryWatchdog(hass)
        data[_DATA_KEY] = watchdog
        await watchdog.async_start()
    return watchdog


async def async_stop_discovery_watchdog(hass: HomeAssistant) -> None:
    """Stop the recovery browser."""
    data = hass.data.get(DOMAIN, {})
    watchdog = data.pop(_DATA_KEY, None)
    if watchdog is not None:
        await watchdog.async_stop()


async def async_recover_removed_device(
    hass: HomeAssistant,
    entry_id: str,
    data: dict[str, Any],
    title: str,
) -> None:
    """Verify a removed device and seed its discovery flow."""
    host = str(data.get(CONF_HOST) or "").strip()
    if not host:
        return
    try:
        async with asyncio.timeout(10):
            probe = await async_probe_device(
                host,
                str(data.get(CONF_USERNAME) or "admin"),
                str(data.get(CONF_PASSWORD) or ""),
            )
    except (RecameraError, OSError, TimeoutError):
        return
    except Exception:
        _LOGGER.debug(
            "Unexpected reCamera removal probe error",
            exc_info=True,
        )
        return

    stored_mac = normalize_mac_address(
        data.get(CONF_MAC_ADDRESS)
    )
    detected_mac = normalize_mac_address(probe.info.mac_address)
    if stored_mac and detected_mac and stored_mac != detected_mac:
        return
    stored_serial = normalize_serial_number(
        data.get(CONF_SERIAL_NUMBER)
    )
    detected_serial = normalize_serial_number(probe.info.serial_number)
    if (
        stored_serial
        and detected_serial
        and stored_serial != detected_serial
    ):
        return
    if not stored_mac and not stored_serial and not detected_mac:
        return

    properties = {
        "api": "1",
        "model": str(
            probe.info.base_plate_model
            or data.get(CONF_MODEL)
            or "reCamera-Pro"
        ),
        "mac": detected_mac or stored_mac or "",
        "id": str(data.get(CONF_DISCOVERY_ID) or ""),
        "display_name": device_title(
            detected_serial or stored_serial,
            detected_mac or stored_mac,
            fallback=title,
        ),
        "identity_source": (
            "serial"
            if detected_serial or stored_serial
            else "mac"
        ),
    }
    if not properties["id"] and properties["mac"]:
        properties["id"] = properties["mac"].replace(":", "").upper()
    if detected_serial or stored_serial:
        properties["serial"] = detected_serial or stored_serial or ""
    if _configured_entry_exists(hass, properties):
        return
    if _discovery_flow_pending(hass):
        return
    try:
        address = ip_address(host)
    except ValueError:
        return
    discovery_info = ZeroconfServiceInfo(
        ip_address=address,
        ip_addresses=[address],
        port=80,
        hostname="reCamera-Pro.local.",
        type=SERVICE_TYPE,
        name=f"{properties['display_name']}.{SERVICE_TYPE}",
        properties=properties,
    )
    _LOGGER.info(
        "Recovered removed reCamera discovery entry %s",
        entry_id,
    )
    discovery_flow.async_create_flow(
        hass,
        DOMAIN,
        context={"source": _ZEROCONF_DOMAIN},
        data=discovery_info,
        discovery_key=DiscoveryKey(
            domain=_ZEROCONF_DOMAIN,
            key=(SERVICE_TYPE, discovery_info.name),
            version=1,
        ),
    )


class RecameraDiscoveryWatchdog:
    """Keep reCamera discovery working across interface hotplug and Zeroconf stops."""

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialize the watchdog."""
        self.hass = hass
        self._task: asyncio.Task[None] | None = None
        self._stop = asyncio.Event()
        self._resolver: AsyncZeroconf | None = None
        self._browser: AsyncServiceBrowser | None = None
        self._resolver_ips: set[str] = set()
        self._last_source_ips: set[str] | None = None
        self._known_services: set[str] = set()

    async def async_start(self) -> None:
        """Start the recovery loop."""
        if self._task is not None:
            return
        self._stop.clear()
        self._task = self.hass.async_create_background_task(
            self._async_run(),
            name=f"{DOMAIN} discovery watchdog",
        )

    async def async_stop(self) -> None:
        """Stop the recovery loop and close its resolver."""
        self._stop.set()
        task = self._task
        self._task = None
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        await self._async_close_resolver()

    def _all_entries_online(self) -> bool:
        """Return whether configured entries exist and are all online."""
        entries = [
            entry
            for entry in self.hass.config_entries.async_entries(DOMAIN)
            if not getattr(entry, "disabled_by", None)
        ]
        if not entries:
            return False
        for entry in entries:
            coordinator = getattr(entry, "runtime_data", None)
            if coordinator is None or not getattr(
                coordinator, "last_update_success", False
            ):
                return False
        return True

    async def _async_run(self) -> None:
        """Poll live mDNS across interfaces when needed."""
        idle_ticks = 0
        while not self._stop.is_set():
            try:
                if (
                    getattr(self.hass, "is_running", True)
                    and not self._discovery_flow_pending()
                ):
                    enabled_ips = await self._async_source_ips()
                    executor = getattr(
                        self.hass, "async_add_executor_job", None
                    )
                    if executor is not None:
                        source_list, _ = await executor(
                            _collect_ipv4_interfaces_sync,
                            enabled_ips,
                        )
                    else:
                        source_list, _ = _collect_ipv4_interfaces_sync(
                            enabled_ips
                        )
                    live_ips = set(source_list)
                    ips_changed = (
                        self._last_source_ips is None
                        or live_ips != self._last_source_ips
                    )
                    self._last_source_ips = live_ips
                    all_online = self._all_entries_online()
                    has_entries = bool(
                        self.hass.config_entries.async_entries(DOMAIN)
                    )
                    should_probe = ips_changed or (
                        has_entries and not all_online
                    )
                    if not should_probe and not has_entries:
                        idle_ticks = (idle_ticks + 1) % 3
                        should_probe = idle_ticks == 0
                    else:
                        idle_ticks = 0
                    if should_probe:
                        records = await async_query_mdns_services(
                            self.hass,
                            SERVICE_TYPE,
                        )
                        for record in records:
                            self._known_services.add(
                                record.service_name
                            )
                            await self._async_create_flow_from_record(
                                record
                            )
            except NotRunningException:
                _LOGGER.warning(
                    "reCamera discovery resolver stopped; rebuilding"
                )
                await self._async_close_resolver()
            except asyncio.CancelledError:
                raise
            except Exception:
                _LOGGER.debug(
                    "Unable to refresh reCamera discovery watchdog",
                    exc_info=True,
                )
            try:
                await asyncio.wait_for(
                    self._stop.wait(),
                    timeout=_REFRESH_SECONDS,
                )
            except TimeoutError:
                pass

    def _async_seed_known_services(self) -> None:
        """Seed known service names from configured entries."""
        for entry in self.hass.config_entries.async_entries(
            DOMAIN,
            include_ignore=True,
            include_disabled=True,
        ):
            title = str(entry.title or "").strip()
            if title:
                self._known_services.add(
                    f"{title}.{SERVICE_TYPE}"
                )

    async def _async_source_ips(self) -> set[str]:
        """Return enabled non-loopback IPv4 source addresses."""
        return {
            str(address)
            for address in await network.async_get_enabled_source_ips(
                self.hass
            )
            if address.version == 4 and not address.is_loopback
        }

    async def _async_ensure_resolver(
        self,
        source_ips: set[str],
    ) -> bool:
        """Create or refresh the private resolver."""
        if not source_ips:
            await self._async_close_resolver()
            return False
        if self._resolver is not None and source_ips == self._resolver_ips:
            return True
        await self._async_close_resolver()
        self._resolver = AsyncZeroconf(
            interfaces=sorted(source_ips),
            ip_version=IPVersion.V4Only,
        )
        wait_start = getattr(
            self._resolver.zeroconf, "async_wait_for_start", None
        )
        if wait_start is not None:
            await wait_start()
        self._resolver_ips = set(source_ips)
        self._browser = AsyncServiceBrowser(
            self._resolver.zeroconf,
            [SERVICE_TYPE],
            handlers=[self._async_service_state_changed],
        )
        _LOGGER.debug(
            "Started reCamera discovery recovery on %s",
            sorted(source_ips),
        )
        return True

    async def _async_close_resolver(self) -> None:
        """Cancel the browser and close the private resolver."""
        browser = self._browser
        self._browser = None
        if browser is not None:
            try:
                await browser.async_cancel()
            except NotRunningException:
                pass
        resolver = self._resolver
        self._resolver = None
        self._resolver_ips.clear()
        if resolver is not None:
            try:
                shared = await ha_zeroconf.async_get_async_instance(
                    self.hass
                )
                if resolver.zeroconf is not shared.zeroconf:
                    await resolver.async_close()
            except NotRunningException:
                pass

    @callback
    def _async_service_state_changed(
        self,
        zeroconf: Any,
        service_type: str,
        name: str,
        state_change: ServiceStateChange,
    ) -> None:
        """Remember announced services for periodic recovery."""
        if service_type != SERVICE_TYPE:
            return
        if state_change in (
            ServiceStateChange.Added,
            ServiceStateChange.Updated,
        ):
            self._known_services.add(name)

    async def _async_recover_service(self, service_name: str) -> None:
        """Create a discovery flow when no entry matches a service."""
        resolver = self._resolver
        if resolver is None:
            return
        service_info = AsyncServiceInfo(SERVICE_TYPE, service_name)
        await service_info.async_request(
            resolver.zeroconf,
            int(_RESOLVE_TIMEOUT_SECONDS * 1000),
        )
        await self._async_create_flow_from_info(service_name, service_info)

    async def _async_create_flow_from_record(
        self,
        record: MdnsServiceRecord,
    ) -> None:
        """Create a discovery flow from a live mDNS record."""
        properties = dict(record.properties)
        addresses = [
            address
            for value in record.addresses
            if (address := self._async_parse_address(value)) is not None
        ]
        if not addresses:
            return
        address_strs = {str(addr) for addr in addresses}
        if _configured_entry_exists(self.hass, properties):
            if self._all_entries_online() or any(
                str(entry.data.get(CONF_HOST) or "") in address_strs
                for entry in self.hass.config_entries.async_entries(
                    DOMAIN
                )
            ):
                return
        if _discovery_flow_pending(self.hass):
            return
        discovery_info = ZeroconfServiceInfo(
            ip_address=addresses[0],
            ip_addresses=addresses,
            port=record.port or 80,
            hostname=record.server or "reCamera-Pro.local.",
            type=SERVICE_TYPE,
            name=record.service_name,
            properties=properties,
        )
        _LOGGER.info(
            "Recovered reCamera discovery service %s -> %s",
            record.service_name,
            [str(addr) for addr in addresses],
        )
        discovery_flow.async_create_flow(
            self.hass,
            DOMAIN,
            context={"source": _ZEROCONF_DOMAIN},
            data=discovery_info,
            discovery_key=DiscoveryKey(
                domain=_ZEROCONF_DOMAIN,
                key=(SERVICE_TYPE, record.service_name),
                version=1,
            ),
        )

    async def _async_create_flow_from_info(
        self,
        service_name: str,
        service_info: AsyncServiceInfo,
    ) -> None:
        """Create a discovery flow from resolved mDNS service info."""
        if not service_info.server:
            return
        properties = dict(service_info.decoded_properties)
        if _configured_entry_exists(self.hass, properties):
            return
        if _discovery_flow_pending(self.hass):
            return
        addresses = [
            address
            for value in service_info.parsed_addresses()
            if (address := self._async_parse_address(value)) is not None
        ]
        if not addresses:
            return
        discovery_info = ZeroconfServiceInfo(
            ip_address=addresses[0],
            ip_addresses=addresses,
            port=service_info.port or 80,
            hostname=str(service_info.server),
            type=SERVICE_TYPE,
            name=service_name,
            properties=properties,
        )
        _LOGGER.info(
            "Recovered reCamera discovery service %s",
            service_name,
        )
        discovery_flow.async_create_flow(
            self.hass,
            DOMAIN,
            context={"source": _ZEROCONF_DOMAIN},
            data=discovery_info,
            discovery_key=DiscoveryKey(
                domain=_ZEROCONF_DOMAIN,
                key=(SERVICE_TYPE, service_name),
                version=1,
            ),
        )

    @staticmethod
    def _async_parse_address(value: str):
        """Return one usable IPv4 address."""
        try:
            address = ip_address(value)
        except ValueError:
            return None
        if address.version != 4 or address.is_link_local:
            return None
        return address

    def _configured_entry_exists(
        self,
        properties: dict[str, Any],
    ) -> bool:
        """Return whether an entry or ignore record owns this service."""
        return _configured_entry_exists(self.hass, properties)

    def _discovery_flow_pending(self) -> bool:
        """Return whether a reCamera discovery flow already exists."""
        return _discovery_flow_pending(self.hass)


def _configured_entry_exists(
    hass: HomeAssistant,
    properties: dict[str, Any],
) -> bool:
    """Return whether an entry or ignore record owns this service."""
    discovery_id = str(properties.get("id") or "").strip().upper()
    mac_address = normalize_mac_address(properties.get("mac"))
    serial_number = normalize_serial_number(properties.get("serial"))
    for entry in hass.config_entries.async_entries(
        DOMAIN,
        include_ignore=True,
        include_disabled=True,
    ):
        entry_identity = str(entry.unique_id or "").strip().upper()
        entry_data = entry.data
        if discovery_id and discovery_id in {
            entry_identity,
            str(
                entry_data.get(CONF_DISCOVERY_ID) or ""
            ).strip().upper(),
        }:
            return True
        if mac_address and mac_address in {
            normalize_mac_address(entry.unique_id),
            normalize_mac_address(entry_data.get(CONF_MAC_ADDRESS)),
        }:
            return True
        if serial_number and serial_number in {
            normalize_serial_number(entry.unique_id),
            normalize_serial_number(
                entry_data.get(CONF_SERIAL_NUMBER)
            ),
        }:
            return True
        if discovery_id and discovery_id == str(
            entry_data.get(CONF_DEVICE_ID) or ""
        ).strip().upper():
            return True
    return False


def _discovery_flow_pending(hass: HomeAssistant) -> bool:
    """Return whether a reCamera discovery flow already exists."""
    for flow in hass.config_entries.flow.async_progress_by_handler(
        DOMAIN
    ):
        if flow.get("context", {}).get("source") == _ZEROCONF_DOMAIN:
            return True
    return False
