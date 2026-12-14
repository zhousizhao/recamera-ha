# reCamera for Home Assistant

[English](#english) | [中文说明](#中文说明)

---

## English

Local Home Assistant integration for **Seeed Studio reCamera Pro** AI cameras over mDNS, HTTPS, Result Hub WebSocket, and RTSP — no MQTT broker or extra add-on required.

### Features

- **Auto-discovery & Manual Setup**: Zeroconf (`_recamera._tcp.local.`) discovery with hardware identity verification (`serial_number` / `mac_address`).
- **Live Camera Streams**: Sub stream (enabled by default) and Main stream (disabled by default) via Home Assistant WebRTC/HLS, with stream on/off switches and offline placeholder support. Note: camera firmware allows only one active streaming protocol per stream; enabling RTSP is refused while RTMP, ONVIF, or Multicast is enabled on that stream.
- **Built-in AI Detection & Audio Events**: YOLO object detection (`event` + configurable `binary_sensor` classes), `acousticslab` sound recognition events, and recent detection/confidence/source-status sensors.
- **Motion Detection & Tuning**: Motion detection switch, active binary sensor, events, and adjustable thresholds (`number` / `select` entities and integration **Configure** options).
- **Device-Native Capture Actions**: `recamera_pro.capture_device_snapshot`, `recamera_pro.start_device_recording`, and `recamera_pro.stop_device_capture` saving directly to `/mnt` storage.
- **OTA Firmware Updates**: Standard `update` entity for checking and installing official releases.

### Installation

#### Method 1: Marketplace / HACS (Recommended)

1. Open **Settings -> Marketplace** (or **HACS -> Integrations**) in Home Assistant.
2. Open the top-right menu -> **Custom repositories**, add `https://github.com/zhousizhao/recamera-ha` with category **Integration**, and download **reCamera Pro**.
3. Restart Home Assistant.

#### Method 2: Manual Installation

1. Copy `custom_components/recamera_pro` into `<your_ha_config>/custom_components/recamera_pro`.
2. Restart Home Assistant.

### Setup

1. Go to **Settings -> Devices & Services**.
2. Click **Configure** on the discovered **reCamera Pro** card (or click **Add Integration -> reCamera Pro** and enter the camera IP).
3. Enter your device username (default `admin`) and password.

---

## 中文说明

**Seeed Studio reCamera Pro** 的 Home Assistant 本地集成，通过局域网 mDNS、HTTPS、Result Hub WebSocket 与 RTSP 直连设备，无需 MQTT Broker 或额外附加组件。

### 主要功能

- **自动发现与手动添加**：支持 Zeroconf（`_recamera._tcp.local.`）自动发现与硬件身份校验（序列号 / MAC）。
- **双码流实时视频**：子码流（默认启用）与主码流（默认禁用），支持 WebRTC/HLS 播放、RTSP 开关及关流离线占位图。注意：设备固件同一码流仅支持启用一种推流协议；若该码流当前启用了 RTMP、ONVIF 或组播（Multicast），启用 RTSP 会被拒绝，请先在设备端关闭其他协议。
- **内置 AI 视觉与声音识别**：YOLO 目标检测事件与可选追踪类别二元传感器、`acousticslab` 声音识别事件，以及最近识别目标/置信度/视觉源状态传感器。
- **移动侦测与参数调节**：移动侦测开关、二元传感器、事件与多维参数调节（`number` / `select` 实体及集成选项菜单）。
- **设备原生拍照与录像**：提供 `recamera_pro.capture_device_snapshot`、`recamera_pro.start_device_recording`、`recamera_pro.stop_device_capture` 动作，直接保存到设备 `/mnt` 存储。
- **在线固件更新**：提供标准 `update` 实体检测并安装官方 OTA 更新。

### 安装方法

#### 方式一：Marketplace / HACS 安装（推荐）

1. 在 Home Assistant 中打开 **设置 -> Marketplace**（或 **HACS -> 集成**）。
2. 点击右上角菜单 -> **自定义存储库**，填入 `https://github.com/zhousizhao/recamera-ha`，类别选择 **集成（Integration）** 并下载 **reCamera Pro**。
3. 重启 Home Assistant。

#### 方式二：手动安装

1. 将 `custom_components/recamera_pro` 复制到 `<HA配置目录>/custom_components/recamera_pro`。
2. 重启 Home Assistant。

### 添加设备

1. 重启后进入 **设置 -> 设备与服务**。
2. 点击自动发现的 **reCamera Pro** 卡片上的 **配置**（或点击 **添加集成 -> reCamera Pro** 手动输入 IP）。
3. 输入设备用户名（默认 `admin`）和密码即可。
