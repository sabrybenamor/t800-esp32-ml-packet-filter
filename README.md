# T800 ESP32 ML Packet Filter — Firmware (ESP-IDF 5.x)

ESP32-S3 firmware that classifies every inbound IPv4 TCP packet inside the lwIP
input path using an int8 TensorFlow Lite Micro MLP (T800 policy), with a DT-12
decision-tree fallback. The training side (dataset + notebook) lives on the
`master` branch.

## How the filter is wired

This branch uses ESP-IDF's official *custom lwIP hooks* mechanism instead of a
forked lwIP:

- `components/packet_filter/include/t800_lwip_hooks.h` defines
  `LWIP_HOOK_IP4_INPUT`, injected into the stock lwIP component via
  `ESP_IDF_LWIP_HOOK_FILENAME` (see `components/packet_filter/CMakeLists.txt`).
- `lwip_hook.c` drops (frees) packets the model classifies as attack.
- `packet_filter.c` extracts the 27-feature vector (header fields + small
  flow table) and `components/t800_policy` runs the TFLM int8 MLP.

The filter currently runs in **shadow mode**: it classifies and logs but never
drops. Set `T800_ENFORCE_DROP` to `1` in
`components/packet_filter/packet_filter.c` to enforce drops.

## Requirements

- ESP-IDF **v5.x** (tested against v5.5) — for IDF v4.4 use the
  `firmware/packet-filter` branch, which vendors a patched lwIP instead.
- ESP32-S3 target.
- Managed dependencies (`esp-tflite-micro`, `esp-nn`) are downloaded
  automatically by the component manager on the first build.

## Build (VS Code + ESP-IDF extension)

1. Clone this branch and open the folder in VS Code.
2. Set the device target to `esp32s3`.
3. Open the SDK Configuration editor and set your Wi-Fi SSID/password under
   **Packet Filter Wi-Fi Configuration**.
4. Build, flash, and monitor.

The monitor shows TFLM init logs, the device IP after Wi-Fi connects, a TCP
echo server on port 5000 (configurable) to generate traffic against, and a
`T800 TCP #N model=ACCEPT/DROP ... p_attack=...` line every 10th TCP packet.
