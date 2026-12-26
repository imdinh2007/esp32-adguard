# ESP32-S3 Embedded AdGuard (ESP-IDF v5.x)

Self-contained hardware DNS ad-blocker designed for **ESP32-S3 (8 MB Flash + 8 MB Octal PSRAM)** — built specifically for public/dorm Wi-Fi environments with AP isolation.

## Key Features
- **Sorted 64-bit `XXH64` Hash Engine + 16-bit Prefix Index** in PSRAM (up to **300,000 deny + 32,768 allow rules**, O(1) bucket narrowing + <10 µs lookup).
- **AdGuard Precedence & Syntax**: Parses `||domain^`, `||domain^$important`, `@@||domain^`, Hosts files (`0.0.0.0`/`127.0.0.1`), and bare domain lists. Skips cosmetic/path/regex rules automatically.
- **CNAME Uncloaking**: Walks upstream DNS Answer sections (loop-guarded RFC 1035 decompression) and blocks first-party CNAMEs pointing to known trackers.
- **Zero-OOM On-Device Streaming Updater**: Downloads HTTPS blocklists directly on the ESP32-S3 into PSRAM staging buffers, sorts with O(n) 8-bit LSD Radix Sort, atomically swaps pointers, and writes a CRC32-verified `AGDB` snapshot to Flash (`filter_db`).
- **3-Tier Encrypted Upstream Resolver**:
  1. Persistent **DoT** (TCP/TLS port 853, `esp_crt_bundle`)
  2. **DoH** fallback (HTTPS POST port 443, RFC 8484)
  3. **Dorm DHCP UDP/53** fallback (also used pre-SNTP boot before year >= 2024 so NTP syncs before TLS cert validation)
- **Dual-Mode Networking**:
  - **Mode A (`AP+STA NAT`)**: Mini-router at `192.168.4.1/24` with lwIP NAPT, transparent UDP/53 hijack, and port-853 DoT/DoQ blocking. Works behind dorm AP isolation.
  - **Mode B (`USB-NCM DNS Dongle`)**: Native USB-OTG Ethernet adapter at `10.53.0.1/24` advertising **DNS only (DHCP Option 3 / Default Gateway disabled)** so your laptop keeps full-speed 5 GHz dorm Wi-Fi.
  - **Mode C (`Direct LAN STA`)**: Standard LAN DNS appliance mode.
- **Aggressive Bypass Defense (Toggleable)**:
  - Firefox DoH (`use-application-dns.net`), Apple Private Relay (`mask.icloud.com`, `mask-h2.icloud.com`), and DDR (`_dns.resolver.arpa`) canaries.
  - Known DoH provider hostnames.
  - NAT-mode transparent UDP/53 hijack + port-853 blocker.
- **AdGuard-Lite Web UI (`http://adguard.local` or `http://192.168.4.1`)**: Single gzipped SPA served from Flash with live WebSocket query log, 1-click `[Block]` / `[Allow]`, pause timer, custom rule editors, blocklist manager, and Wi-Fi/mode settings.

## Build & Flash (ESP-IDF v5.1+)

```bash
# Activate your ESP-IDF environment first, e.g.:
. $HOME/esp/esp-idf/export.sh

cd esp32-adguard
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyACM0 flash monitor
```

*(On Windows, use `COMx` instead of `/dev/ttyACM0`.)*

## First-Boot Setup
1. Connect your phone or laptop to the Wi-Fi network **`ESP-AdGuard`** (password: **`adguard123`**).
2. Open **`http://192.168.4.1`** (or `http://adguard.local`).
3. Go to **Settings**, enter your **Dorm Wi-Fi (2.4 GHz)** SSID/password, click **Save Settings**, then **Reboot Device**.
4. Once connected, the ESP32-S3 syncs time via SNTP, downloads the default HaGeZi Light + AdGuard DNS filters directly into PSRAM/Flash, and automatically switches upstream DNS to DoT/DoH.

## USB-NCM Mode (Full-Speed Laptop Setup)
1. In **Settings**, switch Network Mode to **Mode B: USB-NCM DNS Dongle**, save, and reboot.
2. Plug the ESP32-S3's **native USB-OTG port** (marked `USB` on DevKitC boards, not `UART`) into your laptop.
3. Your laptop detects a USB Ethernet adapter (`10.53.0.1` DNS, **no default gateway**). All regular traffic stays on your full-speed 5 GHz dorm Wi-Fi while DNS queries route cleanly over USB.

## 16 MB Flash Boards
The included [`partitions.csv`](partitions.csv) fits **8 MB Flash**. On a 16 MB Flash ESP32-S3 board, you can expand `filter_db` (e.g., `0x600000`) and `ota_0`/`ota_1`, and change `CONFIG_ESPTOOLPY_FLASHSIZE_8MB=y` to `CONFIG_ESPTOOLPY_FLASHSIZE_16MB=y` in `sdkconfig.defaults`.

## Project Layout
```text
esp32-adguard/
├── CMakeLists.txt
├── partitions.csv
├── sdkconfig.defaults
├── tools/verify_project.py
└── main/
    ├── CMakeLists.txt
    ├── idf_component.yml
    ├── main.c
    ├── config_store.{h,c}
    ├── list_updater.{h,c}
    ├── core/
    │   ├── xxhash64.h
    │   ├── filter_engine.{h,c}
    │   ├── dns_wire.{h,c}
    │   ├── dns_cache.{h,c}
    │   └── query_log.{h,c}
    ├── net/
    │   ├── nat_firewall.{h,c}
    │   ├── net_manager.{h,c}
    │   ├── upstream_dns.{h,c}
    │   └── dns_server.{h,c}
    └── ui/
        ├── index.html
        ├── index.html.gz
        └── web_server.{h,c}
```

## Notes & Limitations
- DNS blocking stops web ads, mobile in-app ads, SDK trackers, and smart-TV/IoT telemetry system-wide, but cannot remove same-domain video/in-feed ads (e.g., YouTube, Instagram, TikTok).
- If your dorm Wi-Fi is 5 GHz-only or uses WPA2-Enterprise (`eduroam`), ESP32-S3 STA will not connect without modifying Wi-Fi config for EAP.
