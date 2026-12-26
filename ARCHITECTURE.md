# ESP32-S3 Embedded AdGuard — Full-Scope Architecture & Agent Reference

> **Audience:** Coding / systems engineering agents and developers onboarding onto this repository.
> **Project Root:** `<repository root>`
> **Target Hardware:** ESP32-S3 **N16R8** (QFN56 rev v0.2, 16 MB DIO Flash @ 80 MHz, 8 MB Octal PSRAM @ 80 MHz, Dual-Core Xtensa LX7 @ 240 MHz)
> **Firmware Framework:** ESP-IDF `v6.3-dev` (C11, GCC 16.2.0 `xtensa-esp32s3-elf-gcc`, mbedTLS 4.0 + TF-PSA-Crypto, lwIP with NAPT, TinyUSB CDC-NCM)

---

## 1. Purpose & High-Level Concept

**ESP32-S3 Embedded AdGuard** is a self-contained hardware DNS ad-blocker and stealth HTTPS sinkhole running entirely on an ESP32-S3 N16R8 microcontroller. Its primary design goal is **zero-configuration, plug-and-play system-wide ad blocking on any network** (dorm Wi-Fi with AP isolation, 5 GHz cafés, hotspots, Ethernet) without routing bulk internet traffic through the ESP32's slower Wi-Fi radio.

### Core Capabilities
1. **380k-Rule In-Memory Filter Engine (`XXH64` + 16-bit Prefix Index):** Evaluates ~364,000 compiled rules (HaGeZi Pro + AdGuard DNS Filter) plus user allow/deny rules and 34 built-in anti-adblock/adtech domains in <10 µs per DNS query in PSRAM, persisted as a CRC32-verified binary snapshot (`AGDB`) in Flash.
2. **Plug-and-Play USB-NCM DNS Dongle with USB Reverse-NAT (Mode B):** Plugging the ESP32-S3's native **USB/OTG** port into a Linux host creates a USB Ethernet interface (`10.53.0.1/24` ↔ `10.53.0.2/24`) that overrides host DNS (`10.53.0.1`) while keeping default internet routing on the host's full-speed Wi-Fi/Ethernet. The ESP32 reaches upstream DoT/DoH, SNTP, and HTTPS blocklist servers back through the host via IPv4 masquerading (zero ESP32 Wi-Fi setup required).
3. **Fallback Wi-Fi Travel Router (Mode A) & LAN Appliance (Mode C):** Supports standalone AP+STA NAPT (`192.168.4.1/24`) with lwIP-level UDP/53 hijacking and port-853 blocking, or direct LAN STA mode.
4. **3-Tier Encrypted Upstream Resolver:** Persistent **DoT** (`1.1.1.1:853` with TCP keepalive + 40 s idle probe) → **DoH** (`https://1.1.1.1/dns-query`, RFC 8484 POST) → plain **UDP/53** fallback/pre-SNTP bootstrap.
5. **CNAME Uncloaking:** Inspects upstream DNS `Answer` sections (RFC 1035 loop-guarded decompression) to block first-party aliases pointing to third-party trackers.
6. **Built-In `Pixelserv-TLS` Stealth HTTPS Sinkhole (Anti-Adblock Circumvention):** Instead of returning `0.0.0.0` (which triggers network errors and "Disable Adblocker" walls), blocked domains can resolve to the ESP32's own IP (`10.53.0.1` / `192.168.4.1`), where a multi-worker TCP/443 TLS server dynamically signs per-SNI ECDSA P-256 leaf certificates from a persistent local Root CA and serves `HTTP 200 OK` harmless JS/GIF/CSS/JSON stubs (setting `window.canRunAds = true`, stubbing `adsbygoogle`/`googletag`/`google.ima` and returning 204 for media URLs, transparent GIFs for image pixels, and `{}` for JSON).
7. **Bypass Defense:** Blocks browser/OS encrypted-DNS auto-upgrade canaries (`use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com`, `_dns.resolver.arpa`) and well-known DoH provider hostnames.
8. **Embedded Web Dashboard:** Single-page gzipped UI (`http://10.53.0.1`, `http://192.168.4.1`, or `http://adguard.local`) with real-time WebSocket query log, 1-click Allow/Block, pause timer, blocklist updater, CA certificate download (`/ca.crt`), and settings management.

---

## 2. Repository Structure

```text
esp32-adguard/
├── CMakeLists.txt              # Top-level ESP-IDF project definition (project: esp32_adguard)
├── partitions.csv              # Custom 16 MB Flash partition table (N16R8)
├── sdkconfig.defaults          # Authoritative Kconfig overrides (16MB DIO, 8MB Octal PSRAM, NCM, mbedTLS X509 write, 24 sockets)
├── dependencies.lock           # Locked managed component versions
├── tools/
│   └── verify_project.py       # Static verifier (CMake, partitions, gzip sync, API routes, C syntax/headers)
└── main/
    ├── CMakeLists.txt          # Registers all 13 .c sources + embeds ui/index.html.gz
    ├── idf_component.yml       # Managed deps: littlefs, mdns, esp_tinyusb, cjson
    ├── main.c                  # Deterministic boot orchestration, GPIO0 5s failsafe, initial list sync
    ├── config_store.{h,c}      # NVS ("adguard" namespace) + LittleFS atomic text storage
    ├── list_updater.{h,c}      # Streaming HTTPS blocklist fetcher, incremental dedup, PSRAM staging
    ├── core/
    │   ├── xxhash64.h          # Header-only XXH64 + zero-alloc lowercase domain hasher
    │   ├── filter_engine.{h,c} # 380k-rule hash DB, 16-bit prefix index, AdGuard/Hosts parser, AGDB Flash I/O
    │   ├── dns_wire.{h,c}      # RFC 1035 parser, blocked/sinkhole/SERVFAIL builders, CNAME walker
    │   ├── dns_cache.{h,c}     # 1024-slot PSRAM LRU + 2048-slot open-addressed hash DNS cache
    │   └── query_log.{h,c}     # 500-entry PSRAM ring buffer + lifetime counters + live callback hook
    ├── net/
    │   ├── net_manager.{h,c}   # Mode A/B/C bring-up, TinyUSB NCM <-> esp_netif glue, DHCP, SNTP, mDNS
    │   ├── nat_firewall.{h,c}  # Mode A lwIP netif->input/output hooks (UDP/53 transparent hijack, port 853 drop)
    │   ├── upstream_dns.{h,c}  # 3-tier resolver (DoT + keepalive task -> DoH -> UDP/53)
    │   ├── dns_server.{h,c}    # Split-path UDP/53 server (fast RX task + PSRAM job pool + 2 upstream workers)
    │   └── pixelserv_tls.{h,c} # ECDSA P-256 local Root CA, dynamic SNI cert signer, 64-slot LRU, TCP/443 server
    └── ui/
        ├── index.html          # Uncompressed SPA source (edit this, then re-gzip to index.html.gz!)
        ├── index.html.gz       # Embedded binary asset (_binary_index_html_gz_start/end)
        └── web_server.{h,c}    # Port-80 HTTP/WS server, REST API, /ca.crt, port-80 404 stealth sinkhole
```

---

## 3. Hardware, Flash Partitioning & Memory Architecture

### 3.1 Hardware Specifics (ESP32-S3 N16R8)
- **Dual USB-C Ports (Critical):**
  - **USB / OTG port** (`303a:4000` in runtime NCM mode, `303a:1001` in ROM bootloader): Connects directly to ESP32-S3 native USB peripheral. **Required** for Mode B USB-NCM and native USB flashing.
  - **COM / UART port** (`1a86:55d3` QinHeng CH343): Serial-only bridge. Cannot run TinyUSB NCM.
- **Device MACs:** In Mode B, `net_manager.c` derives a locally-administered host-side USB MAC from `ESP_MAC_ETH` (XORing the last byte by `0x01`) for the lwIP internal interface MAC.
- **Hardware Failsafe (`GPIO_NUM_0` / `BOOT` button):** `boot_btn` task polls `GPIO_NUM_0` every 250 ms; holding `BOOT` LOW continuously for **5 seconds** resets `net_mode` to `NET_MODE_AP_NAT` (Mode A) in NVS and reboots.

### 3.2 16 MB Flash Partition Table (`partitions.csv`)

| Name | Type | SubType | Offset | Size | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `nvs` | data | nvs | `0x009000` | 32 KB (`0x8000`) | `adguard` NVS namespace (`app_config_t`) |
| `otadata` | data | ota | `0x011000` | 8 KB (`0x2000`) | OTA active slot metadata |
| `phy_init` | data | phy | `0x013000` | 4 KB (`0x1000`) | Wi-Fi/RF calibration |
| `ota_0` | app | ota_0 | `0x020000` | 3 MB (`0x300000`) | Primary firmware slot (current build ~1.26 MB / `0x1342b0`) |
| `ota_1` | app | ota_1 | `0x320000` | 3 MB (`0x300000`) | Secondary OTA firmware slot |
| `filter_db` | data | `0x40` | `0x620000` | 6 MB (`0x600000`) | Raw compiled `AGDB` binary hash snapshot |
| `storage` | data | littlefs | `0xC20000` | ~3.875 MB (`0x3E0000`) | Mounted at `/littlefs`: `lists.txt`, `user_allow.txt`, `user_deny.txt`, `ca_key.pem`, `ca_cert.pem` |

### 3.3 PSRAM Layout & Fragmentation Invariant (Critical!)
The ESP32-S3 N16R8 has **8 MB Octal PSRAM** (`CONFIG_SPIRAM_USE_MALLOC=y`, `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=4096`, `CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC=y`).

**Boot Allocation Order Invariant in `main.c`:**
All fixed-lifetime PSRAM allocations MUST occur **before** `filter_engine_load_flash()`. Loading the 2.8+ MB `filter_db` array first and then allocating fixed tables splits the TLSF heap into two disconnected regions, preventing future list updates from finding a contiguous 3+ MB staging block.

Current boot order (`main/main.c`):
1. `config_store_init()` — NVS + LittleFS mount.
2. **Fixed PSRAM allocations:**
   - `filter_engine_init()`: `s_user_deny` (8 KB), `s_user_allow` (8 KB), permanent `s_deny_prefix_idx` (256 KB = 65,537 × `uint32_t`).
   - `dns_cache_init()`: `s_pool` (~560 KB = 1,024 entries × ~560 B) + `s_table` (8 KB = 2,048 × `int32_t`).
   - `query_log_init()`: `s_ring` (~76 KB = 500 entries × ~152 B).
3. `net_manager_init()`, `upstream_dns_init()`, `dns_server_start()` (`s_job_pool` ~38 KB = 24 × `dns_job_t`), `web_server_start()`, `pixelserv_tls_start()` (`s_cert_cache` ~76 KB = 64 × `cert_cache_slot_t`).
4. **Dynamic PSRAM allocation LAST:** `filter_engine_load_flash()` allocates `s_deny_hashes` (~2.83 MB for 353,768 rules) + `s_allow_hashes` (~1.5 KB) in the remaining contiguous ~7 MB PSRAM region.
5. `list_updater_init()`, `boot_btn` task, optional `init_sync` task (only if Flash DB missing).

**Observed Steady-State Memory (Mode B, 353,768 deny / 184 allow rules live):**
- **Free internal SRAM:** ~166 KB
- **Free PSRAM:** ~4,360 KB (during repeat full list download + dedup, peak minimum free PSRAM stays >1,200 KB)

---

## 4. Module-by-Module Deep Dive

### 4.1 Core Engine (`main/core/`)

#### `xxhash64.h`
- Header-only 64-bit `XXH64` implementation (`xxhash64()` and `xxhash64_domain_lower()`).
- `xxhash64_domain_lower(domain, len)` strips trailing dots and lowercases ASCII on the fly with zero allocations; used identically at parse time, lookup time, and cache keying.

#### `filter_engine.{h,c}`
- **Capacities:** `FILTER_MAX_DENY_HASHES = 380000`, `FILTER_MAX_ALLOW_HASHES = 8192`, `FILTER_MAX_USER_RULES = 1024`, `FILTER_PREFIX_BUCKETS = 65536`.
- **Index Structure:** Sorted `uint64_t` arrays in PSRAM. Denylist uses a permanent 65,537-entry 16-bit prefix index (`bucket = hash >> 48`), narrowing binary search over 380k hashes to ~5–6 elements (~2–3 comparisons).
- **Evaluation Precedence (`evaluate_locked`):** Walks all domain suffixes from full FQDN up to eTLD+1 (excluding bare TLD for adlists):
  1. Master `enabled` & temporary `paused_until_us` check.
  2. **Bypass Defense** (skipped during CNAME checks):
     - Exact canary NXDOMAIN: `use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com` → `FILTER_CANARY_NXDOMAIN`.
     - Exact canary NODATA: `_dns.resolver.arpa` → `FILTER_CANARY_NODATA`.
     - Suffix DoH provider hosts (14 domains: `dns.google`, `cloudflare-dns.com`, `one.one.one.one`, `dns.quad9.net`, `dns.nextdns.io`, `dns.adguard-dns.com`, etc.) → `FILTER_BLOCKED_BYPASS`.
  3. **User Allowlist** (`user_allow.txt`) → `FILTER_ALLOWED` (overrides everything below, including built-in anti-adblock vendors).
  4. **User Denylist** (`user_deny.txt`) → `FILTER_BLOCKED_USER`.
  5. **Built-In Safety/Adtech Table** (34 sorted XXH64 hashes, overridable by User Allowlist) → `FILTER_BLOCKED`: original 11 anti-adblock domains (`fundingchoicesmessages.google.com`, `getadmiral.com`, `admiral.mgr.consensu.org`, `succeedscene.com`, `functionalclam.com`, `blockadblock.com`, `detectadblock.com`, `addefend.com`, `pagefair.com`, `pagefair.net`, `instartlogic.com`), 5 extra anti-adblock domains (`adblockdetector.com`, `adblockdetection.com`, `fuckadblock.com`, `adshir.com`, `adshir.net`), high-value ad endpoints often allowlisted by lists (`googleadservices.com`, `googletagservices.com`, `twitchadvertising.tv`, `huluads.com`, `redditads.com`, `tanx.com`, `ads.tencent.com`, `ads.weibo.com`, `cryptoloot.pro`, `ads.ironsource.mobi`, `omtrdc.net`), and smart-TV/streaming/video-ad endpoints (`ngfts.lge.com`, `scfs.vizio.com`, `huluads.info`, `adsterra.com`, `ads.youtube.com`, `rubiconproject.com`, `imasdk.googleapis.com`).
  6. **Compiled Allowlist** (`@@||domain^`) → `FILTER_ALLOWED`.
  7. **Compiled Denylist** (16-bit prefix narrowed binary search) → `FILTER_BLOCKED`.
- **Rule Parser (`filter_parse_line`):** Supports AdGuard `||domain^`, `||domain^$important`, empty `$` suffix, `@@||domain^`, single-pipe allow `@@|domain^|`, optional trailing `^|`, Hosts (`0.0.0.0`, `127.0.0.1`, `::1`), and bare domain lists. Rejects comments (`!`, `#`, `[`, `/`), cosmetic/CSS selectors (`##`, `#@#`, `#$#`), path/wildcard rules (`/`, `*`), unsupported modifiers (`$badfilter`, `$denyallow`, `$client=`, etc.), IP literals, and `localhost`. `$badfilter` rules are parsed by `filter_parse_badfilter` and remove matching base rules in a pre-pass during list update.
- **Sorting (`filter_engine_sort_dedup_u64`):** Uses O(n) 8-bit LSD radix sort (`radix_sort_u64`) only when `largest_free_psram_block > need + 512 KB`; otherwise falls back to in-place `heapsort_u64` with `taskYIELD()` every 4096 outer steps (cannot starve the idle task/TWDT), followed by in-place deduplication.
- **Zero-Copy Atomic Commit (`filter_engine_commit_staging`):**
  1. Sorts/dedups caller's staging buffers in-place.
  2. Shrinks them in-place via `heap_caps_realloc` (zero duplicate allocation!).
  3. Takes ownership (`*deny_buf_ptr = NULL`, `*allow_buf_ptr = NULL`).
  4. Under `s_lock`, swaps `s_deny_hashes`/`s_allow_hashes` pointers and rebuilds the pre-allocated `s_deny_prefix_idx` in-place (zero heap allocations inside critical section; old live rules are never lost on error).
  5. Frees old arrays and calls `filter_engine_save_flash()`.
- **Power-Loss-Safe & WDT-Safe Flash Persistence (`AGDB` binary format):**
  - Header (`agdb_header_t`, packed 32 B): `magic = "AGDB" (0x42444741)`, `version = 1`, `deny_count`, `allow_count`, `updated_epoch`, `data_crc32`, `header_crc32`.
  - Releases `s_lock` during Flash I/O (only single-threaded `list_updater` mutates arrays), so DNS queries continue unblocked.
  - Erases in **64 KB chunks** with `vTaskDelay(15 ms)` and writes payloads in **64 KB chunks** with `vTaskDelay(10 ms)` so the 5 s Task Watchdog Timer (TWDT) never fires.
  - Writes `agdb_header_t` at offset 0 **LAST** so a power cut mid-write never leaves a valid-looking corrupted snapshot.

#### `dns_wire.{h,c}`
- Safe RFC 1035 packet parser (`dns_parse_query`) with bounds checks and compression-pointer loop guards (`DNS_MAX_PACKET_SIZE = 1232`).
- Reply builders:
  - `dns_build_blocked_reply`: `0.0.0.0` (`A`), `::` (`AAAA`), `NXDOMAIN`, or `NOERROR NODATA` (TTL 60 s).
  - `dns_build_sinkhole_reply`: Returns local ESP32 IPv4 (`10.53.0.1` / `192.168.4.1`) for `A`, and `NOERROR NODATA` for `AAAA`, `HTTPS`, `SVCB`, and other types — forcing browsers onto IPv4 TCP/443 `Pixelserv-TLS` instead of QUIC/HTTP3 or IPv6.
  - `dns_build_servfail_reply`: Minimal `SERVFAIL` response.
- `dns_inspect_response`: Walks upstream `Answer` RRs, extracts minimum TTL clamped to `[30, 3600]` s, and invokes `cname_cb` on every `CNAME` (type 5) target.

#### `dns_cache.{h,c}`
- PSRAM-backed 1,024-entry doubly-linked LRU + 2,048-slot open-addressed hash table (load factor ≤ 0.5, tombstones).
- Keyed by `domain_hash ^ (qtype * 0x9E3779B97F4A7C15ULL)`. Caches wire responses ≤ 512 bytes, checks monotonic `expire_us`, patches client `txid` on hit. Supports per-domain eviction (`dns_cache_evict_domain`) and full flush (`dns_cache_flush`).

#### `query_log.{h,c}`
- PSRAM-backed 500-entry ring buffer (`query_log_entry_t`) + lifetime `query_counters_t` (`total`, `blocked`, `cname_blocked`, `cached`, `bypass_blocked`).
- Fires registered callback (`on_query_log_ws` in `web_server.c`) for live WebSocket streaming.

---

### 4.2 Networking & Security (`main/net/`)

#### `net_manager.{h,c}` — Three Operating Modes
1. **Mode B (`NET_MODE_USB_NCM = 1`, Current Active Default on Device):**
   - **Skips Wi-Fi radio completely** (saves ~80 KB SRAM and power).
   - Initializes TinyUSB CDC-NCM (`tinyusb_driver_install` + `tinyusb_net_init`) bridged to `esp_netif` (`USB_NCM_DNS`) at `10.53.0.1/24` with default gateway `10.53.0.2` (`route_prio = 150`, set as default netif).
   - DHCP server (`configure_dhcp_dns_only`):
     - Advertises `10.53.0.1` as DNS (`OFFER_DNS`).
     - **Omits DHCP Option 3 (Default Gateway)** (`ESP_NETIF_ROUTER_SOLICITATION_ADDRESS = 0`) so the host never routes general internet traffic over USB.
     - Assigns deterministic IP pool `10.53.0.2–10.53.0.10`.
   - `IP_EVENT_ASSIGNED_IP_TO_CLIENT` updates `s_usb_gw_ip` dynamically via `esp_netif_tcpip_exec(set_usb_gw_cb)` and triggers `esp_sntp_restart()` if system year < 2024.
   - Explicitly sets lwIP internal global DNS (`dns_setserver(0/1)` to `1.1.1.1`/`1.0.0.1`) inside the tcpip thread — required because `esp_netif_set_dns_info()` on a `DHCP_SERVER` netif only configures DHCPS, not lwIP's own resolver (needed for SNTP and `esp_http_client` list downloads).
2. **Mode A (`NET_MODE_AP_NAT = 0`):**
   - `WIFI_MODE_APSTA`, SoftAP at `192.168.4.1/24` (`ESP-AdGuard` / `adguard123`), STA connects to configured 2.4 GHz Wi-Fi with exponential backoff via one-shot `esp_timer` (`s_sta_retry_timer`, 500 ms → 15 s cap, no busy-loop).
   - Enables lwIP NAPT (`esp_netif_napt_enable`) and attaches `nat_firewall` hooks on `WIFI_EVENT_AP_START`.
3. **Mode C (`NET_MODE_LAN_STA = 2`):**
   - `WIFI_MODE_STA` only; automatically falls back to Mode A if `sta_ssid` is empty.
- All modes start `mdns` (`http://adguard.local`) and SNTP (`pool.ntp.org`, `time.cloudflare.com`). `net_manager_has_uplink()` returns true when either STA is connected or Mode B USB-NCM is active.

#### `nat_firewall.{h,c}` (Mode A Only)
- Hooks `lwip_if->input` and `lwip_if->output` on the SoftAP lwIP netif:
  - **Port 853 drop (`s_block_853`):** Drops external TCP/853 (DoT) and UDP/853 (DoQ) packets from LAN clients, forcing fallback to local UDP/53.
  - **Transparent UDP/53 hijack (`s_hijack_53`):** Rewrites destination IP of external UDP/53 queries (e.g., hardcoded `8.8.8.8`) to `192.168.4.1`, tracks `{client_ip, client_port, txid, orig_dst_ip}` in a 32-slot table (5 s TTL), and restores the spoofed source IP on `netif->output` so clients accept the reply seamlessly.

#### `dns_server.{h,c}` — Split-Path UDP/53 Pipeline
```text
Client UDP/53 Query
        │
        ▼
┌──────────────────────────────┐
│ dns_rx_task (Core 1, Prio 10)│
│  1. dns_parse_query()        │
│  2. filter_engine_check()    │──[BLOCKED/USER]──▶ stealth_sinkhole? -> 10.53.0.1 (A) / NODATA (AAAA/HTTPS)
│                              │                    else -> 0.0.0.0 / :: / NXDOMAIN
│                              │──[CANARY/BYPASS]─▶ NXDOMAIN / NODATA / 0.0.0.0 (never sinkholed)
│  3. dns_cache_get()          │──[HIT]───────────▶ patch TXID & sendto() (~0 ms)
│  4. Pop PSRAM dns_job_t      │──[MISS]──────────▶ enqueue to s_job_queue (depth 24)
└──────────────────────────────┘
                                                        │
                                                        ▼
                                        ┌───────────────────────────────┐
                                        │ dns_wrk_0 / dns_wrk_1 (Core 1)│
                                        │  1. upstream_dns_query()      │
                                        │  2. dns_inspect_response()    │
                                        │     └─ CNAME blocked?         │──▶ sinkhole or 0.0.0.0 + cache 60s
                                        │  3. patch TXID, sendto()      │
                                        │  4. dns_cache_put(min_ttl)    │
                                        └───────────────────────────────┘
```

#### `upstream_dns.{h,c}` — 3-Tier Encrypted Resolver
- **Pre-SNTP Bootstrap:** While system clock year < 2024, uses plain UDP/53 (`s_dorm_dns` or `1.1.1.1`) so SNTP can resolve NTP pools and sync time before TLS cert verification begins.
- **Tier 1 — Persistent DoT (TCP/853):** Single persistent `esp_tls_t` connection protected by `s_dot_lock`, verified via `esp_crt_bundle_attach`, SNI `dot_sni` (`cloudflare-dns.com`), 2,500 ms timeout, TCP keepalive (`idle=20s, interval=10s, count=3`), transparent 1-retry reconnect on stale socket, 60 s failure cooldown.
  - Background `dot_ka` task (Core 0, wakes every 15 s) sends a 33-byte `A one.one.one.one` probe if disconnected or idle ≥ 40 s to pre-warm TLS and avoid Cloudflare's ~60 s idle socket closure.
- **Tier 2 — DoH (HTTPS POST/443):** `esp_http_client` POST `application/dns-message` to `doh_url` (`https://1.1.1.1/dns-query`), 4,000 ms timeout, 60 s failure cooldown.
- **Tier 3 — Plain UDP/53 Fallback:** Queries dorm DHCP DNS or `1.1.1.1` (2.5 s timeout).

#### `pixelserv_tls.{h,c}` — Stealth HTTPS Sinkhole (TCP/443)
- **Local Root CA:** Generated once on first boot using TF-PSA-Crypto (`psa_generate_key` SECP256R1 → `mbedtls_pk_copy_from_psa`), self-signed X.509 v3 (`CN=ESP32-S3 AdGuard Local CA,O=ESP32-AdGuard`, `CA:TRUE, pathlen:0`, valid 2024–2034), persisted to `/littlefs/ca_key.pem` and `/littlefs/ca_cert.pem`.
- **Shared Leaf Key & Dynamic SNI Cert Cache:**
  - Single ephemeral ECDSA P-256 leaf keypair generated in RAM at boot (reused across all leaf certs for fast signing).
  - **64-slot PSRAM LRU DER cache** (`cert_cache_slot_t`, ~1 KB/slot) protected by `s_cert_lock`.
  - On TLS ClientHello, `sni_callback` sanitizes SNI, fetches or signs an X.509 v3 DER cert (`SAN=DNS:<host>`, `KU_DIGITAL_SIGNATURE`, `EKU=serverAuth`, validity `now-1d` to `now+365d`), parses it into the worker's per-connection `mbedtls_x509_crt`, and binds it via `mbedtls_ssl_set_hs_own_cert()`.
- **Concurrency:** 1 acceptor task (`pxtls_acc`) listening on TCP/443 → 12-slot `s_conn_q` → 3 worker tasks (`pxtls_w0..2`, Core 0, 10 KB stack each). Each worker owns an isolated `mbedtls_ssl_config`, `mbedtls_pk_context`, `mbedtls_x509_crt`, and `mbedtls_ssl_context` (no shared mutable TLS state).
- **Stealth HTTP Responses:**
  - `OPTIONS` → `204 No Content` with permissive CORS (`Access-Control-Allow-Origin: *`).
  - `.js`/`.mjs` or ad-related path keywords (`adsbygoogle`, `gpt.js`, `show_ads`, `prebid`, `analytics`, `gtm`, `fbevents`, `admiral`, `ads`) → `200 OK` `application/javascript` serving `k_stealth_js` (defines `window.canRunAds=true`, `window.isAdBlockActive=false`, `window.adblock=false`, `window.google_ad_status=1`, stubbed `window.adsbygoogle` & `window.googletag`).
  - Image extensions / `pixel` / `beacon` → `200 OK` `image/gif` (43-byte 1×1 transparent GIF); `.svg` → `image/svg+xml`.
  - Media extensions (`.mp4`, `.m4s`, `.mp3`, `.webm`, `.m3u8`, `.ts`, etc.) → `204 No Content` with CORS headers (prevents decoder errors / retry loops).
  - `.css` → `200 OK` `/* ok */`; `.json` → `200 OK` `{}`; default → `200 OK` empty HTML document; JS stub also defines `window.google.ima` no-op player classes.

---

### 4.3 Configuration, Persistence & Updater (`main/`)

#### `config_store.{h,c}`
- **NVS Namespace `"adguard"`:** Stores `app_config_t` keys: `net_mode`, `sta_ssid`, `sta_pass`, `ap_ssid`, `ap_pass`, `dot_host`, `dot_sni`, `doh_url`, `blk_en`, `bp_can`, `bp_doh`, `bp_h53`, `bp_b853`, `stealth`, `upd_hrs`.
- **LittleFS (`/littlefs`, partition `storage`):**
  - `/littlefs/lists.txt` (default: HaGeZi Pro `https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt` + AdGuard DNS Filter `https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt`)
  - `/littlefs/user_allow.txt`, `/littlefs/user_deny.txt`
  - `/littlefs/ca_key.pem`, `/littlefs/ca_cert.pem` (managed by `pixelserv_tls.c`)
- Writes use atomic `*.tmp` → `unlink()` → `rename()`.

#### `list_updater.{h,c}`
- Background task (`list_updater`, Core 1, 8 KB stack, priority 2) woken either by `list_updater_trigger_now()` or periodic `auto_update_hours` timer (default 24 h).
- **Memory-Safe Streaming Pipeline:**
  1. Waits up to 20 s for `net_manager_has_uplink()` and SNTP clock ≥ 2024.
  2. Dynamically caps staging allocation: `deny_cap = min(FILTER_MAX_DENY_HASHES, (largest_free_psram - allow_bytes - 512 KB) / 8)` so ≥ 512 KB PSRAM always remains free for TLS/runtime.
  3. Streams each URL with `Accept-Encoding: identity` in 4 KB chunks (`esp_http_client_read`), parses line-by-line, hashes directly to PSRAM staging buffers, and calls `taskYIELD()` per chunk.
  4. Runs `filter_engine_sort_dedup_u64()` **incrementally after each list** so overlapping lists (e.g., HaGeZi Pro + AdGuard DNS) collapse duplicates before downloading the next list.
  5. Calls `filter_engine_commit_staging(&st.deny_buf, ...)` (zero-copy handoff + chunked Flash write) and `dns_cache_flush()`.
  - *Note:* In `list_updater_task`, the automatic periodic trigger checks `net_manager_is_sta_connected()` (Mode A/C), whereas manual trigger (`POST /api/lists/update`) and initial boot sync (`initial_sync_task`) use `net_manager_has_uplink()` (Modes A, B, and C). *(If auto-updates on Mode B are desired later, update line 330 of `main/list_updater.c` from `net_manager_is_sta_connected()` to `net_manager_has_uplink()`.)*

---

### 4.4 Embedded Web Server & UI (`main/ui/`)

#### `web_server.{h,c}` (Port 80, Core 1, 8 KB stack, `max_uri_handlers = 20`)
- Serves gzipped `index.html.gz` at `GET /`. **Important:** Whenever `main/ui/index.html` is edited, it MUST be re-compressed to `main/ui/index.html.gz` (`gzip -9 -c main/ui/index.html > main/ui/index.html.gz`); `tools/verify_project.py` enforces exact equality.
- **Port-80 Stealth Fallback:** Registered `HTTPD_404_NOT_FOUND` handler checks the HTTP `Host` header — local management hosts are matched case-insensitively/exact (`10.53.0.1`, `192.168.4.1`, `adguard.local`, `localhost`, active local IP); non-management requests get `204` for media, 1×1 GIF for image/pixel/beacon paths, `{}` JSON, CSS, `pixelserv_stealth_js_stub()` JS, or empty HTML instead of 404.
- **WebSocket Live Log (`/ws/logs`):** Tracks up to 4 clients (`s_ws_fds`), marshals log entries asynchronously onto the `httpd` task via `httpd_queue_work()` so DNS tasks never block on HTTP sockets.

#### Complete HTTP & WebSocket API Contract

| Method | Endpoint | Purpose / Payload |
| :--- | :--- | :--- |
| `GET` | `/` | Serves gzipped AdGuard-Lite SPA (`index.html.gz`) |
| `GET` | `/ca.crt` | Downloads local Root CA PEM (`esp32-adguard-ca.crt`) |
| `GET` | `/ws/logs` | WebSocket live stream of `query_log_entry_t` JSON objects |
| `GET` | `/api/status` | Full telemetry: `enabled`, `pause_rem_sec`, `mode`, `sta_ip`, `local_ip`, `sta_connected`, `upstream`, `deny_rules`, `allow_rules`, `user_deny`, `user_allow`, `last_updated`, `total`, `blocked`, `cname_blocked`, `cached`, `bypass_blocked`, `free_sram_kb`, `free_psram_kb`, `stealth_sinkhole`, `sinkhole_hits`, `certs_cached`, `updater{running, lists_total, lists_done, rules_parsed, msg}` |
| `POST` | `/api/toggle` | `{"enabled": bool}` or `{"pause_sec": int}` (flushes DNS cache) |
| `GET` | `/api/logs` | Returns last 100 query log entries as JSON array |
| `POST` | `/api/rules/quick` | `{"action": "allow"|"block", "domain": "..."}` — updates memory, LittleFS, and evicts domain from DNS cache |
| `GET` / `POST` | `/api/rules/custom` | Read/overwrite `{"allow": "...", "deny": "..."}` text blobs (reloads user rules & flushes cache) |
| `GET` / `POST` | `/api/lists` | Read/overwrite `{"urls": "..."}` (`lists.txt`) + returns `updater` status |
| `POST` | `/api/lists/update` | Triggers asynchronous `list_updater` cycle |
| `GET` / `POST` | `/api/config` | Read/write `app_config_t` fields (empty `sta_pass`/`ap_pass` keeps existing secret); applies bypass flags immediately; network mode/Wi-Fi changes take effect after reboot |
| `POST` | `/api/reboot` | Schedules `esp_restart()` after 600 ms |

---

## 5. FreeRTOS Task & Core Pinning Map

| Task Name | Core | Priority | Stack | Owner Module | Role |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `dns_rx` | 1 | 10 | 6,144 B | `dns_server.c` | UDP/53 fast path (filter + cache + job enqueue) |
| `dns_wrk_0`, `dns_wrk_1` | 1 | 6 | 10,240 B | `dns_server.c` | Upstream DoT/DoH/UDP resolution + CNAME uncloaking |
| `httpd` | 1 | 5 (def) | 8,192 B | `web_server.c` | Port-80 REST API, SPA, WebSocket broadcast, HTTP sinkhole |
| `pxtls_acc` | 0 | 3 | 3,072 B | `pixelserv_tls.c` | TCP/443 `accept()` loop |
| `pxtls_w0..2` (×3) | 0 | 3 | 10,240 B | `pixelserv_tls.c` | Per-connection TLS handshake (SNI cert gen) + stealth HTTP stub |
| `dot_ka` | 0 | 2 | 6,144 B | `upstream_dns.c` | 40 s idle DoT keepalive probe |
| `list_updater` | 1 | 2 | 8,192 B | `list_updater.c` | Streaming HTTPS list download, dedup, zero-copy commit, Flash save |
| `boot_btn` | 1 | 1 | 2,560 B | `main.c` | GPIO0 5-second hold factory network reset to Mode A |
| `init_sync` (one-shot) | 1 | 1 | 3,072 B | `main.c` | First-boot initial list download if Flash `filter_db` is empty |

*(ESP-IDF system tasks — Wi-Fi, lwIP `tiT`, TinyUSB — run primarily on Core 0.)*

---

## 6. Host Linux Integration (Fedora Workstation, Mode B Plug-and-Play)

For Mode B (`USB-NCM DNS` with USB Reverse-NAT) to work automatically across **any** Wi-Fi network without touching ESP32 Wi-Fi credentials, three host-side pieces are configured permanently on the user's Fedora machine:

1. **NetworkManager Profile `ESP32-AdGuard` (with a generated UUID):**
   - Bound to the USB-NCM host MAC with `connection.interface-name ""` (works regardless of USB port / interface name such as `enpXs0fXuY`).
   - `connection.autoconnect yes`, `autoconnect-priority 10`.
   - `ipv4.method auto` (receives `10.53.0.2/24`, DNS `10.53.0.1`, no default route from ESP32 DHCP).
   - `ipv4.never-default yes` (internet traffic always stays on host Wi-Fi/Ethernet).
   - `ipv4.dns-search "~."` and `ipv4.dns-priority -50` (causes `systemd-resolved` to route **all** DNS queries exclusively to `10.53.0.1` whenever plugged in, and immediately revert to Wi-Fi DNS on unplug).
   - `ipv4.forwarding yes`, `ipv6.method disabled`.
   - *Design Note:* Do **not** use `ipv4.method shared`; NetworkManager forbids combining `ipv4.method shared` with `ipv4.dns` / DNS override properties.
2. **Firewalld Permanent Masquerade (`FedoraWorkstation` zone):**
   - Rich rule: `rule family="ipv4" source address="10.53.0.0/24" masquerade` (permanent + runtime; also enables `net.ipv4.ip_forward = 1`).
   - Allows the ESP32 (`10.53.0.1`, gateway `10.53.0.2`) to reach `1.1.1.1:853`, `pool.ntp.org`, and GitHub/AdGuard HTTPS blocklists through whatever Wi-Fi or Ethernet interface the laptop is currently using.
3. **Trusted Local Root CA (for Stealth HTTPS Sinkhole):**
   - Exported from `http://10.53.0.1/ca.crt` → `/etc/pki/ca-trust/source/anchors/esp32-adguard-ca.crt` + `sudo update-ca-trust extract`.
   - Trusted system-wide by `curl`, Firefox (when using system roots), and native Fedora apps. Chromium/Chrome/Brave profiles using NSS DB (`~/.pki/nssdb`) can additionally import it via `certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "ESP32-S3 AdGuard Local CA" -i /etc/pki/ca-trust/source/anchors/esp32-adguard-ca.crt`.

---

## 7. Build, Verify & Flash Workflow

### Static Verification & Build
```bash
cd /path/to/esp32-adguard

# If main/ui/index.html was modified, ALWAYS re-gzip first:
gzip -9 -c main/ui/index.html > main/ui/index.html.gz

# Run static verification suite (CMake, partitions, gzip match, API routes, headers):
python3 tools/verify_project.py

# Build firmware with ESP-IDF v6.3-dev:
source ~/esp/esp-idf/export.sh
idf.py build
```

### Flashing Procedure (Mode B Active)
Because Mode B uses the native USB-OTG port for TinyUSB CDC-NCM (`303a:4000`), there is no active serial console while firmware is running. To flash:
1. Ensure cable is in the **USB/OTG** port (not COM/UART).
2. Put ESP32-S3 into ROM Download Mode: hold **`BOOT`**, tap **`RST`**, release **`BOOT`** (enumerates as `303a:1001` on `/dev/ttyACM0`).
3. If `/dev/ttyACM0` has `Permission denied` (before user relogs for `dialout` group), ask the user to run `sudo chmod 666 /dev/ttyACM0`.
4. Flash:
   ```bash
   source ~/esp/esp-idf/export.sh
   idf.py -p /dev/ttyACM0 flash
   ```
5. Tap **`RST`** on the board to exit ROM download mode and boot into USB-NCM mode (`http://10.53.0.1`).

### Live Smoke-Test Commands
```bash
# 1. Telemetry & rule count check
curl -s http://10.53.0.1/api/status | python3 -m json.tool

# 2. DNS sinkhole & canary verification
resolvectl query pagead2.googlesyndication.com   # -> 10.53.0.1 (stealth_sinkhole=true)
resolvectl query fundingchoicesmessages.google.com # -> 10.53.0.1
resolvectl query use-application-dns.net         # -> NXDOMAIN (canary)

# 3. Trusted Pixelserv-TLS stealth HTTPS verification (zero -k flag!)
curl -sS -i https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js
# Expect: HTTP/1.1 200 OK + k_stealth_js stub

# 4. Normal internet unaffected (zero MITM of allowed domains)
curl -sS -I https://example.com
```

---

## 8. Key Engineering Gotchas & Invariants for Future Agents

1. **ESP-IDF v6.3 / mbedTLS 4.0 / GCC 16 API Differences:**
   - `esp_tls_cfg_t` takes `.keep_alive_cfg = (tls_keep_alive_cfg_t *)&ka` (not `.keep_alive_enable`).
   - `mbedtls_pk_copy_from_psa()` copies full ECDSA keypairs; `mbedtls_x509write_crt_der()` writes **right-aligned** to the end of its buffer and takes **no** RNG callback arguments in mbedTLS 4.0.
   - GCC 16 treats `snprintf` format truncation as an error (`-Werror=format-truncation`); use `strftime()` for date/time formatting.
2. **Never Allocate `filter_db` Before Fixed PSRAM Buffers:** Keep `filter_engine_load_flash()` at the end of `app_main()` so the ~7 MB top PSRAM arena stays contiguous for repeat list updates.
3. **Never Hold `s_lock` or Do Monolithic Flash Erases During `filter_engine_save_flash()`:** Erasing >2 MB in one `esp_partition_erase_range()` call triggers the 5 s TWDT reboot. Keep 64 KB chunking + `vTaskDelay()` yields + header-written-last ordering.
4. **Never Duplicate `s_deny_hashes` on Commit:** `filter_engine_commit_staging()` uses zero-copy pointer ownership transfer (`heap_caps_realloc` shrink + pointer swap) so two ~3 MB arrays never coexist in PSRAM during commit.
5. **Keep `tools/verify_project.py` Updated:** Any new ESP-IDF/mbedTLS system `#include` added to `main/` must be present in `verify_project.py`'s known-headers whitelist, and `main/ui/index.html.gz` must always match `main/ui/index.html`.
6. **Current Live Device State:** Firmware `0x135ba0` flashed and running in Mode B (`USB-NCM DNS`), `blocking_enabled = true`, `stealth_sinkhole = true`, `upstream = DoT (853)`, **364,076 deny / 204 allow** rules persisted in Flash (`filter_db`), free SRAM ~163 KB / free PSRAM ~4.24 MB, persistent Root CA in LittleFS (`/littlefs/ca_*.pem`).

## 9. Adblock Capability & Known Limits (DNS-Only)
- **Curated 166-domain benchmark** (Google ads, ad-safety/measurement, ad exchanges, mobile ad SDKs, social/tracking pixels, anti-adblock scripts, cryptomining, smart-TV/streaming ads, Chinese ad networks): **130/166 (78.3%)** before → **148/166 (89.2%)** after new parser + `$badfilter` + 34 builtins. Default config blocks ads, anti-adblock nags, telemetry pixels, and smart-TV home-screen ad endpoints.
- **Intentionally not blocked at DNS level:** `googletagmanager.com`, `connect.facebook.net`, `adjust.com`, `appsflyer.com`, `onesignal.com`, `clevertap.com`, `singular.net`, `adobedtm.com`, `inmobi.com` — widely used for analytics/SDK/login/push/attribution; blocking them breaks normal sites/apps. Users can add explicit user-deny rules if desired.
- **Fundamental DNS limitations:** YouTube in-stream ads and Twitch/Hulu/Spotify/Disney/Prime video ads stitched into the same CDN stream (e.g. `googlevideo.com`) cannot be removed by DNS without breaking content playback. `imasdk.googleapis.com` is sinkholed (with an `Ima` JS stub) for web players; players that require the real SDK during setup may still fail unless they tolerate the stub.
- **Dead/NXDOMAIN entries** in curated streaming list (`ad.hulu.com`, `countess.twitch.tv`, `lgad.cjpowercast.com`, `ads.philips.com`, `ads.zeasn.tv`, `ads.vidaa.com`, `ads.disneyplus.com`, `tvads.amazon.com`) do not resolve; no DNS rule can block freed endpoints.
