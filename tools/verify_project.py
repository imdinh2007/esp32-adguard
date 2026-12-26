#!/usr/bin/env python3
"""Static verification suite for the ESP32-S3 Embedded AdGuard ESP-IDF project."""

import gzip
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAIN = ROOT / "main"
ERRORS = []
WARNINGS = []


def fail(msg):
    ERRORS.append(msg)


def warn(msg):
    WARNINGS.append(msg)


def check_cmake_files():
    cmake_txt = (MAIN / "CMakeLists.txt").read_text(encoding="utf-8")
    srcs = re.findall(r'"([^"]+\.c)"', cmake_txt)
    embeds = re.findall(r'"([^"]+\.gz)"', cmake_txt)
    if not srcs:
        fail("main/CMakeLists.txt has no SRCS entries")
    for s in srcs:
        if not (MAIN / s).is_file():
            fail(f"Missing SRCS file: main/{s}")
    for e in embeds:
        if not (MAIN / e).is_file():
            fail(f"Missing EMBED_FILES asset: main/{e}")

    # Verify every .c file under main/ is registered
    actual_c = {str(p.relative_to(MAIN)).replace("\\", "/") for p in MAIN.rglob("*.c")}
    missing_reg = actual_c - set(srcs)
    if missing_reg:
        fail(f"Unregistered .c files in main/: {sorted(missing_reg)}")


def check_partitions():
    lines = (ROOT / "partitions.csv").read_text(encoding="utf-8").splitlines()
    parts = []
    for ln in lines:
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        cols = [c.strip() for c in ln.split(",")]
        if len(cols) < 5:
            fail(f"Invalid partitions.csv row: {ln}")
            continue
        name, ptype, subtype, off_s, sz_s = cols[:5]
        off = int(off_s, 16)
        sz = int(sz_s, 16)
        if ptype == "app" and (off % 0x10000 != 0):
            fail(f"App partition '{name}' offset {hex(off)} not 64KB aligned")
        if off % 0x1000 != 0 or sz % 0x1000 != 0:
            fail(f"Partition '{name}' offset/size not 4KB aligned")
        parts.append((name, off, off + sz, ptype, subtype))

    parts.sort(key=lambda x: x[1])
    for i in range(1, len(parts)):
        prev_name, _, prev_end, _, _ = parts[i - 1]
        cur_name, cur_start, _, _, _ = parts[i]
        if cur_start < prev_end:
            fail(f"Partition overlap: '{prev_name}' ends {hex(prev_end)} > '{cur_name}' starts {hex(cur_start)}")

    flash_limit = 0x1000000  # 16 MB (N16R8)
    if parts and parts[-1][2] > flash_limit:
        fail(f"Partitions exceed 16 MB flash: end={hex(parts[-1][2])}")
    else:
        print(f"[OK] partitions.csv valid: {len(parts)} partitions, end={hex(parts[-1][2])} / {hex(flash_limit)}")


def check_gzip_asset():
    html = (MAIN / "ui" / "index.html").read_bytes()
    gz = (MAIN / "ui" / "index.html.gz").read_bytes()
    decompressed = gzip.decompress(gz)
    if decompressed != html:
        fail("main/ui/index.html.gz does not match main/ui/index.html")
    else:
        print(f"[OK] index.html.gz verified: {len(html)} B raw -> {len(gz)} B gz ({len(gz)*100/len(html):.1f}%)")


def check_api_routes():
    html = (MAIN / "ui" / "index.html").read_text(encoding="utf-8")
    ws_c = (MAIN / "ui" / "web_server.c").read_text(encoding="utf-8")

    html_apis = set(re.findall(r"api\('(/api/[^']+)'", html))
    if "/ws/logs" in html:
        html_apis.add("/ws/logs")
    srv_uris = set(re.findall(r'\.uri\s*=\s*"([^"]+)"', ws_c))

    missing = html_apis - srv_uris
    if missing:
        fail(f"UI calls unregistered routes: {sorted(missing)}")
    else:
        print(f"[OK] All {len(html_apis)} UI routes match web_server.c handlers")


def strip_c_comments_and_strings(src):
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                i += 1
            i += 2
        elif c in ('"', "'"):
            q = c
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2
                    continue
                if src[i] == q:
                    i += 1
                    break
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def check_c_files():
    include_dirs = [MAIN, MAIN / "core", MAIN / "net", MAIN / "ui"]
    all_c_h = sorted(list(MAIN.rglob("*.c")) + list(MAIN.rglob("*.h")))

    for path in all_c_h:
        raw = path.read_text(encoding="utf-8")
        rel = path.relative_to(ROOT)

        # Header include guard check
        if path.suffix == ".h":
            guard = re.search(r"#ifndef\s+([A-Z0-9_]+)\s*\n#define\s+\1\b", raw)
            if not guard:
                fail(f"Missing/mismatched include guard in {rel}")

        # Brace & paren balance after stripping comments/strings
        clean = strip_c_comments_and_strings(raw)
        if clean.count("{") != clean.count("}"):
            fail(f"Unbalanced braces in {rel}: {{={clean.count('{')} }}={clean.count('}')}")
        if clean.count("(") != clean.count(")"):
            fail(f"Unbalanced parens in {rel}: (={clean.count('(')} )={clean.count(')')}")

        # Resolve local #include "..."
        for inc in re.findall(r'^\s*#include\s+"([^"]+)"', raw, flags=re.MULTILINE):
            # Known ESP-IDF / external component headers
            if inc in (
                "cJSON.h", "esp_err.h", "esp_log.h", "esp_timer.h", "esp_system.h",
                "esp_heap_caps.h", "esp_partition.h", "esp_rom_crc.h", "esp_littlefs.h",
                "esp_crt_bundle.h", "esp_http_client.h", "esp_http_server.h",
                "esp_event.h", "esp_mac.h", "esp_netif.h", "esp_netif_net_stack.h",
                "esp_sntp.h", "esp_wifi.h", "esp_tls.h", "nvs.h", "nvs_flash.h",
                "mdns.h", "tinyusb.h", "tinyusb_net.h", "driver/gpio.h", "esp_random.h",
                "psa/crypto.h", "mbedtls/asn1.h", "mbedtls/error.h", "mbedtls/oid.h",
                "mbedtls/pk.h", "mbedtls/ssl.h", "mbedtls/x509.h", "mbedtls/x509_crt.h",
                "freertos/FreeRTOS.h", "freertos/semphr.h", "freertos/task.h",
                "freertos/queue.h", "freertos/portmacro.h",
                "lwip/err.h", "lwip/ip4_addr.h", "lwip/inet.h", "lwip/netif.h",
                "lwip/pbuf.h", "lwip/dns.h", "lwip/apps/dhcpserver.h",
                "dhcpserver/dhcpserver.h",
            ):
                continue
            found = (path.parent / inc).is_file() or any((d / inc).is_file() for d in include_dirs)
            if not found:
                fail(f"Unresolved local include \"{inc}\" in {rel}")

    print(f"[OK] Checked {len(all_c_h)} C/H source files (guards, braces, parens, local includes)")


# ---- Reference XXH64 test vector verification ----
P1 = 11400714785074694791
P2 = 14029467366897019727
P3 = 1609587929392839161
P4 = 9650029242287828579
P5 = 2870177450012600261
M64 = (1 << 64) - 1


def _rotl(x, r):
    return ((x << r) | (x >> (64 - r))) & M64


def _round(acc, inp):
    acc = (acc + inp * P2) & M64
    acc = _rotl(acc, 31)
    return (acc * P1) & M64


def _mround(acc, val):
    acc ^= _round(0, val)
    return (acc * P1 + P4) & M64


def xxh64_ref(data: bytes, seed: int = 0) -> int:
    n = len(data)
    i = 0
    if n >= 32:
        v1 = (seed + P1 + P2) & M64
        v2 = (seed + P2) & M64
        v3 = seed & M64
        v4 = (seed - P1) & M64
        while i <= n - 32:
            v1 = _round(v1, int.from_bytes(data[i:i+8], "little")); i += 8
            v2 = _round(v2, int.from_bytes(data[i:i+8], "little")); i += 8
            v3 = _round(v3, int.from_bytes(data[i:i+8], "little")); i += 8
            v4 = _round(v4, int.from_bytes(data[i:i+8], "little")); i += 8
        h = (_rotl(v1, 1) + _rotl(v2, 7) + _rotl(v3, 12) + _rotl(v4, 18)) & M64
        h = _mround(h, v1)
        h = _mround(h, v2)
        h = _mround(h, v3)
        h = _mround(h, v4)
    else:
        h = (seed + P5) & M64
    h = (h + n) & M64
    while i + 8 <= n:
        h ^= _round(0, int.from_bytes(data[i:i+8], "little"))
        h = (_rotl(h, 27) * P1 + P4) & M64
        i += 8
    if i + 4 <= n:
        h ^= (int.from_bytes(data[i:i+4], "little") * P1) & M64
        h = (_rotl(h, 23) * P2 + P3) & M64
        i += 4
    while i < n:
        h ^= (data[i] * P5) & M64
        h = (_rotl(h, 11) * P1) & M64
        i += 1
    h ^= h >> 33
    h = (h * P2) & M64
    h ^= h >> 29
    h = (h * P3) & M64
    h ^= h >> 32
    return h


def check_xxh64_constants_and_vectors():
    hdr = (MAIN / "core" / "xxhash64.h").read_text(encoding="utf-8")
    expected_primes = [P1, P2, P3, P4, P5]
    for idx, p in enumerate(expected_primes, start=1):
        if f"#define XXH_PRIME64_{idx} {p}ULL" not in hdr:
            fail(f"XXH_PRIME64_{idx} mismatch in xxhash64.h")

    # Official XXH64 canonical test vectors (seed=0)
    vectors = {
        b"": 0xEF46DB3751D8E999,
        b"a": 0xD24EC4F1A98C6E5B,
        b"abc": 0x44BC2CF5AD770999,
        b"abcdefghijklmnopqrstuvwxyz": 0xCFE1F278FA89835C,
        b"The quick brown fox jumps over the lazy dog": 0x0B242D361FDA71BC,
    }
    for msg, exp in vectors.items():
        got = xxh64_ref(msg, 0)
        if got != exp:
            fail(f"XXH64 vector mismatch for {msg!r}: got {hex(got)}, exp {hex(exp)}")
    print(f"[OK] XXH64 primes match header and all {len(vectors)} canonical vectors pass")


def check_rule_parser_spec():
    # Mirror exact rules from filter_engine.c::filter_parse_line
    c_src = (MAIN / "core" / "filter_engine.c").read_text(encoding="utf-8")
    for token in (
        'line[0] == \'@\' && line[1] == \'@\'',
        'bool double_pipe = (p + 1 < end && p[1] == \'|\')',
        'parse_adblock_pipe_syntax',
        'filter_parse_badfilter',
        'strncmp(tok, "0.0.0.0", 7)',
        'strncmp(tok, "127.0.0.1", 9)',
        'use-application-dns.net',
        'mask.icloud.com',
        '_dns.resolver.arpa',
        'dns.google',
        'cloudflare-dns.com',
    ):
        if token not in c_src:
            fail(f"Expected rule/canary pattern missing in filter_engine.c: {token}")
    print("[OK] filter_engine.c rule-parser & canary/DoH tables verified")


def check_esp_idf_pitfalls():
    up_c = (MAIN / "net" / "upstream_dns.c").read_text(encoding="utf-8")
    net_c = (MAIN / "net" / "net_manager.c").read_text(encoding="utf-8")
    ws_c = (MAIN / "ui" / "web_server.c").read_text(encoding="utf-8")
    cmake = (MAIN / "CMakeLists.txt").read_text(encoding="utf-8")

    if "LWIP_HOOK_FILENAME" in cmake:
        fail("LWIP_HOOK_FILENAME should not be redefined in main/CMakeLists.txt")
    if "esp_tls_conn_new_sync(cfg->dot_host, (int)strlen(cfg->dot_host),\n                                    853, &tcfg, tls)" not in up_c:
        fail("esp_tls_conn_new_sync signature mismatch in upstream_dns.c")
    if "tinyusb_net_init(TINYUSB_USBDEV_0, &net_cfg)" not in net_c:
        fail("tinyusb_net_init should pass TINYUSB_USBDEV_0 for esp_tinyusb ^1.7.0")
    if "ESP_NETIF_ROUTER_SOLICITATION_ADDRESS" not in net_c:
        fail("USB-NCM missing Option 3 disable call")
    if "httpd_queue_work" not in ws_c:
        fail("web_server.c should route WS broadcasts via httpd_queue_work")
    print("[OK] ESP-IDF v5.x API & pitfall checks passed")


def main():
    check_cmake_files()
    check_partitions()
    check_gzip_asset()
    check_api_routes()
    check_c_files()
    check_xxh64_constants_and_vectors()
    check_rule_parser_spec()
    check_esp_idf_pitfalls()

    for w in WARNINGS:
        print(f"[WARN] {w}")
    if ERRORS:
        print("\nFAILED:")
        for e in ERRORS:
            print(f"  - {e}")
        sys.exit(1)
    print("\nALL STATIC CHECKS PASSED!")


if __name__ == "__main__":
    main()
