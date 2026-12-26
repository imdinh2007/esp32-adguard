#!/usr/bin/env bash
set -euo pipefail

# Full one-time host setup for ESP32-S3 Embedded AdGuard — Mode B (USB-NCM DNS + Reverse-NAT)
# Checks prerequisites, installs missing dependencies, configures NetworkManager + NAT + CA trust,
# diagnoses common USB port issues, and runs live verification checks.
#
# Usage:
#   ./tools/setup_linux_mode_b.sh [OPTIONS] [MAC_ADDRESS]
#
# Options:
#   --skip-ca     Skip downloading/installing the local Root CA certificate
#   --no-install  Do not auto-install missing OS packages (check only)
#   --uninstall   Remove NetworkManager profile, firewall rule, and installed CA cert
#   -h, --help    Show this help message

CON_NAME="ESP32-AdGuard"
MAC_ADDR="16:C1:9F:CE:EF:87"
ESP_IP="10.53.0.1"
SUBNET="10.53.0.0/24"
CA_NAME="ESP32-S3 AdGuard Local CA"
SKIP_CA=0
NO_INSTALL=0
UNINSTALL=0

for arg in "$@"; do
    case "$arg" in
        --skip-ca)    SKIP_CA=1 ;;
        --no-install) NO_INSTALL=1 ;;
        --uninstall)  UNINSTALL=1 ;;
        -h|--help)
            sed -n '4,15p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            MAC_ADDR="$arg"
            ;;
    esac
done

log_info() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
log_ok()   { printf '\033[1;32m[OK]\033[0m %s\n' "$*"; }
log_warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*" >&2; }
log_err()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; }

detect_pkg_mgr() {
    if command -v dnf >/dev/null 2>&1; then
        echo "dnf"
    elif command -v apt-get >/dev/null 2>&1; then
        echo "apt"
    elif command -v pacman >/dev/null 2>&1; then
        echo "pacman"
    elif command -v zypper >/dev/null 2>&1; then
        echo "zypper"
    else
        echo "unknown"
    fi
}

PKG_MGR="$(detect_pkg_mgr)"

pkg_install() {
    local pkgs=("$@")
    if [[ "${#pkgs[@]}" -eq 0 ]]; then
        return 0
    fi
    if [[ "$NO_INSTALL" -eq 1 ]]; then
        log_warn "Missing packages (skipped due to --no-install): ${pkgs[*]}"
        return 1
    fi
    log_info "Installing dependencies (${PKG_MGR}): ${pkgs[*]}"
    case "$PKG_MGR" in
        dnf)
            sudo dnf install -y "${pkgs[@]}"
            ;;
        apt)
            sudo apt-get update -qq
            sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}"
            ;;
        pacman)
            sudo pacman -S --needed --noconfirm "${pkgs[@]}"
            ;;
        zypper)
            sudo zypper --non-interactive install "${pkgs[@]}"
            ;;
        *)
            log_err "Unsupported package manager. Please install manually: ${pkgs[*]}"
            return 1
            ;;
    esac
}

ensure_prerequisites() {
    log_info "Checking prerequisites (package manager: $PKG_MGR)..."
    local to_install=()

    if ! command -v nmcli >/dev/null 2>&1; then
        case "$PKG_MGR" in
            dnf|pacman|zypper) to_install+=("NetworkManager") ;;
            apt)               to_install+=("network-manager") ;;
        esac
    fi
    if ! command -v curl >/dev/null 2>&1; then
        to_install+=("curl")
    fi
    if ! command -v ip >/dev/null 2>&1; then
        case "$PKG_MGR" in
            dnf|apt|zypper) to_install+=("iproute2") ;;
            pacman)         to_install+=("iproute2") ;;
        esac
    fi
    if ! command -v lsusb >/dev/null 2>&1; then
        to_install+=("usbutils")
    fi
    if ! command -v update-ca-trust >/dev/null 2>&1 && ! command -v update-ca-certificates >/dev/null 2>&1; then
        to_install+=("ca-certificates")
    fi
    if ! command -v certutil >/dev/null 2>&1; then
        case "$PKG_MGR" in
            dnf)           to_install+=("nss-tools") ;;
            apt)           to_install+=("libnss3-tools") ;;
            pacman)        to_install+=("nss") ;;
            zypper)        to_install+=("mozilla-nss-tools") ;;
        esac
    fi
    if ! command -v firewall-cmd >/dev/null 2>&1 && ! command -v iptables >/dev/null 2>&1; then
        case "$PKG_MGR" in
            dnf)    to_install+=("firewalld") ;;
            apt)    to_install+=("iptables") ;;
            pacman) to_install+=("iptables") ;;
            zypper) to_install+=("firewalld") ;;
        esac
    fi
    if ! command -v python3 >/dev/null 2>&1; then
        to_install+=("python3")
    fi

    if [[ "${#to_install[@]}" -gt 0 ]]; then
        pkg_install "${to_install[@]}" || true
    fi

    # Verify essential tools exist
    for cmd in nmcli curl; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            log_err "Required command '$cmd' is still missing. Aborting."
            exit 1
        fi
    done

    # Ensure NetworkManager service is enabled and running
    if command -v systemctl >/dev/null 2>&1; then
        if ! systemctl is-active --quiet NetworkManager; then
            log_info "Starting and enabling NetworkManager service..."
            sudo systemctl enable --now NetworkManager
        fi
    fi

    # Ensure firewalld is running if installed
    if command -v firewall-cmd >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1; then
        if ! systemctl is-active --quiet firewalld; then
            log_warn "firewalld is installed but not running (will check iptables fallback if needed)."
        fi
    fi

    log_ok "Prerequisites verified."
}

check_usb_device() {
    if ! command -v lsusb >/dev/null 2>&1; then
        return 0
    fi
    local usb_out
    usb_out="$(lsusb 2>/dev/null || true)"
    if echo "$usb_out" | grep -qi "303a:4000"; then
        log_ok "Detected ESP32-S3 in Mode B USB-NCM mode (303a:4000)."
    elif echo "$usb_out" | grep -qi "303a:1001"; then
        log_warn "ESP32-S3 is currently in ROM download mode (303a:1001). Tap RST to boot firmware."
    elif echo "$usb_out" | grep -qi "1a86:55d3"; then
        log_warn "Detected CH343 serial bridge (1a86:55d3). You may be plugged into the COM/UART port!"
        log_warn "Move the cable to the native USB/OTG port for Mode B USB-NCM."
    else
        log_warn "ESP32-S3 USB-NCM (303a:4000) not currently detected via lsusb. Profile will still be pre-configured."
    fi
}

do_uninstall() {
    log_info "Removing ESP32-AdGuard Mode B configuration..."

    if command -v nmcli >/dev/null 2>&1; then
        nmcli connection delete "$CON_NAME" >/dev/null 2>&1 && log_ok "Deleted NM profile '$CON_NAME'." || log_warn "NM profile '$CON_NAME' not found."
    fi

    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        sudo firewall-cmd --permanent --remove-rich-rule="rule family=\"ipv4\" source address=\"$SUBNET\" masquerade" >/dev/null 2>&1 || true
        sudo firewall-cmd --reload >/dev/null 2>&1 || true
        log_ok "Removed firewalld masquerade rule for $SUBNET."
    fi

    if [[ -f /etc/pki/ca-trust/source/anchors/esp32-adguard-ca.crt ]]; then
        sudo rm -f /etc/pki/ca-trust/source/anchors/esp32-adguard-ca.crt
        sudo update-ca-trust extract
        log_ok "Removed CA from Fedora/RHEL system trust store."
    fi
    if [[ -f /usr/local/share/ca-certificates/esp32-adguard-ca.crt ]]; then
        sudo rm -f /usr/local/share/ca-certificates/esp32-adguard-ca.crt
        sudo update-ca-certificates
        log_ok "Removed CA from Debian/Ubuntu system trust store."
    fi

    if command -v certutil >/dev/null 2>&1 && [[ -d "$HOME/.pki/nssdb" ]]; then
        certutil -d "sql:$HOME/.pki/nssdb" -D -n "$CA_NAME" >/dev/null 2>&1 && log_ok "Removed CA from ~/.pki/nssdb." || true
    fi

    log_ok "Uninstall complete."
    exit 0
}

wait_for_esp() {
    local max_wait=15
    local i
    for ((i = 1; i <= max_wait; i++)); do
        if curl -fsS --connect-timeout 1 --max-time 2 "http://$ESP_IP/api/status" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}

install_ca_cert() {
    log_info "Fetching local Root CA from http://$ESP_IP/ca.crt..."
    local tmp_ca
    tmp_ca="$(mktemp /tmp/esp32-adguard-ca.XXXXXX.crt)"
    trap 'rm -f "$tmp_ca"' RETURN

    if ! curl -fsS --connect-timeout 3 --max-time 5 "http://$ESP_IP/ca.crt" -o "$tmp_ca"; then
        log_warn "Could not download http://$ESP_IP/ca.crt. Re-run this script after plugging in the ESP32-S3."
        return 1
    fi

    if ! grep -q "BEGIN CERTIFICATE" "$tmp_ca"; then
        log_warn "Downloaded CA file does not look like a valid PEM certificate."
        return 1
    fi

    if [[ -d /etc/pki/ca-trust/source/anchors ]]; then
        sudo cp "$tmp_ca" /etc/pki/ca-trust/source/anchors/esp32-adguard-ca.crt
        sudo chmod 644 /etc/pki/ca-trust/source/anchors/esp32-adguard-ca.crt
        sudo update-ca-trust extract
        log_ok "Installed CA into Fedora/RHEL system trust store."
    elif [[ -d /usr/local/share/ca-certificates ]]; then
        sudo cp "$tmp_ca" /usr/local/share/ca-certificates/esp32-adguard-ca.crt
        sudo chmod 644 /usr/local/share/ca-certificates/esp32-adguard-ca.crt
        sudo update-ca-certificates
        log_ok "Installed CA into Debian/Ubuntu system trust store."
    else
        log_warn "Unknown system CA directory. Install $tmp_ca manually."
    fi

    if command -v certutil >/dev/null 2>&1 && [[ -d "$HOME/.pki/nssdb" ]]; then
        log_info "Importing CA into Chromium/Chrome/Brave NSS DB (~/.pki/nssdb)..."
        certutil -d "sql:$HOME/.pki/nssdb" -D -n "$CA_NAME" >/dev/null 2>&1 || true
        certutil -d "sql:$HOME/.pki/nssdb" -A -t "C,," -n "$CA_NAME" -i "$tmp_ca"
        log_ok "Imported CA into ~/.pki/nssdb (restart browser to apply)."
    fi
}

run_verification() {
    log_info "Running live verification checks..."

    local status_json
    if status_json="$(curl -fsS --connect-timeout 2 --max-time 4 "http://$ESP_IP/api/status" 2>/dev/null)"; then
        if command -v python3 >/dev/null 2>&1; then
            echo "$status_json" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(f"    Mode={d.get(\"mode\")} | Upstream={d.get(\"upstream\")} | Enabled={d.get(\"enabled\")} | Stealth={d.get(\"stealth_sinkhole\")}")
print(f"    Rules: {d.get(\"deny_rules\")} deny, {d.get(\"allow_rules\")} allow | Free SRAM={d.get(\"free_sram_kb\")} KB | PSRAM={d.get(\"free_psram_kb\")} KB")
'
        fi
        log_ok "Device API reachable at http://$ESP_IP/api/status."
    else
        log_warn "Device API not reachable yet (plug ESP32-S3 into USB/OTG port)."
        return 0
    fi

    if command -v resolvectl >/dev/null 2>&1; then
        local q_out
        if q_out="$(resolvectl query pagead2.googlesyndication.com 2>/dev/null | head -n 1)"; then
            log_ok "DNS test: $q_out"
        else
            log_warn "resolvectl query failed (check 'resolvectl status')."
        fi
    fi

    if [[ "$SKIP_CA" -eq 0 ]]; then
        if curl -fsS --connect-timeout 3 --max-time 5 -o /dev/null "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js" 2>/dev/null; then
            log_ok "Trusted HTTPS stealth sinkhole verified (zero TLS warnings)."
        else
            log_warn "HTTPS sinkhole check did not succeed (may be disabled or browser/CA store needs reload)."
        fi
    fi
}

# ---- Main ----

if [[ "$UNINSTALL" -eq 1 ]]; then
    do_uninstall
fi

ensure_prerequisites
check_usb_device

log_info "Configuring NetworkManager profile '$CON_NAME' (MAC: $MAC_ADDR)..."
if nmcli connection show "$CON_NAME" >/dev/null 2>&1; then
    nmcli connection modify "$CON_NAME" \
        802-3-ethernet.mac-address "$MAC_ADDR" \
        connection.interface-name "" \
        connection.autoconnect yes \
        connection.autoconnect-priority 10 \
        ipv4.method auto \
        ipv4.never-default yes \
        ipv4.dns-search "~." \
        ipv4.dns-priority -50 \
        ipv4.forwarding yes \
        ipv6.method disabled
    log_ok "Updated existing NetworkManager profile '$CON_NAME'."
else
    nmcli connection add type ethernet con-name "$CON_NAME" \
        802-3-ethernet.mac-address "$MAC_ADDR" \
        connection.interface-name "" \
        connection.autoconnect yes \
        connection.autoconnect-priority 10 \
        ipv4.method auto \
        ipv4.never-default yes \
        ipv4.dns-search "~." \
        ipv4.dns-priority -50 \
        ipv4.forwarding yes \
        ipv6.method disabled >/dev/null
    log_ok "Created NetworkManager profile '$CON_NAME'."
fi

log_info "Configuring IPv4 reverse-NAT masquerading for $SUBNET..."
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
    sudo firewall-cmd --permanent --add-rich-rule="rule family=\"ipv4\" source address=\"$SUBNET\" masquerade" >/dev/null
    sudo firewall-cmd --reload >/dev/null
    log_ok "firewalld permanent masquerade rule applied."
elif command -v iptables >/dev/null 2>&1; then
    sudo sysctl -w net.ipv4.ip_forward=1 >/dev/null
    sudo iptables -t nat -C POSTROUTING -s "$SUBNET" -j MASQUERADE 2>/dev/null || \
        sudo iptables -t nat -A POSTROUTING -s "$SUBNET" -j MASQUERADE
    sudo iptables -C FORWARD -s "$SUBNET" -j ACCEPT 2>/dev/null || \
        sudo iptables -A FORWARD -s "$SUBNET" -j ACCEPT
    sudo iptables -C FORWARD -d "$SUBNET" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
        sudo iptables -A FORWARD -d "$SUBNET" -m state --state RELATED,ESTABLISHED -j ACCEPT
    log_ok "Applied runtime iptables masquerade rule (consider persisting via iptables-persistent / netfilter-persistent)."
else
    log_warn "No supported firewall tool found. Enable IPv4 forwarding & NAT masquerade for $SUBNET manually."
fi

log_info "Bringing up '$CON_NAME'..."
if nmcli connection up "$CON_NAME" >/dev/null 2>&1; then
    log_ok "Connection '$CON_NAME' is active."
else
    log_warn "Could not activate '$CON_NAME' right now (it will auto-connect as soon as you plug in the ESP32-S3)."
fi

if wait_for_esp; then
    log_ok "ESP32-S3 responded at http://$ESP_IP."
    if [[ "$SKIP_CA" -eq 0 ]]; then
        install_ca_cert || true
    fi
    run_verification
else
    log_warn "ESP32-S3 did not respond at http://$ESP_IP within 15s."
    log_warn "Once plugged into its USB/OTG port, re-run with no flags to install the CA and verify."
fi

echo ""
log_ok "Setup complete! Dashboard: http://$ESP_IP"
