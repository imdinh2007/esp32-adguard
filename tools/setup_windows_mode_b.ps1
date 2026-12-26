<#
.SYNOPSIS
    Full one-time host setup for ESP32-S3 Embedded AdGuard — Mode B (USB-NCM DNS + Reverse-NAT) on Windows 10/11.

.DESCRIPTION
    Run in PowerShell (auto-checks Administrator privileges, Windows build, required PowerShell modules,
    DNS Client service, USB-NCM driver/device detection, and port-choice diagnostics).
    - Configures the ESP32-S3 USB-NCM Ethernet adapter (metric 500, no default gateway, DNS 10.53.0.1).
    - Optionally enables IPv4 forwarding + NetNat for 10.53.0.0/24 (-EnableNetNat, Windows Pro/Enterprise).
    - Downloads and trusts http://10.53.0.1/ca.crt in Cert:\LocalMachine\Root (unless -SkipCA).
    - Runs live API, DNS, and HTTPS stealth sinkhole verification checks.

.EXAMPLE
    .\tools\setup_windows_mode_b.ps1
    .\tools\setup_windows_mode_b.ps1 -EnableNetNat
    .\tools\setup_windows_mode_b.ps1 -SkipCA
    .\tools\setup_windows_mode_b.ps1 -Uninstall
#>

[CmdletBinding()]
param(
    [string]$MacAddress = "16-C1-9F-CE-EF-87",
    [string]$EspIp      = "10.53.0.1",
    [string]$Subnet     = "10.53.0.0/24",
    [string]$NatName    = "ESP32-AdGuard-NAT",
    [switch]$EnableNetNat,
    [switch]$SkipCA,
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Log-Info([string]$Msg) { Write-Host "==> $Msg" -ForegroundColor Cyan }
function Log-Ok([string]$Msg)   { Write-Host "[OK] $Msg" -ForegroundColor Green }
function Log-Warn([string]$Msg) { Write-Warning $Msg }
function Log-Err([string]$Msg)  { Write-Host "[ERROR] $Msg" -ForegroundColor Red }

# 1. Administrator privilege check
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Log-Err "Administrator privileges are required. Right-click PowerShell and select 'Run as administrator'."
    exit 1
}

$normMac = $MacAddress.ToUpper().Replace(":", "-")

function Check-Prerequisites {
    Log-Info "Checking Windows prerequisites..."

    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    Log-Ok "OS: $($os.Caption) (Build $build)"
    if ($build -lt 17763) {
        Log-Warn "Windows build $build is older than 1809. Native UsbNcm driver may not be included."
    }

    # Verify required built-in PowerShell modules
    foreach ($mod in @("NetAdapter", "NetTCPIP", "DnsClient", "PKI")) {
        if (-not (Get-Module -ListAvailable -Name $mod)) {
            Log-Err "Required built-in PowerShell module '$mod' is missing."
            exit 1
        }
        Import-Module $mod -ErrorAction SilentlyContinue
    }
    Log-Ok "Required PowerShell modules available (NetAdapter, NetTCPIP, DnsClient, PKI)."

    # Ensure DNS Client service is running
    $dnsSvc = Get-Service -Name "Dnscache" -ErrorAction SilentlyContinue
    if ($dnsSvc -and $dnsSvc.Status -ne "Running") {
        Log-Info "Starting DNS Client service (Dnscache)..."
        Start-Service -Name "Dnscache" -ErrorAction SilentlyContinue
    }
    Log-Ok "DNS Client service running."

    # Check UsbNcm driver presence in DriverStore
    $ncmDriver = pnputil /enum-drivers 2>$null | Select-String -Pattern "usbncm" -SimpleMatch
    if ($ncmDriver) {
        Log-Ok "UsbNcm driver detected."
    } else {
        Log-Warn "UsbNcm driver not listed in third-party DriverStore (built-in inbox driver is used on Windows 11 / late Win10)."
    }
}

function Diagnose-UsbPort {
    Log-Info "Checking connected ESP32-S3 USB devices..."
    $pnp = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue

    $ncmDev  = $pnp | Where-Object { $_.InstanceId -match "VID_303A&PID_4000" } | Select-Object -First 1
    $romDev  = $pnp | Where-Object { $_.InstanceId -match "VID_303A&PID_1001" } | Select-Object -First 1
    $ch343   = $pnp | Where-Object { $_.InstanceId -match "VID_1A86&PID_55D3" } | Select-Object -First 1

    if ($ncmDev) {
        Log-Ok "Detected ESP32-S3 USB-NCM device: $($ncmDev.FriendlyName) ($($ncmDev.Status))"
    } elseif ($romDev) {
        Log-Warn "ESP32-S3 is currently in ROM download mode (VID_303A&PID_1001). Tap RST on the board to boot firmware."
    } elseif ($ch343) {
        Log-Warn "Detected CH343 serial bridge (VID_1A86&PID_55D3) — you are likely plugged into the COM/UART port!"
        Log-Warn "Move the USB cable to the native USB/OTG port for Mode B USB-NCM."
    } else {
        Log-Warn "ESP32-S3 USB-NCM (VID_303A&PID_4000) not detected via PnP."
    }
}

function Find-EspAdapter {
    $adapter = Get-NetAdapter -ErrorAction SilentlyContinue |
        Where-Object { $_.MacAddress.ToUpper().Replace(":", "-") -eq $normMac } |
        Select-Object -First 1

    if (-not $adapter) {
        $adapter = Get-NetAdapter -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceDescription -match "UsbNcm|CDC NCM" } |
            Select-Object -First 1
    }
    return $adapter
}

function Wait-ForEsp([int]$TimeoutSec = 15) {
    for ($i = 1; $i -le $TimeoutSec; $i++) {
        try {
            $resp = Invoke-RestMethod -Uri "http://$EspIp/api/status" -TimeoutSec 2 -ErrorAction Stop
            if ($resp) { return $resp }
        } catch {
            Start-Sleep -Seconds 1
        }
    }
    return $null
}

# ---- Uninstall ----
if ($Uninstall) {
    Log-Info "Removing ESP32-AdGuard Windows Mode B configuration..."

    if (Get-Command Remove-NetNat -ErrorAction SilentlyContinue) {
        Remove-NetNat -Name $NatName -Confirm:$false -ErrorAction SilentlyContinue
        Log-Ok "Removed NetNat '$NatName' (if present)."
    }

    $adapter = Find-EspAdapter
    if ($adapter) {
        Set-NetIPInterface -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -AutomaticMetric Enabled -Forwarding Disabled -ErrorAction SilentlyContinue
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        Log-Ok "Reset adapter '$($adapter.Name)'."
    }

    $certs = Get-ChildItem -Path Cert:\LocalMachine\Root | Where-Object { $_.Subject -like "*ESP32-S3 AdGuard Local CA*" }
    foreach ($c in $certs) {
        Remove-Item -Path $c.PSPath -Force
        Log-Ok "Removed CA certificate: $($c.Thumbprint)"
    }

    Log-Ok "Uninstall complete."
    exit 0
}

# ---- Main Install ----
Check-Prerequisites
Diagnose-UsbPort

$adapter = Find-EspAdapter
if (-not $adapter) {
    Log-Err "ESP32-S3 USB-NCM network adapter not found (MAC $normMac)."
    Log-Err "Plug the ESP32-S3 into its USB/OTG port (not COM/UART), ensure Mode B is active, and check Device Manager."
    exit 1
}

Log-Ok "Found adapter: $($adapter.Name) — $($adapter.InterfaceDescription) (MAC $($adapter.MacAddress))"

# Ensure adapter is enabled
if ($adapter.Status -eq "Disabled") {
    Log-Info "Enabling adapter '$($adapter.Name)'..."
    Enable-NetAdapter -Name $adapter.Name -Confirm:$false
    Start-Sleep -Seconds 2
}

# Keep internet routing on Wi-Fi/Ethernet, point adapter DNS to ESP32
Log-Info "Setting IPv4 interface metric to 500 and DNS server to $EspIp..."
Set-NetIPInterface -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -InterfaceMetric 500 -ErrorAction Stop
Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses @($EspIp) -ErrorAction Stop
Log-Ok "Configured metric=500 and DNS=$EspIp on '$($adapter.Name)'."

# Remove any default route accidentally pointing through the USB-NCM adapter
$usbRoutes = Get-NetRoute -InterfaceIndex $adapter.ifIndex -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue
foreach ($r in $usbRoutes) {
    Remove-NetRoute -InterfaceIndex $adapter.ifIndex -DestinationPrefix "0.0.0.0/0" -Confirm:$false -ErrorAction SilentlyContinue
    Log-Ok "Removed default route $($r.NextHop) from USB-NCM adapter."
}

# Optional reverse-NAT (Windows Pro/Enterprise)
if ($EnableNetNat) {
    Log-Info "Configuring Windows NetNat ($NatName -> $Subnet)..."
    if (Get-Command New-NetNat -ErrorAction SilentlyContinue) {
        Set-NetIPInterface -AddressFamily IPv4 -Forwarding Enabled -ErrorAction SilentlyContinue
        $existing = Get-NetNat -Name $NatName -ErrorAction SilentlyContinue
        if ($existing) {
            Remove-NetNat -Name $NatName -Confirm:$false
        }
        New-NetNat -Name $NatName -InternalIPInterfaceAddressPrefix $Subnet | Out-Null
        Log-Ok "NetNat '$NatName' enabled for $Subnet."
    } else {
        Log-Warn "New-NetNat is unavailable on this Windows edition (requires Windows Pro/Enterprise or Hyper-V)."
        Log-Warn "On Windows Home, ICS forces 192.168.137.1; consider using Mode A (AP+STA NAT) instead."
    }
} else {
    Log-Warn "Skipped NetNat setup. Re-run with -EnableNetNat on Windows Pro/Enterprise for full USB reverse-NAT."
    Log-Warn "Note: Windows prioritizes DNS on the lowest-metric interface; if Wi-Fi DNS still wins, set Wi-Fi IPv4 DNS to $EspIp while plugged in."
}

# Wait for ESP32 API & install CA
Log-Info "Waiting for ESP32-S3 at http://$EspIp/api/status..."
$status = Wait-ForEsp -TimeoutSec 15
if ($status) {
    Log-Ok "Device reachable — Mode=$($status.mode) | Upstream=$($status.upstream) | Rules=$($status.deny_rules) deny, $($status.allow_rules) allow"

    if (-not $SkipCA) {
        $tmpCa = Join-Path $env:TEMP "esp32-adguard-ca.crt"
        Log-Info "Downloading & installing local Root CA from http://$EspIp/ca.crt..."
        try {
            Invoke-WebRequest -Uri "http://$EspIp/ca.crt" -OutFile $tmpCa -TimeoutSec 5 -UseBasicParsing
            Import-Certificate -FilePath $tmpCa -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
            Remove-Item -Path $tmpCa -Force -ErrorAction SilentlyContinue
            Log-Ok "Installed ESP32-S3 AdGuard Local CA into Cert:\LocalMachine\Root."
        } catch {
            Log-Warn "Failed to download/install CA: $($_.Exception.Message)"
            Remove-Item -Path $tmpCa -Force -ErrorAction SilentlyContinue
        }
    }

    # Live DNS + HTTPS verification
    Log-Info "Running live verification checks..."
    try {
        $dnsRes = Resolve-DnsName -Name "pagead2.googlesyndication.com" -Server $EspIp -Type A -ErrorAction Stop | Select-Object -First 1
        Log-Ok "DNS test: pagead2.googlesyndication.com -> $($dnsRes.IPAddress)"
    } catch {
        Log-Warn "DNS test failed: $($_.Exception.Message)"
    }

    if (-not $SkipCA) {
        try {
            $httpRes = Invoke-WebRequest -Uri "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js" -TimeoutSec 5 -UseBasicParsing
            Log-Ok "Trusted HTTPS stealth sinkhole verified (HTTP $($httpRes.StatusCode))."
        } catch {
            Log-Warn "HTTPS stealth sinkhole check failed (may be disabled or browser/OS still caching old cert)."
        }
    }
} else {
    Log-Warn "ESP32-S3 did not respond at http://$EspIp within 15s."
}

Write-Host ""
Log-Ok "Setup complete! Dashboard: http://$EspIp"
