#!/usr/bin/env bash
# Verify that the iOS protocol capture toolchain is installed.
# Reports each component's status and offers a one-line install command for missing ones.
set -euo pipefail

OK="✓"
MISS="✗"
ANY_MISSING=0

check_cmd() {
    local label="$1" cmd="$2" install="$3"
    if command -v "$cmd" >/dev/null 2>&1; then
        echo "  $OK $label ($(command -v "$cmd"))"
    else
        echo "  $MISS $label not found  →  install: $install"
        ANY_MISSING=1
    fi
}

check_path() {
    local label="$1" path="$2" hint="$3"
    if [ -x "$path" ]; then
        echo "  $OK $label ($path)"
    else
        echo "  $MISS $label not at $path  →  $hint"
        ANY_MISSING=1
    fi
}

echo "=== iOS Protocol Capture Toolchain ==="
echo ""
echo "BLE capture:"
check_cmd "idevicebtlogger" idevicebtlogger "brew install libimobiledevice"
check_cmd "idevice_id"      idevice_id      "brew install libimobiledevice"
echo ""
echo "WiFi capture:"
check_path "rvictl" /Library/Apple/usr/bin/rvictl "ships with macOS — if missing, reinstall Xcode Command Line Tools"
check_cmd "tcpdump" tcpdump "ships with macOS"
echo ""
echo "Analysis:"
check_cmd "tshark"   tshark   "brew install wireshark"
check_cmd "capinfos" capinfos "brew install wireshark"
check_cmd "python3"  python3  "ships with macOS / brew install python"
echo ""
echo "iPhone connection:"
if udid=$(idevice_id -l 2>/dev/null | head -1); then
    if [ -n "$udid" ]; then
        name=$(ideviceinfo -k DeviceName -u "$udid" 2>/dev/null || echo "?")
        echo "  $OK iPhone connected: $name (UDID: $udid)"
    else
        echo "  $MISS no iPhone detected — connect via USB and tap 'Trust this computer'"
        ANY_MISSING=1
    fi
else
    echo "  $MISS idevice_id failed — install libimobiledevice first"
    ANY_MISSING=1
fi
echo ""

if [ $ANY_MISSING -eq 0 ]; then
    echo "All set. You can run capture-ble.sh / capture-wifi.sh / capture-both.sh."
else
    echo "Fix missing items above, then re-run this script."
    exit 1
fi
