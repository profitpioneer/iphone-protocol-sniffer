#!/usr/bin/env bash
# Capture iPhone WiFi traffic via Remote Virtual Interface.
# rvi0 sees decrypted packets (iOS is the WPA2 endpoint, kernel-layer view).
#
# Usage:
#   capture-wifi.sh                          → wifi_<timestamp>.pcap
#   capture-wifi.sh /path/to/output.pcap     → custom path
#   FILTER="host 192.168.122.1" capture-wifi.sh   → custom BPF filter
#
# Requires sudo (BPF devices are root-only).
# Stop with Ctrl+C. The script tears down rvi0 automatically.
set -euo pipefail

OUT="${1:-wifi_$(date +%Y%m%d_%H%M%S).pcap}"
FILTER="${FILTER:-not (port 53 or port 5353)}"   # exclude DNS/mDNS noise by default
RVICTL=/Library/Apple/usr/bin/rvictl

if ! [ -x "$RVICTL" ]; then
    echo "✗ rvictl not at $RVICTL — reinstall Xcode Command Line Tools" >&2
    exit 1
fi

UDID=$(idevice_id -l 2>/dev/null | head -1)
if [ -z "$UDID" ]; then
    echo "✗ no iPhone detected — connect via USB and tap 'Trust this computer'" >&2
    exit 1
fi

# Cache sudo password upfront so tcpdump start isn't blocked
if ! sudo -n true 2>/dev/null; then
    echo "🔐 sudo password needed (rvi0 capture is root-only):"
    sudo -v
fi

# Start RVI if not already running
if ! ifconfig rvi0 >/dev/null 2>&1; then
    echo "🔧 Starting Remote Virtual Interface for $UDID..."
    "$RVICTL" -s "$UDID"
    sleep 1
fi

cleanup() {
    echo ""
    echo "🛑 Stopping capture..."
    "$RVICTL" -x "$UDID" >/dev/null 2>&1 || true
    if [ -s "$OUT" ]; then
        echo "✓ Saved $OUT ($(du -h "$OUT" | awk '{print $1}'))"
        if command -v capinfos >/dev/null 2>&1; then
            echo ""
            capinfos -c -d "$OUT" 2>/dev/null | head -8
        fi
    fi
}
trap cleanup EXIT INT TERM

echo "🎬 Capturing iPhone WiFi traffic"
echo "   Interface: rvi0  Filter: $FILTER"
echo "   Output: $OUT"
echo "   Press Ctrl+C to stop."
echo ""
echo "Note: 'doesn't support promiscuous mode' warning is normal — rvi0 only sees iPhone's own traffic."
echo ""

sudo tcpdump -i rvi0 -s 0 -w "$OUT" "$FILTER"
