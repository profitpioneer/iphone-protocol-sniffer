#!/usr/bin/env bash
# Capture iPhone BLE HCI + WiFi traffic in parallel, time-aligned.
# Most reverse-engineering tasks land here — pairing handoff, BLE-triggered
# WiFi flows, full app↔device sessions all need both streams to make sense.
#
# Usage:
#   capture-both.sh                       → both_<timestamp>_{ble,wifi}.pcap
#   capture-both.sh /path/to/prefix       → /path/to/prefix_{ble,wifi}.pcap
#   FILTER="host 192.168.122.1" capture-both.sh
#
# Stop with Ctrl+C. The script tears down rvi0 and prints summary.
set -euo pipefail

PREFIX="${1:-both_$(date +%Y%m%d_%H%M%S)}"
FILTER="${FILTER:-not (port 53 or port 5353)}"
RVICTL=/Library/Apple/usr/bin/rvictl
BLE_OUT="${PREFIX}_ble.pcap"
WIFI_OUT="${PREFIX}_wifi.pcap"

if ! command -v idevicebtlogger >/dev/null 2>&1; then
    echo "✗ idevicebtlogger not found — brew install libimobiledevice" >&2
    exit 1
fi
if ! [ -x "$RVICTL" ]; then
    echo "✗ rvictl not at $RVICTL" >&2; exit 1
fi

UDID=$(idevice_id -l 2>/dev/null | head -1)
if [ -z "$UDID" ]; then
    echo "✗ no iPhone — connect via USB and tap 'Trust this computer'" >&2; exit 1
fi

if ! sudo -n true 2>/dev/null; then
    echo "🔐 sudo password (needed for rvi0 capture):"
    sudo -v
fi

# Start RVI
if ! ifconfig rvi0 >/dev/null 2>&1; then
    echo "🔧 Starting RVI for $UDID..."
    "$RVICTL" -s "$UDID" >/dev/null
    sleep 1
fi

# Start BLE in background
echo "🎬 BLE  → $BLE_OUT"
idevicebtlogger -f pcap "$BLE_OUT" > /dev/null 2>&1 &
BLE_PID=$!

# Give BLE a fraction of a second so its early packets aren't missed,
# then start WiFi in foreground (so Ctrl+C delivers SIGINT to it).
sleep 0.3
echo "🎬 WiFi → $WIFI_OUT"
echo "   Filter: $FILTER"
echo "   Press Ctrl+C to stop both."
echo ""

cleanup() {
    echo ""
    echo "🛑 Stopping..."
    kill -INT "$BLE_PID" 2>/dev/null || true
    sleep 0.5
    "$RVICTL" -x "$UDID" >/dev/null 2>&1 || true
    echo ""
    echo "Files:"
    ls -lh "$BLE_OUT" "$WIFI_OUT" 2>/dev/null | awk '{print "  " $9 "  " $5}'
    if command -v capinfos >/dev/null 2>&1; then
        echo ""
        echo "BLE summary:"
        capinfos -c -d -u "$BLE_OUT" 2>/dev/null | grep -E "Number of packets|Capture duration" | sed 's/^/  /'
        echo "WiFi summary:"
        capinfos -c -d -u "$WIFI_OUT" 2>/dev/null | grep -E "Number of packets|Capture duration" | sed 's/^/  /'
    fi
    echo ""
    echo "Time-alignment note: BLE timestamps come from the iPhone clock, WiFi"
    echo "from the Mac clock. Usually within ~50ms via NTP. For sub-second"
    echo "BLE→WiFi causality, do a calibration burst first."
}
trap cleanup EXIT INT TERM

sudo tcpdump -i rvi0 -s 0 -w "$WIFI_OUT" "$FILTER"
