#!/usr/bin/env bash
# Capture iPhone Bluetooth HCI traffic to a pcap file.
# Output is fully decrypted (iOS is the BLE endpoint, so iOS sees plaintext).
#
# Usage:
#   capture-ble.sh                          → ble_<timestamp>.pcap in CWD
#   capture-ble.sh /path/to/output.pcap     → custom path
#
# Stop with Ctrl+C. The script prints summary stats afterwards.
set -euo pipefail

OUT="${1:-ble_$(date +%Y%m%d_%H%M%S).pcap}"

if ! command -v idevicebtlogger >/dev/null 2>&1; then
    echo "✗ idevicebtlogger not found — brew install libimobiledevice" >&2
    exit 1
fi

UDID=$(idevice_id -l 2>/dev/null | head -1)
if [ -z "$UDID" ]; then
    echo "✗ no iPhone detected — connect via USB and tap 'Trust this computer'" >&2
    exit 1
fi

echo "🎬 Capturing BLE HCI from iPhone $UDID"
echo "   Output: $OUT"
echo "   Press Ctrl+C to stop."
echo ""

# Run in foreground; -f pcap is the default but we make it explicit
idevicebtlogger -f pcap "$OUT" || true

echo ""
if [ -s "$OUT" ]; then
    echo "✓ Saved $OUT ($(du -h "$OUT" | awk '{print $1}'))"
    if command -v capinfos >/dev/null 2>&1; then
        echo ""
        capinfos -c -d -u "$OUT" 2>/dev/null | head -10
    fi
else
    echo "✗ Output is empty — capture failed?"
    exit 1
fi
