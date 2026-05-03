# Sanitization checklist

iPhone-side captures contain a lot of personally identifying or otherwise sensitive data. **Never commit raw pcaps to a public repo without sanitization.** This page enumerates what to look for and how to scrub it.

## Always-present sensitive data in `idevicebtlogger` output

| Source | What | Why it leaks |
|--------|------|------------|
| BLE GATT reads | WiFi SSID + PSK | Cameras, IoT setup wizards literally store these in characteristics |
| BLE GATT reads | Device serial numbers, firmware versions | Identify the user's specific hardware |
| Pairing capabilities | iPhone and peer BD_ADDR (random or static) | Often static for embedded devices = device fingerprint |
| Other connected peers | Watch, AirPods, Mi band, smart lock — **all running concurrently** | iPhone has 5-10 active BLE peers at any time |
| LE advertising | iBeacon UUIDs, manufacturer-specific data | Some apps broadcast user-identifying tokens |

## Always-present sensitive data in `rvictl` output

| Source | What | Why it leaks |
|--------|------|------------|
| DHCP | iPhone IP, gateway, DNS servers | Home network topology |
| mDNS / Bonjour | Hostnames, service announcements | Other devices on home WiFi |
| HTTP request bodies | Auth tokens, session cookies, JSON payloads from concurrent apps | iPhone is running 50 apps in the background — they're all sending traffic |
| TLS SNI | Hostnames the user is contacting | When they captured, they were maybe browsing, not just testing the device |
| Push notification connections | APNs traffic encrypted but reveals timing/volume |

## Sanitization workflow

The cheapest and most reliable approach: **filter to only the connection / peer you care about**, drop everything else. This handles 90% of leaks because most contamination comes from other apps and other BLE peers.

### BLE: keep only the target connection

```bash
# Identify the right chandle (see references/ble-analysis.md)
# Then re-write the pcap keeping only that connection
tshark -r raw_ble.pcap -Y "bthci_acl.chandle == 0x0404" -w sanitized_ble.pcap

# Verify
capinfos -c sanitized_ble.pcap     # packet count drops to a fraction of original
tshark -r sanitized_ble.pcap -Y "bthci_acl.chandle != 0x0404" -c 5
                                    # should output nothing
```

### WiFi: keep only the target peer

```bash
# Camera AP IP, smart home device IP, whatever
tshark -r raw_wifi.pcap -Y "ip.addr == 192.168.122.1" -w sanitized_wifi.pcap

# If the device communicates via IPv6 too, OR them
tshark -r raw_wifi.pcap -Y "ip.addr == 192.168.122.1 or ipv6.addr == fdf1:cb1b:c899::1" \
  -w sanitized_wifi.pcap
```

### Verification grep

After filtering, search for known leak patterns:

```bash
# Look for any plaintext-looking strings that might reveal credentials.
# Replace KEYWORDS with anything specific to your context.
strings sanitized_ble.pcap | grep -iE 'password|token|cookie|did=|corpId|serial' | head

# Check raw hex for known WiFi PSK byte sequences if you remember the bytes
xxd sanitized_ble.pcap | grep -i '<your password ASCII or hex>'
```

### What still leaks after the chandle/IP filter

Even within one connection, the application-layer payload may include:

- **WiFi credentials**: GATT reads on Sony/Canon/Nikon cameras return SSID + WPA passphrase. Anyone with this pcap can join the camera AP.
- **Device serial + firmware**: in PTP-IP `GetDeviceInfo` response (471 bytes) — useful for fingerprinting.
- **Per-device auth tokens**: some smart locks/IoT include a user-specific JWT in their first command.

If you're publishing the pcap (e.g., as part of a write-up), additionally:

1. **Mask credentials in the documentation** — don't paste the actual SSID/PW into your findings.md. Use placeholders like `XXXXXXXX`.
2. **Don't commit the pcap to the public repo** even after sanitization. Keep it locally for re-analysis. Add `.gitignore` entries:
   ```
   *.pcap
   *.pklg
   *.logarchive
   captures/
   ```
3. **If you must share the pcap**, ASCII-replace the known plaintext credentials in the file. tshark can re-write specific bytes via Lua plugin, but the easier method is just don't share it.

## A scrubbed-pcap is still very useful

Even with credentials masked in markdown and pcaps held back, the **protocol structure** is what matters for reverse engineering — packet types, opcodes, timing, response codes. That can be safely shared in a writeup without exposing any user data:

> "Shutter writes 6 bytes `06 08 01 00 00 00` to handle 0x0104, then 1 byte `01` to handle 0x003B"

vs

> "Shutter wrote PSK `1GEBMzUx` to the WiFi credential char"

The first is fine to publish. The second is a credential leak.
