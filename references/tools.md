# Tool reference

## idevicebtlogger

Part of [libimobiledevice](https://libimobiledevice.org). Captures the iPhone's Bluetooth HCI stream over USB without requiring a Configuration Profile or Apple Developer login — it authenticates via the lockdown protocol that pairs whenever you tap "Trust" on the phone.

```
idevicebtlogger [-u UDID] [-f packetlogger|pcap] [-x] OUTFILE
```

- `-f pcap` — emit Wireshark-compatible pcap (default is `packetlogger` which only PacketLogger.app reads). **Always use `-f pcap`** unless you specifically want to load into PacketLogger.
- `-x` — exit when the iPhone disconnects. Useful in scripts so you don't end up with a hung process.
- `-u UDID` — only needed if multiple iPhones are connected.

The capture is **decrypted** — you see ATT/SMP/L2CAP payloads in plaintext because iOS is the BLE endpoint. This is the key advantage over external sniffers (nRF52840, Ubertooth) which only see the encrypted RF.

## rvictl

Apple-shipped tool at `/Library/Apple/usr/bin/rvictl` (no install). Creates a "Remote Virtual Interface" on the Mac that mirrors the iPhone's network stack:

```
rvictl -s <UDID>      # start, creates rvi0 (or rvi1, rvi2 if more iPhones)
rvictl -x <UDID>      # stop
rvictl -l             # list active
```

Like `idevicebtlogger`, this gives a **decrypted** view — `rvi0` carries the iPhone's IP packets after WPA2/WPA3 decryption and after VPN decryption. You see what the iPhone sees.

`rvi0` does not support promiscuous mode (it only carries this iPhone's own traffic) — `tcpdump` will warn about this; the warning is harmless.

## tcpdump

```
sudo tcpdump -i rvi0 -s 0 -w out.pcap '<bpf-filter>'
```

- `-s 0` — full packet capture (no truncation). Critical for HTTP body analysis.
- `-w` — write pcap. Without this, tcpdump prints decoded text and drops bytes.
- BPF filter examples:
  - `not (port 53 or port 5353)` — strip DNS / mDNS noise (default in `capture-wifi.sh`)
  - `host 192.168.122.1` — only traffic to/from a specific peer (useful when you know the device IP)
  - `tcp port 15740` — only PTP-IP

## tshark

Wireshark's CLI. Reads pcap and produces text/JSON/CSV. Most useful flags:

- `-r FILE.pcap` — input
- `-Y "<display-filter>"` — Wireshark display filter (richer than BPF, applied after parsing)
- `-T fields -e <field>` — output specific fields, tab-separated
- `-q -z <stat>` — statistics; common ones:
  - `io,phs` — protocol hierarchy (what protocols, how many bytes)
  - `conv,tcp` / `conv,udp` — conversation table
  - `endpoints,ip` — peer IP table
- `-V` — verbose dissection of each packet (use with `-c N` to limit count)
- `-x` — append hex dump

Display filters this skill uses heavily:

| Filter | Meaning |
|--------|---------|
| `bthci_acl.chandle == 0x0404` | One specific BLE connection (iPhone has many simultaneous BLE peers) |
| `btatt.opcode == 0x12` | ATT Write Request |
| `btatt.opcode == 0x52` | ATT Write Command (no response) |
| `btatt.opcode == 0x1b` | ATT Notification |
| `btatt.opcode == 0x1d` | ATT Indication |
| `btatt.opcode == 0x01` | ATT Error Response (look at error code field) |
| `btsmp` | SMP pairing packets |
| `ptpip` | PTP-IP frames |
| `tcp.port == 15740` | PTP-IP standard port |
| `http` | HTTP requests/responses |

## capinfos

Quick summary of a pcap. Use it before deep analysis, especially on large files:

```
capinfos -c -d -u file.pcap
```

Reports packet count, capture duration, byte rate, encapsulation. If `appears to have been cut short in the middle of a packet` shows up, that just means Ctrl+C interrupted a packet write — analysis still works.

## Python decoder (`decode_ptp_ip.py`)

For PTP-IP and Sony private opcodes that tshark doesn't fully dissect. Pipe `tshark -T fields -e tcp.payload` output to it:

```
tshark -r wifi.pcap -Y "ptpip && tcp.port == 15740" \
  -T fields -e frame.time_relative -e ip.src -e tcp.payload \
  | python3 scripts/decode_ptp_ip.py
```

It parses one TCP segment as a stream of length-prefixed PTP-IP packets, names known operations (standard PTP + Sony 0x92xx), and annotates known Sony device property IDs (0xd2c1 S1 button, 0xd2c2 S2 button, etc.). Extend `PTP_OPS` and `SONY_PROPS` dictionaries when you learn new codes.
