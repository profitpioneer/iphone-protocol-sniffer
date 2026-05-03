# tshark recipes

Common analysis queries, ordered roughly by when you'd use them in a fresh investigation.

## First glance — what's even in this pcap?

```bash
# Quick metadata: packet count, duration, byte rate
capinfos -c -d -u file.pcap

# Protocol distribution (BLE: hci_h4 → bthci_acl → btl2cap → btatt; WiFi: tcp/udp/http/etc.)
tshark -r file.pcap -q -z io,phs

# TCP conversations sorted by bytes (find the big flows)
tshark -r file.pcap -q -z conv,tcp

# UDP conversations (mDNS, SSDP, DHCP discovery)
tshark -r file.pcap -q -z conv,udp

# IP endpoint table
tshark -r file.pcap -q -z endpoints,ip
```

## BLE: identify your device's connection handle

iPhone has many BLE peers (watch, AirPods, smart bands). Pick yours:

```bash
# List Connection Complete events (LE Meta subevent 0x0a) with BD_ADDR
tshark -r ble.pcap -Y "bthci_evt.le_meta_subevent == 0x0a && bthci_evt.bd_addr" \
  -T fields -e frame.time_relative -e bthci_evt.bd_addr -e bthci_evt.connection_handle

# How many ATT packets per connection handle (the busiest is usually your device)
tshark -r ble.pcap -Y "btatt" -T fields -e bthci_acl.chandle | sort | uniq -c | sort -rn
```

Once you know the handle (e.g., `0x0404`), filter the rest of your queries with `bthci_acl.chandle == 0x0404`.

## BLE: ATT writes (what the app sent)

```bash
# All writes (0x12 = Write Request, 0x52 = Write Command)
tshark -r ble.pcap -Y "bthci_acl.chandle == 0x0404 && (btatt.opcode == 0x12 || btatt.opcode == 0x52)" \
  -T fields -e frame.time_relative -e btatt.handle -e btatt.value

# Notifications from the device (0x1b = Notify, 0x1d = Indicate)
tshark -r ble.pcap -Y "bthci_acl.chandle == 0x0404 && (btatt.opcode == 0x1b || btatt.opcode == 0x1d)" \
  -T fields -e frame.time_relative -e btatt.handle -e btatt.value

# ATT errors (look at the Error Code field — anything 0x80-0x9F is application-specific)
tshark -r ble.pcap -Y "btatt.opcode == 0x01" -V | grep -E "Handle|Error Code" | head
```

## BLE: SMP (pairing) — what auth mode did the device negotiate?

```bash
tshark -r ble.pcap -Y "btsmp" -T fields -e frame.time_relative -e btsmp.opcode -e _ws.col.Info
```

The first two packets (Pairing Request, Pairing Response) tell you everything:
- AuthReq flags (Bonding / MITM / SecureConnection)
- Initiator and responder key distribution
- IO capabilities

If the device drops SecureConnection in its response, it's forcing **BLE Legacy Pairing** — LTK is derivable from a passive sniffer if you also captured the SMP exchange. (irrelevant for iOS-side capture but interesting for understanding device security posture.)

## WiFi: identify the device IP and active services

```bash
# Top conversations (already done above — look for non-iPhone IPs in the bytes column)
tshark -r wifi.pcap -q -z conv,tcp

# What ports does the device (e.g., 192.168.122.1) listen on?
tshark -r wifi.pcap -Y "ip.addr == 192.168.122.1 && tcp.flags.syn == 1 && tcp.flags.ack == 1" \
  -T fields -e tcp.srcport | sort -u

# mDNS / Bonjour service announcements (often disclose private service names)
tshark -r wifi.pcap -Y "mdns" -T fields -e dns.qry.name -e dns.resp.name | sort -u
```

## WiFi: HTTP

```bash
# All HTTP requests
tshark -r wifi.pcap -Y "http.request" -T fields -e frame.time_relative -e http.host -e http.request.method -e http.request.uri

# Decode a specific request body (hex → ASCII)
tshark -r wifi.pcap -Y "http.request and tcp.stream eq <N>" -T fields -e tcp.payload \
  | head -1 | xxd -r -p

# Streaming bodies (e.g., chunked image/jpeg)
tshark -r wifi.pcap -Y "http.content_type contains \"image\"" -q -z conv,tcp
```

## WiFi: PTP-IP (camera control)

```bash
# All PTP-IP frames decoded by tshark's built-in dissector
tshark -r wifi.pcap -Y "ptpip" -T fields -e frame.time_relative -e _ws.col.Info

# Just the operations (with opcode field)
tshark -r wifi.pcap -Y "ptpip" -T fields -e frame.time_relative -e ip.src -e ptpip.opcode

# Pipe raw payload to the Python decoder for Sony private opcodes
tshark -r wifi.pcap -Y "ptpip && tcp.port == 15740" \
  -T fields -e frame.time_relative -e ip.src -e tcp.payload \
  | python3 ../scripts/decode_ptp_ip.py
```

Important PTP-IP packet types:

| Type | Name | When you see it |
|------|------|----------------|
| 1 | InitCmdReq | Client opens command channel |
| 2 | InitCmdAck | Server accepts (or sends type 5 if it doesn't) |
| 3 | InitEventReq | Client opens second TCP for events |
| 6 | OpReq | An operation (with opcode like 0x1002 OpenSession) |
| 7 | OpResp | Operation response (with response code 0x2001 = OK) |
| 8 | Event | Server-pushed event |
| 9 | StartData | Beginning of a data phase (length follows) |
| 10 | Data | Bulk data |
| 11 | EndData | End of data phase |

## Time-series flow rate (find the bursts)

```bash
# Bytes per second on a specific TCP port (e.g., where the big image transfer happened)
tshark -r wifi.pcap -Y "tcp.port == 15740 && ip.src == 192.168.122.1" \
  -T fields -e frame.time_relative -e tcp.len \
  | awk '{bin=int($1); sum[bin]+=$2; cnt[bin]++} END {for(b in sum) print b"s:", sum[b], "bytes,", cnt[b], "pkts"}' \
  | sort -n
```

This is invaluable for mapping user actions to traffic — the second when shutter clicks usually shows up as a sudden multi-MB burst.

## Sanitization-friendly export

```bash
# Re-write a pcap keeping only one BLE connection (everything else, including
# other peers' traffic, is dropped)
tshark -r raw.pcap -Y "bthci_acl.chandle == 0x0404" -w sanitized.pcap

# Same idea for WiFi: only one peer's traffic
tshark -r raw.pcap -Y "ip.addr == 192.168.122.1" -w sanitized.pcap
```

Both produce a smaller pcap with everything else dropped. Pair with `references/sanitization.md` for what to grep for afterwards.
