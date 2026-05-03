# WiFi analysis playbook

`rvi0` carries the iPhone's IP packets after WPA decryption — you see clean TCP/UDP/HTTP just like any pcap, but limited to flows the iPhone is endpoint of.

## First moves on a fresh WiFi pcap

```bash
# What protocols are in here?
tshark -r wifi.pcap -q -z io,phs

# What's the iPhone IP and what peers does it talk to?
tshark -r wifi.pcap -q -z conv,tcp        # TCP, sorted by bytes
tshark -r wifi.pcap -q -z conv,udp

# DHCP/ARP — when did the iPhone get its IP, what subnet?
tshark -r wifi.pcap -Y "bootp || arp" -T fields -e frame.time_relative -e _ws.col.Info | head
```

## Subnet identification — your iPhone may not be on the subnet you think

When an iPhone joins a camera's Direct AP, the AP often hands out a non-obvious subnet — Sony assigns iPhone IPs from `192.168.0.0/24` while the camera itself is `192.168.122.1` (different subnet, but the AP is the gateway). Don't assume the iPhone IP shares the camera's subnet just because they're on the same SSID. Look at the actual DHCP response:

```bash
tshark -r wifi.pcap -Y "bootp.option.type == 1" -T fields -e frame.time_relative -e bootp.option.subnet_mask -e bootp.option.ip_address_lease_time
```

## Service discovery

```bash
# mDNS/Bonjour — devices announce their services here
tshark -r wifi.pcap -Y "mdns" -T fields -e dns.qry.name -e dns.resp.name | sort -u

# SSDP/UPnP — IoT devices and smart home often use this
tshark -r wifi.pcap -Y "ssdp" -T fields -e _ws.col.Info | sort -u
```

For Sony cameras specifically, an HTTP response header reveals the device type:

```bash
tshark -r wifi.pcap -Y "http.response and http.server" -T fields -e http.server | sort -u
# Often returns: UPnP/1.0 SonyImagingDevice/1.0
```

## What ports does the device listen on?

```bash
# Find SYN-ACKs from the device — their src port is what's listening
tshark -r wifi.pcap -Y "ip.src == 192.168.122.1 && tcp.flags.syn == 1 && tcp.flags.ack == 1" \
  -T fields -e tcp.srcport | sort -u
```

Common camera ports:

| Port | Protocol | Used by |
|------|----------|---------|
| 15740 | PTP-IP | Sony, Canon, Nikon (standard) |
| 15741 | PTP-IP Event | usually negotiated separately |
| 8080 | Sony Camera Remote API | older Sony models, public SDK |
| 60152 | HTTP /liveviewstream | Sony private liveview channel (NOT the public API) |
| 80, 443 | HTTP/HTTPS | generic |
| 5353 | mDNS | service discovery |
| 1900 | SSDP | UPnP discovery |

## HTTP analysis

```bash
# All HTTP requests
tshark -r wifi.pcap -Y "http.request" \
  -T fields -e frame.time_relative -e http.host -e http.request.method -e http.request.uri

# All HTTP responses with status
tshark -r wifi.pcap -Y "http.response" \
  -T fields -e frame.time_relative -e http.response.code -e http.content_type

# Decode raw payload of one TCP stream as ASCII (e.g., to read an HTTP request body)
tshark -r wifi.pcap -Y "tcp.stream eq 5 && tcp.len > 0" -T fields -e tcp.payload \
  | head -1 | xxd -r -p
```

For chunked bodies (e.g., Sony liveview), the boundaries are HTTP chunked transfer encoding, not framed images — you have to parse `<hexlen>\r\n<bytes>\r\n` repeatedly. Each Sony liveview chunk additionally has an 88-byte custom header before the JPEG bytes (see Sony private protocol notes below).

## PTP-IP analysis

PTP-IP runs over TCP/15740. tshark dissects the standard packet types but stops at the operation level — it knows OpCode 0x1002 = OpenSession but not Sony's private 0x9201.

```bash
# All PTP-IP traffic, decoded
tshark -r wifi.pcap -Y "ptpip" -T fields -e frame.time_relative -e _ws.col.Info | head

# Operations only, with opcode field exposed
tshark -r wifi.pcap -Y "ptpip" -T fields -e frame.time_relative -e ip.src -e ptpip.opcode

# Pipe to the Python decoder for Sony private opcodes + property annotations
tshark -r wifi.pcap -Y "ptpip" -T fields -e frame.time_relative -e ip.src -e tcp.payload \
  | python3 ../scripts/decode_ptp_ip.py
```

## Sony private protocol summary (observed against ILCE-7M4 fw 6.01)

The complete handshake / control flow that a vendor app like Shutter performs:

```
1.  TCP connect to 192.168.122.1:15740
2.  PTP-IP InitCmdReq → InitCmdAck
3.  TCP connect to 192.168.122.1:15740 (second connection, for events)
4.  PTP-IP InitEventReq → InitEventAck
5.  OpenSession (0x1002)
6.  GetDeviceInfo (0x1001) — returns 471 bytes including OpCode list
7.  SonySDIOConnect (0x9201) params=(1,0,0)   ← three-step Sony handshake
8.  SonySDIOConnect (0x9201) params=(2,0,0)
9.  SDIOGetExtDeviceInfo (0x9202) param=(0x12c) — returns 844 bytes of property descriptors
10. SonySDIOConnect (0x9201) params=(3,0,0)
    ⭐ Now the camera fully accepts other commands

11. TCP connect to 192.168.122.1:60152 (separate channel for liveview)
12. HTTP GET /liveviewstream?!N!*:*:image/jpeg:*!!!!!!!! HTTP/1.1
    → 200 OK, chunked image/jpeg, server=SonyImagingDevice/1.0

13. Loop: SonyGetAllDevicePropData (0x9209) for state polling

14. Shutter:
    - SonySetControlDeviceB (0x9207) PropID=0xd2c1 (S1) value=1   ← half-press
    - SonySetControlDeviceB (0x9207) PropID=0xd2c2 (S2) value=1   ← full-press

15. Image transfer:
    - GetObjectInfo (0x1008) — standard PTP, returns metadata
    - SonyGetPartialObject (0x9211) × N — chunked image transfer (~5 MB/sec, 11 calls for a 30 MB JPEG)
```

Skipping step 7-10 (the Sony three-step handshake) is what makes naive PTP-IP clients fail against modern Sony cameras — the camera accepts the TCP connection and the standard `OpenSession`, but won't return anything useful from operations beyond that.

## Generic IoT / WiFi pattern

For non-camera devices:

```bash
# What hosts is the iPhone talking to?
tshark -r wifi.pcap -q -z conv,tcp | head

# Filter to the device IP and look at content types
tshark -r wifi.pcap -Y "ip.addr == <device-ip>" -T fields -e _ws.col.Info | sort -u | head -50

# JSON over HTTP is the most common IoT pattern
tshark -r wifi.pcap -Y "http.content_type contains \"json\"" \
  -T fields -e frame.time_relative -e http.host -e http.request.uri
```

If you see the iPhone connecting to a public IP, the device is talking to a cloud API and you're seeing TLS — only the SNI is plaintext. To see plaintext, set up a TLS-intercepting proxy on the iPhone (mitmproxy + iPhone trusts the CA), but that's outside the scope of this skill.
