# Case study: figuring out why a Sony A7 IV ignores standard PTP-IP clients

A 30-minute walkthrough of finding, capturing, and confirming the missing piece in Sony's PTP-IP dialect that breaks every off-the-shelf client. The narrative below mirrors the actual session that motivated this skill.

> Disclaimer: hex bytes shown here come from a sanitized excerpt; the synthetic [`examples/sony_a7m4_handshake.pcap`](../examples/sony_a7m4_handshake.pcap) reproduces the same protocol shape with no real-device data. References to "Sony" and "PTP-IP" are nominative and do not imply any commercial relationship — see [Trademarks in README](../README.md#trademarks).

---

## 1. Symptom — the bug nobody had a clean answer for

A custom iOS app needs to remotely control a Sony Alpha body over WiFi. The standard sequence works for Canon, Nikon, and older Sony bodies:

```
TCP connect → Init Command → Init Event → OpenSession (PTP 0x1002) → done
```

On the A7 IV (firmware 6.01) every step succeeds, but the *next* command — `GetDeviceInfo (0x1001)` — hangs. No error, no response, the camera just stops. Public docs blame "vendor extensions" without saying which extensions.

Vendor camera-control apps work fine on the same camera, same iPhone, same WiFi. Whatever they're doing differently is on the wire. Time to look.

## 2. Capture — both halves of the conversation

Two parallel streams matter: the BLE pairing that hands the iPhone the WiFi credentials, and the WiFi traffic that follows. Without both, you can't tell which channel an unfamiliar command is on.

```bash
./scripts/capture-both.sh sony_session
# … on iPhone: pair the camera and exercise live view + a single shot …
# Ctrl+C
```

Output: `sony_session_ble.pcap` (~1 MB) and `sony_session_wifi.pcap` (~1.3 GB if live view runs for a couple of minutes — it's a *lot* of JPEG frames). No hardware sniffer, no jailbreak, no Configuration Profile — `idevicebtlogger` and `rvictl` were both authored by Apple-adjacent projects years ago.

## 3. First-pass triage

```bash
tshark -r sony_session_wifi.pcap -q -z conv,tcp | head
```

```
192.168.0.12:58912 ↔ 192.168.122.1:15740   31070→ / 23963← / 47 MB
192.168.0.12:58916 ↔ 192.168.122.1:60152    6623→ /  2429← / 9.3 MB
192.168.0.12:58913 ↔ 192.168.122.1:15740    190→  /  232← / 30 KB
```

Three flows. `15740` is PTP-IP standard — that's the main control channel and a second connection for events. **`60152` is unexpected.** Quick HTTP body inspection:

```
GET /liveviewstream?!N!*:*:image/jpeg:*!!!!!!!! HTTP/1.1
host: 192.168.122.1:60152

HTTP/1.1 200 OK
Transfer-Encoding: chunked
Content-Type: image/jpeg
Server: UPnP/1.0 SonyImagingDevice/1.0
```

Sony runs live view as plain chunked HTTP on a private port — not PTP-IP "GetLiveviewImage" like the older E-mount bodies. That's mystery #1 solved (live view ≠ control channel; you don't need PTP-IP to render a viewfinder). But `OpenSession` hangs on the *control* channel, so back to 15740.

## 4. The control-channel timeline

```bash
tshark -r sony_session_wifi.pcap -Y "ptpip" \
  -T fields -e frame.time_relative -e ip.src -e tcp.payload \
  | python3 scripts/decode_ptp_ip.py | head -30
```

Decoded:

```
T+0.000s →cam   InitCmdReq Name='ExampleApp' GUID=…
T+0.006s cam→   InitCmdAck Name='ILCE-7M4' Conn=…
T+0.012s →cam   InitEventReq
T+0.018s cam→   InitEventAck
T+0.024s →cam   OpReq Op=0x1002(OpenSession) Txn=1 params=['0x41']
T+0.030s cam→   OpResp Code=0x2001 Txn=1                 ← OK
T+0.036s →cam   OpReq Op=0x1001(GetDeviceInfo) Txn=2
T+0.042s cam→   StartData Txn=2                          ← here the vendor app gets a response
T+0.048s →cam   OpReq Op=0x9201 Txn=3 params=['0x1','0x0','0x0']  ← what's this?
T+0.054s cam→   OpResp Code=0x2001 Txn=3
T+0.060s →cam   OpReq Op=0x9201 Txn=4 params=['0x2','0x0','0x0']
T+0.066s cam→   OpResp Code=0x2001 Txn=4
T+0.072s →cam   OpReq Op=0x9202 Txn=5 params=['0x12c']
T+0.078s cam→   OpResp Code=0x2001 Txn=5
T+0.084s →cam   OpReq Op=0x9201 Txn=6 params=['0x3','0x0','0x0']
```

Three calls to `0x9201` interleaved with one `0x9202`. None of these are in the public PTP standard.

Cross-reference [libgphoto2's ptp.h](https://github.com/gphoto/libgphoto2/blob/master/camlibs/ptp2/ptp.h) — these are documented as Sony private extensions:

| OpCode | Name | Notes |
|--------|------|------|
| `0x9201` | `SonySDIOConnect` | three-step handshake `(1,0,0)` → `(2,0,0)` → `(3,0,0)` |
| `0x9202` | `SDIOGetExtDeviceInfo` | property descriptor blob, called between SDIOConnect step 2 and step 3 |
| `0x9207` | `SDIOControlDeviceB` | shutter / AF / focus control (PropID 0xd2c1 = S1 half-press, 0xd2c2 = S2 full-press) |
| `0x9209` | `SDIOGetAllDevicePropData` | per-frame state polling |
| `0x9211` | `SonyGetPartialObject` | image transfer in chunks after capture |

The dictionary in [`scripts/decode_ptp_ip.py`](../scripts/decode_ptp_ip.py) is built on top of those names — public prior art, not derived from a proprietary binary.

## 5. The hypothesis

Modern Sony Alpha bodies treat the standard PTP `OpenSession` as a *partial* opening. The session is created, but command dispatch is gated until the camera's vendor SDK has performed its own initialization three-way handshake. Without it, `GetDeviceInfo` and everything else queue silently behind a state machine that's never released.

The vendor app calls:

```
OpenSession(0x41)
GetDeviceInfo                      [some clients skip this and still work]
SonySDIOConnect(1, 0, 0)           [step 1 of 3]
SonySDIOConnect(2, 0, 0)           [step 2 of 3]
SDIOGetExtDeviceInfo(0x12c)        [pulls Sony-specific PropCodes]
SonySDIOConnect(3, 0, 0)           [step 3 — gate now open]
… everything works …
```

## 6. Verification

Add the three-step handshake to the custom client. Same camera, same iPhone, same WiFi. `GetDeviceInfo` returns a 471-byte property descriptor blob; `SDIOControlDeviceB(0xd2c2, 1)` triggers an actual shutter actuation. Live view can be opened separately via `GET /liveviewstream` on port 60152 without any PTP-IP coupling.

Total elapsed from "PTP hangs after OpenSession" to "shutter clicks via custom client": about 30 minutes, dominated by waiting for live view to capture enough frames to fill out the timeline.

## 7. What we did NOT need

- **Hardware BLE sniffer** — `idevicebtlogger` gave us decrypted HCI from the iPhone's own kernel
- **Jailbreak** — `rvictl` is a stock Apple tool
- **Configuration Profile** — `idevicebtlogger` authenticates via libimobiledevice's lockdown channel
- **Decompiling any vendor app** — every byte we needed was visible on the wire
- **Reading anyone else's encrypted traffic** — we captured our own iPhone observing our own camera

## 8. Generalizing

This same pattern — *standard protocol works partially, vendor extension gates the rest* — shows up in:

- Canon EOS bodies after firmware ~5.0 (different magic, similar shape)
- Some Bluetooth smart locks (BLE GATT pairing succeeds, but commands gated by an app-level token)
- Tuya provisioning (HTTP discovery succeeds, but device control needs a per-pairing local key)

The capture-and-cross-reference workflow generalizes; only the protocol-specific decoder changes. PRs welcome to extend the decoder for new vendors.
