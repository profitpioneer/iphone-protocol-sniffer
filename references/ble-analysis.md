# BLE analysis playbook

## The packet stack

```
HCI (host ↔ controller commands)
└─ HCI ACL (logical-layer data)
   └─ L2CAP (channel multiplexing — channel 4 = ATT, 6 = SMP)
      ├─ ATT (attribute protocol — GATT reads/writes/notifies)
      └─ SMP (security manager — pairing, key distribution)
```

`tshark` filters: `bthci_evt`, `bthci_cmd`, `bthci_acl`, `btl2cap`, `btatt`, `btsmp`.

## Identifying your device's connection

iPhone has many BLE peers active simultaneously (watch, AirPods, fitness band, car keys). The first thing you do with any BLE pcap is filter to one connection.

```bash
# List the BD_ADDRs that connected during capture, with their connection handle
tshark -r ble.pcap -Y "bthci_evt.le_meta_subevent == 0x0a" \
  -T fields -e frame.time_relative -e bthci_evt.bd_addr -e bthci_evt.connection_handle
```

Match the BD_ADDR to your device (the camera, lock, etc.) — its connection handle (e.g., `0x0404`) becomes the filter for everything else: `bthci_acl.chandle == 0x0404`.

**Trap**: connection handles get reused. If your device disconnects and reconnects mid-capture, it might be `0x0403` for the first connection and `0x0404` for the second — and `0x0403` may be claimed by a different device after the disconnect. Always cross-check the BD_ADDR per time window if you see discontinuities.

## ATT opcodes you'll meet

| Opcode | Name | Direction | Notes |
|--------|------|-----------|------|
| 0x01 | Error Response | server → client | Look at the `Error Code` field — anything 0x80-0x9F is application-defined |
| 0x02 | Exchange MTU Request | client → server | Negotiates packet size |
| 0x04 | Find Information Request | client → server | Service / characteristic discovery |
| 0x08 | Read by Type Request | client → server | Discovery |
| 0x0a | Read Request | client → server | Read a characteristic |
| 0x0b | Read Response | server → client | |
| 0x12 | **Write Request** | client → server | **The interesting one** — the app sending commands |
| 0x13 | Write Response | server → client | |
| 0x52 | Write Command | client → server | No response expected |
| 0x1b | **Handle Value Notification** | server → client | Server-pushed update (subscribed via CCCD) |
| 0x1d | Handle Value Indication | server → client | Like notify but acknowledged |
| 0x1e | Handle Value Confirmation | client → server | Ack for indication |

## Subscribing to notifications (CCCD)

To receive `0x1b` notifications, the client must first write `0x0001` (or `0x0002` for indications) to the **Client Characteristic Configuration Descriptor** (CCCD, UUID `0x2902`) of the characteristic. The CCCD usually sits at `value_handle + 1` of the corresponding characteristic.

If you see writes to apparently random handles like `0x003e`, `0x0021` etc. with value `0x0001`, those are CCCDs — the app is enabling notifications. tshark's verbose mode confirms:

```bash
tshark -r ble.pcap -Y "btatt.handle == 0x003e" -V | grep -E "UUID|Service UUID|Characteristic UUID"
```

## Application errors (0x80-0x9F)

ATT defines errors 0x01-0x11 plus a vendor-specific range 0x80-0x9F. iOS/CoreBluetooth doesn't recognize the application range and won't surface them through the normal pairing-required dialog flow, so apps see a raw error.

Example from a Sony camera:
- `0x9D` returned on read of CC06/CC07 = "user hasn't approved this connection on the camera screen yet"
- `0x90` returned on write of EE01 = a benign acknowledgement that the high-level command was received but not yet actionable

These codes are **device-specific** — there's no universal table. To learn what they mean for your device, correlate with state changes (notify packets, user actions on the device) within the same time window.

## SMP pairing analysis

```bash
tshark -r ble.pcap -Y "btsmp" -T fields -e frame.time_relative -e btsmp.opcode -e _ws.col.Info
```

The first two messages are the negotiation:

1. **Pairing Request** (client) — proposes AuthReq flags (Bonding, MITM, SecureConnection, Keypress) and key distribution
2. **Pairing Response** (server) — accepts or downgrades

If the server's Pairing Response strips `SecureConnection` from the AuthReq flags, the connection falls back to **BLE Legacy Pairing** — older, weaker key derivation. Many embedded devices still do this for compatibility.

Then:
3. Pairing Confirm × 2 (random nonce commitments)
4. Pairing Random × 2 (the actual nonces — STK derivation)
5. Encryption Change event in HCI (LTK is now active)
6. Key Distribution: LTK / Central Identification / IRK / Identity Address — both directions

After the Encryption Change event, all subsequent ATT traffic in the pcap is **encrypted on the air** but **plaintext in this capture** (because we're capturing at the iPhone host level, after the link-layer decryption).

## Common BLE patterns by device class

**Cameras (Sony, Canon, Nikon):**
1. Discover services
2. Subscribe to notify on a "state" characteristic
3. Optionally write a "vendor handshake" command
4. Write a "trigger pairing" byte → iOS SMP dialog
5. After SMP completes, read WiFi credentials from specific characteristics (often gated behind an additional state notification confirming user-side approval)

**Smart locks:**
1. Subscribe to notify
2. Write encrypted command (the lock has its own application-layer crypto on top of BLE)
3. Receive notify with the response
4. The cleartext content is a JSON or TLV envelope wrapping the actual command

**Fitness scales / bands:**
1. Auth handshake (often a challenge-response with a serial-number-derived secret)
2. Subscribe to notify
3. Receive periodic measurements

**Generic IoT (Tuya, Mi):**
1. Auth handshake using the device's pairing token (set during initial setup)
2. AES-encrypted JSON envelopes

When the application-layer payload is encrypted, BLE capture alone won't reveal it — you'd need to also extract the key from the app (decompile, runtime hooking) or capture the initial pairing where the key is exchanged.
