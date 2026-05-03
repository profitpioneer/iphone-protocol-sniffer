# Examples

## `sony_a7m4_handshake.pcap` — synthetic Sony A7M4 PTP-IP handshake

Hand-constructed pcap (no real capture data) demonstrating the protocol shape that a vendor camera-control app produces against a Sony Alpha body. 20 packets, 1.8 KB. Use it as a fixture to verify `decode_ptp_ip.py` works on your machine before you have your own captures.

### Try it

```bash
# Decode with the bundled Python script
tshark -r examples/sony_a7m4_handshake.pcap -Y "ptpip" \
  -T fields -e frame.time_relative -e ip.src -e tcp.payload \
  | python3 scripts/decode_ptp_ip.py
```

Expected output:

```
[0.000s →cam]  [InitCmdReq] Name='ExampleApp' Ver=0x00010000
[0.006s cam→]  [InitCmdAck] Name='ExampleCamera' Conn=3735928559
[0.024s →cam]  [OpReq] Op=0x1002(OpenSession) Txn=1 params=['0x41']
[0.036s →cam]  [OpReq] Op=0x1001(GetDeviceInfo) Txn=2
[0.048s →cam]  [OpReq] Op=0x9201(SonySDIOConnect) Txn=3 params=['0x1','0x0','0x0']
[0.060s →cam]  [OpReq] Op=0x9201(SonySDIOConnect) Txn=4 params=['0x2','0x0','0x0']
[0.072s →cam]  [OpReq] Op=0x9202(SDIOGetExtDeviceInfo) Txn=5 params=['0x12c']
[0.084s →cam]  [OpReq] Op=0x9201(SonySDIOConnect) Txn=6 params=['0x3','0x0','0x0']
[0.584s →cam]  [OpReq] Op=0x9207(SDIOControlDeviceB) Txn=14  (PropID 0xd2c2 = S2_Button)
[0.602s →cam]  [OpReq] Op=0x9207(SDIOControlDeviceB) Txn=15  (PropID 0xd2c1 = S1_Button)
```

### Regenerate

The pcap is reproducible from `generate_sample.py`:

```bash
python3 examples/generate_sample.py
```

The generator is ~150 lines, depends only on the Python stdlib, and is the authoritative spec for what's in the pcap. Edit it to add new sequences (e.g., a different camera vendor, a longer session, a failure scenario) and regenerate.

### Why a synthetic pcap, not a real one?

iPhone captures via `rvictl` use **PKTAP** format, which embeds per-packet process metadata — meaning the pcap reveals every iOS app that was running concurrently (WeChat, mail, third-party SDKs, system daemons). That's not protocol secrets, but it's enough to fingerprint a user. tshark cannot losslessly downconvert PKTAP to standard pcap.

Synthesizing the pcap from scratch sidesteps this entirely: every byte is documented, no real-world fingerprint, fully reproducible, perfect for tutorials and CI fixtures.

### What's *not* in the synthetic pcap

This is a teaching fixture, not a complete protocol corpus. Things you'd see in a real capture but won't see here:

- **Data phase packets** for `GetDeviceInfo` (the camera's 471-byte property descriptor blob). Mocked as a bare response.
- **`SDIOGetAllDevicePropData` (0x9209)** event-polling loop that runs continuously during a real session.
- **Liveview HTTP stream on TCP/60152** — that's a separate channel altogether.
- **`SonyGetPartialObject` (0x9211)** image-transfer chunks.
- **TCP 3-way handshake**, retransmissions, real ACK numbers, real checksums (TCP checksums are zeroed; tshark accepts this).

If you want to extend the fixture to cover any of these, edit `generate_sample.py` and submit a PR.
