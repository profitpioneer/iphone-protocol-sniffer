#!/usr/bin/env python3
"""Synthesize a Sony A7M4 PTP-IP handshake pcap from scratch.

PRIVACY GUARANTEE
-----------------
This file is NOT derived from any real capture. Every byte is procedurally
constructed in pure Python from the public ISO 15740 PTP-IP framing spec
plus publicly-observable Sony OpCode numbers (0x9201/0x9202/0x9207 etc.).

  - IP addresses: RFC 1918 private space (192.168.0.0/16 / 192.168.122.0/24)
  - MAC addresses: locally-administered range (02:00:00:00:00:0x), not assigned
  - GUIDs: visibly fake patterns ("e1aab1e1ebadc0de…"), not vendor IDs
  - No serial numbers, no WiFi credentials, no device identifiers, no PII

The pcap this script outputs contains zero data that could fingerprint any
real iPhone, real camera, or real user. Safe to commit and redistribute.

Usage:
    python3 generate_sample.py [output.pcap]
"""

import struct
import sys
from pathlib import Path


# ---------- PTP-IP frame builders ----------

def ptpip_init_cmd_req(guid: bytes, name: str) -> bytes:
    name_utf16 = name.encode("utf-16-le") + b"\x00\x00"
    body = guid + name_utf16 + struct.pack("<I", 0x00010000)
    length = 8 + len(body)
    return struct.pack("<II", length, 1) + body


def ptpip_init_cmd_ack(conn: int, guid: bytes, name: str) -> bytes:
    name_utf16 = name.encode("utf-16-le") + b"\x00\x00"
    body = struct.pack("<I", conn) + guid + name_utf16 + struct.pack("<I", 0x00010000)
    length = 8 + len(body)
    return struct.pack("<II", length, 2) + body


def ptpip_init_event_req(conn: int) -> bytes:
    return struct.pack("<II", 12, 3) + struct.pack("<I", conn)


def ptpip_init_event_ack() -> bytes:
    return struct.pack("<II", 8, 4)


def ptpip_op_req(opcode: int, txn: int, params, data_phase: int = 1) -> bytes:
    body = struct.pack("<IHI", data_phase, opcode, txn)
    for p in params:
        body += struct.pack("<I", p)
    length = 8 + len(body)
    return struct.pack("<II", length, 6) + body


def ptpip_op_resp(code: int, txn: int, params=()) -> bytes:
    body = struct.pack("<HI", code, txn)
    for p in params:
        body += struct.pack("<I", p)
    length = 8 + len(body)
    return struct.pack("<II", length, 7) + body


# ---------- Network framing ----------

def ip_checksum(data: bytes) -> int:
    s = 0
    for i in range(0, len(data), 2):
        if i + 1 < len(data):
            s += (data[i] << 8) | data[i + 1]
        else:
            s += data[i] << 8
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def make_ipv4(src_ip: bytes, dst_ip: bytes, payload_len: int, ident: int) -> bytes:
    total_len = 20 + payload_len
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, ident, 0x4000, 64, 6, 0, src_ip, dst_ip,
    )
    csum = ip_checksum(hdr)
    return hdr[:10] + struct.pack("!H", csum) + hdr[12:]


def make_tcp(sport: int, dport: int, seq: int, ack: int, flags: int) -> bytes:
    return struct.pack(
        "!HHIIHHHH",
        sport, dport, seq, ack,
        (5 << 12) | flags,  # data offset 5 words = 20 bytes, no options
        8192, 0, 0,         # window, checksum (left 0 — wireshark accepts), urgent
    )


def make_eth_packet(src_mac: bytes, dst_mac: bytes,
                    src_ip: bytes, dst_ip: bytes,
                    sport: int, dport: int,
                    seq: int, ack: int, flags: int,
                    payload: bytes, ident: int) -> bytes:
    tcp = make_tcp(sport, dport, seq, ack, flags)
    ip = make_ipv4(src_ip, dst_ip, len(tcp) + len(payload), ident)
    eth = dst_mac + src_mac + b"\x08\x00"
    return eth + ip + tcp + payload


# ---------- pcap writer ----------

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1


def write_pcap(packets, out_path: str) -> None:
    with open(out_path, "wb") as f:
        f.write(struct.pack(
            "<IHHIIII",
            PCAP_MAGIC, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET,
        ))
        for ts, pkt in packets:
            sec = int(ts)
            usec = int((ts - sec) * 1e6)
            f.write(struct.pack("<IIII", sec, usec, len(pkt), len(pkt)))
            f.write(pkt)


# ---------- Scenario ----------

def build_handshake_session():
    """Sony A7M4 three-step SDIOConnect + shutter sequence."""
    # Documentation-only MAC ranges (RFC 7042 et al — locally administered, not assigned)
    iphone_mac = bytes.fromhex("020000000001")
    camera_mac = bytes.fromhex("020000000002")

    # Same private subnets as a real Sony Direct AP capture, so docs match
    iphone_ip = bytes([192, 168, 0, 12])
    camera_ip = bytes([192, 168, 122, 1])
    iphone_port = 58912
    camera_port = 15740

    # Mock GUIDs — visibly fake, not a real client/device fingerprint
    guid_app = bytes.fromhex("e1aab1e1ebadc0deeFAB1eb1eebadc0de"[:32])
    guid_cam = bytes(8) + bytes.fromhex("ffff020000000002")

    state = {"sa": 1000, "sb": 5000, "t": 0.0, "id": 0x100}

    def add(direction: str, payload: bytes, dt: float = 0.006):
        state["t"] += dt
        state["id"] += 1
        if direction == "c2s":
            pkt = make_eth_packet(
                iphone_mac, camera_mac, iphone_ip, camera_ip,
                iphone_port, camera_port,
                state["sa"], state["sb"], 0x18, payload, state["id"],
            )
            state["sa"] += len(payload)
        else:
            pkt = make_eth_packet(
                camera_mac, iphone_mac, camera_ip, iphone_ip,
                camera_port, iphone_port,
                state["sb"], state["sa"], 0x18, payload, state["id"],
            )
            state["sb"] += len(payload)
        packets.append((state["t"], pkt))

    packets = []

    # 1. PTP-IP command channel handshake
    add("c2s", ptpip_init_cmd_req(guid_app, "ExampleApp"))
    add("s2c", ptpip_init_cmd_ack(0xDEADBEEF, guid_cam, "ExampleCamera"))

    # 2. Event channel
    add("c2s", ptpip_init_event_req(0xDEADBEEF))
    add("s2c", ptpip_init_event_ack())

    # 3. Standard PTP startup
    add("c2s", ptpip_op_req(0x1002, 1, [0x41]))         # OpenSession
    add("s2c", ptpip_op_resp(0x2001, 1))                # OK
    add("c2s", ptpip_op_req(0x1001, 2, []))             # GetDeviceInfo
    add("s2c", ptpip_op_resp(0x2001, 2))                # OK (data phase elided in mock)

    # 4. Sony three-step SDIOConnect (the secret sauce)
    add("c2s", ptpip_op_req(0x9201, 3, [1, 0, 0]))      # SDIOConnect step 1
    add("s2c", ptpip_op_resp(0x2001, 3))
    add("c2s", ptpip_op_req(0x9201, 4, [2, 0, 0]))      # step 2
    add("s2c", ptpip_op_resp(0x2001, 4))
    add("c2s", ptpip_op_req(0x9202, 5, [0x12C]))        # GetExtDeviceInfo
    add("s2c", ptpip_op_resp(0x2001, 5, [0x136]))
    add("c2s", ptpip_op_req(0x9201, 6, [3, 0, 0]))      # step 3 — camera now ready
    add("s2c", ptpip_op_resp(0x2001, 6))

    # 5. Shutter via SDIOControlDevice (PropID 0xd2c2 = S2 full-press, 0xd2c1 = S1 half-press)
    add("c2s", ptpip_op_req(0x9207, 14, [0xD2C2], data_phase=2), dt=0.5)  # full-press
    add("s2c", ptpip_op_resp(0x2001, 14))
    add("c2s", ptpip_op_req(0x9207, 15, [0xD2C1], data_phase=2))           # half-press release
    add("s2c", ptpip_op_resp(0x2001, 15))

    return packets


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "sony_a7m4_handshake.pcap"
    packets = build_handshake_session()
    write_pcap(packets, str(out))
    print(f"Wrote {out} ({len(packets)} packets, {out.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
