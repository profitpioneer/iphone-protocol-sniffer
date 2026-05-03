#!/usr/bin/env python3
"""
Decode PTP-IP frames from tshark hex output, with Sony private OpCode dictionary.

Usage:
    tshark -r wifi.pcap -Y "ptpip && tcp.port == 15740" \\
      -T fields -e frame.time_relative -e ip.src -e tcp.payload \\
      | python3 decode_ptp_ip.py

Each input line is expected to be: <time>\\t<src_ip>\\t<hex_payload>

A TCP segment can carry multiple PTP-IP packets back-to-back, so we walk
the buffer parsing length-prefixed frames until exhausted.
"""

import sys
import struct
from typing import Optional

# Standard PTP operation codes (subset commonly seen in camera control)
PTP_OPS = {
    0x1001: "GetDeviceInfo",
    0x1002: "OpenSession",
    0x1003: "CloseSession",
    0x1004: "GetStorageIDs",
    0x1005: "GetStorageInfo",
    0x1006: "GetNumObjects",
    0x1007: "GetObjectHandles",
    0x1008: "GetObjectInfo",
    0x1009: "GetObject",
    0x100a: "GetThumb",
    0x100b: "DeleteObject",
    0x100d: "InitiateCapture",
    0x100e: "FormatStore",
    0x100f: "ResetDevice",
    0x1014: "GetDevicePropDesc",
    0x1015: "GetDevicePropValue",
    0x1016: "SetDevicePropValue",
    0x101b: "GetPartialObject",
    # Sony private (observed against ILCE-7M4 firmware 6.01)
    0x9201: "SonySDIOConnect",
    0x9202: "SDIOGetExtDeviceInfo",
    0x9203: "Sony_9203",
    0x9204: "Sony_9204",
    0x9205: "SonySetControlDeviceA",      # set property value
    0x9206: "Sony_9206",
    0x9207: "SonySetControlDeviceB",      # control device (shutter, AF, etc.)
    0x9208: "Sony_9208",
    0x9209: "SonyGetAllDevicePropData",   # event-driven property polling
    0x920a: "Sony_920A",
    0x920b: "Sony_920B",
    0x920c: "Sony_920C",
    0x920d: "Sony_920D",
    0x920e: "Sony_920E",
    0x920f: "Sony_920F",
    0x9211: "SonyGetPartialObject",       # used for image transfer chunks
}

# PTP-IP packet types (from PTP-IP spec)
PTP_IP_TYPES = {
    1: "InitCmdReq",
    2: "InitCmdAck",
    3: "InitEventReq",
    4: "InitEventAck",
    5: "InitFailed",
    6: "OpReq",
    7: "OpResp",
    8: "Event",
    9: "StartData",
    10: "Data",
    11: "EndData",
    12: "Cancel",
    13: "ProbeReq",
    14: "ProbeResp",
}

# Sony device property codes (subset — extend as you discover more)
SONY_PROPS = {
    0xd2c1: "S1_Button",       # half-press shutter / AF lock
    0xd2c2: "S2_Button",       # full-press shutter
    0xd2c3: "AEL_Button",
    0xd2c8: "Movie_Rec_Button",
    0xd2e4: "Focus_Position",
}


def decode_packet(buf: bytes, offset: int) -> Optional[int]:
    """Decode one PTP-IP packet starting at offset. Returns next offset or None."""
    if offset + 8 > len(buf):
        return None
    length = struct.unpack_from("<I", buf, offset)[0]
    ptype = struct.unpack_from("<I", buf, offset + 4)[0]
    if length < 8 or offset + length > len(buf):
        # Truncated or invalid; bail out
        return None

    body = buf[offset + 8 : offset + length]
    tname = PTP_IP_TYPES.get(ptype, f"type{ptype}")
    line = f"  [{tname:11s}] len={length}"

    if ptype == 6 and len(body) >= 10:  # OpReq
        dp, op, tx = struct.unpack_from("<IHI", body, 0)
        params = []
        for i in range(10, len(body), 4):
            if i + 4 <= len(body):
                params.append(struct.unpack_from("<I", body, i)[0])
        opname = PTP_OPS.get(op, f"0x{op:04x}")
        # Annotate first param as a known Sony property when applicable
        prop_hint = ""
        if op in (0x9205, 0x9207) and params:
            propname = SONY_PROPS.get(params[0], None)
            if propname:
                prop_hint = f"  (PropID 0x{params[0]:04x} = {propname})"
        line += (
            f" OpReq DataPhase={dp} Op=0x{op:04x}({opname}) Txn={tx} "
            f"params={[hex(p) for p in params]}{prop_hint}"
        )

    elif ptype == 7 and len(body) >= 6:  # OpResp
        code, tx = struct.unpack_from("<HI", body, 0)
        params = []
        for i in range(6, len(body), 4):
            if i + 4 <= len(body):
                params.append(struct.unpack_from("<I", body, i)[0])
        line += f" OpResp Code=0x{code:04x} Txn={tx} params={[hex(p) for p in params]}"

    elif ptype == 9 and len(body) >= 12:  # StartData
        tx = struct.unpack_from("<I", body, 0)[0]
        total = struct.unpack_from("<Q", body, 4)[0]
        line += f" StartData Txn={tx} total={total}"

    elif ptype == 10 and len(body) >= 4:  # Data
        tx = struct.unpack_from("<I", body, 0)[0]
        payload = body[4:]
        preview = payload[:48].hex()
        suffix = "…" if len(payload) > 48 else ""
        line += f" Data Txn={tx} payload[{len(payload)}]={preview}{suffix}"

    elif ptype == 11 and len(body) >= 4:  # EndData
        tx = struct.unpack_from("<I", body, 0)[0]
        payload = body[4:]
        line += f" EndData Txn={tx} payload={payload[:32].hex()}"

    elif ptype == 8 and len(body) >= 6:  # Event
        ec, tx = struct.unpack_from("<HI", body, 0)
        line += f" Event Code=0x{ec:04x} Txn={tx} extra={body[6:].hex()}"

    elif ptype == 1 and len(body) >= 16:  # InitCmdReq
        guid = body[0:16].hex()
        # Name follows as UTF-16LE up to a 4-byte version field
        rest = body[16:]
        # Heuristic: trailing 4 bytes are version, rest is UTF-16LE name with NUL term
        if len(rest) >= 6:
            name = rest[:-4].decode("utf-16-le", errors="replace").rstrip("\x00")
            ver = struct.unpack_from("<I", rest, len(rest) - 4)[0]
            line += f" InitCmdReq GUID={guid} Name={name!r} Ver=0x{ver:08x}"
        else:
            line += f" InitCmdReq raw={body.hex()}"

    elif ptype == 2 and len(body) >= 20:  # InitCmdAck
        conn = struct.unpack_from("<I", body, 0)[0]
        guid = body[4:20].hex()
        rest = body[20:]
        try:
            name = rest[:-4].decode("utf-16-le", errors="replace").rstrip("\x00")
        except Exception:
            name = "?"
        line += f" InitCmdAck Conn={conn} GUID={guid} Name={name!r}"

    else:
        line += f" raw[{len(body)}]={body[:32].hex()}{'…' if len(body) > 32 else ''}"

    print(line)
    return offset + length


def main() -> None:
    last_ts: Optional[float] = None
    for raw in sys.stdin:
        parts = raw.rstrip("\n").split("\t")
        if len(parts) < 3:
            continue
        try:
            ts = float(parts[0])
        except ValueError:
            continue
        src = parts[1]
        hexstr = parts[2].replace(":", "").replace(" ", "")
        if not hexstr:
            continue
        try:
            buf = bytes.fromhex(hexstr)
        except ValueError:
            continue

        # Heuristic direction tag: customize for your capture if IPs differ
        direction = "→cam" if any(s in src for s in ("0.12", "31.71")) else "cam→"
        delta = f" (+{ts - last_ts:.3f}s)" if last_ts is not None else ""
        last_ts = ts
        print(f"\n[{ts:.3f}s {direction}]{delta}")

        offset = 0
        while offset < len(buf):
            new_offset = decode_packet(buf, offset)
            if new_offset is None or new_offset <= offset:
                break
            offset = new_offset


if __name__ == "__main__":
    main()
