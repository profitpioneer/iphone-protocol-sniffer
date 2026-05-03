# Pre-publish checklist

Run through this before pushing the repo public.

## Code & docs

- [ ] All scripts executable (`chmod +x scripts/*.sh scripts/*.py`)
- [ ] `scripts/check-tools.sh` runs clean on a fresh machine
- [ ] Python decoder syntax-checks (`python3 -m py_compile scripts/decode_ptp_ip.py`)
- [ ] No personal paths leaked (`grep -rn "/Users/profitpioneer\|profitpioneer@" .`)
- [ ] No real WiFi PSKs or device serials in any markdown
- [ ] LICENSE present and dated
- [ ] DISCLAIMER.md present
- [ ] `Scope of support` section in README

## Repo housekeeping

- [ ] `.gitignore` excludes `*.pcap`, `*.pklg`, `*.logarchive`, `captures/`, `*-workspace/`
- [ ] `evals/evals.json` references no path under `~/Users/profitpioneer/...`
- [ ] No `examples/*.pcap` containing real credentials (see "sample data" below)

## GitHub repo settings to configure after push

### Topics (critical for discovery)

```
reverse-engineering, packet-capture, wireshark, ios, ios-internals,
bluetooth-low-energy, ptp-ip, sony-camera, libimobiledevice,
claude-code, claude-skill
```

### About (one-line)

> Reverse-engineer iPhone↔device protocols (BLE/WiFi) without a hardware sniffer. Captures decrypted HCI + WiFi via libimobiledevice and rvictl, decodes PTP-IP and Sony private opcodes.

### Repo features

- [ ] Issues enabled
- [ ] Discussions enabled (lower-friction Q&A than issues for "how do I capture X")
- [ ] Wiki disabled (keep all docs in `references/`)

## Sample data (matters for first-impression UX)

Ship **one heavily-sanitized example pcap** at `examples/sony_a7m4_handshake.pcap` so users can run `decode_ptp_ip.py` against something real before they own the hardware. Constraints:

- Filtered to a single TCP stream covering only the PTP-IP three-step handshake (≤200 packets, <50 KB)
- WiFi credentials and device serials NOT present (drop the BLE channel entirely from the example)
- Test: `tshark -r examples/sony_a7m4_handshake.pcap | grep -iE "password|psk|did=|corpId|serial"` should be empty

Document it: `examples/README.md` says what's in the pcap and how to run the decoder against it.

## Demo material (Reddit / HN don't read READMEs cold — they look at the GIF)

15-second screencast, split-pane:
- **Left**: iPhone screen (or just a description of what the user is doing)
- **Right**: terminal showing `decode_ptp_ip.py` emitting PTP-IP frames in real time as the actions happen

Output formats to prepare:
- `assets/demo.gif` (under 5 MB for inline display in README)
- `assets/demo.mp4` (full-quality, link from README)

Embed the GIF near the top of README.md, right under the badges.

## Pre-launch dependency sanity check

The skill calls these tools — confirm against current versions on a fresh machine:

| Tool | Tested with | Likely-fine range |
|------|------------|-------------------|
| `idevicebtlogger` (libimobiledevice) | 1.3.x | 1.3.0+ |
| `tshark` (Wireshark) | 4.6.x | 4.0.0+ (built-in `ptpip` dissector and Bluetooth dissectors are stable since 3.6) |
| `rvictl` | macOS 14+ | macOS 12.0+ (built-in tool, rarely changes) |
| `tcpdump` | macOS-bundled 4.x | All macOS-bundled versions |
| `python3` | 3.9+ | 3.9+ (`struct`, no other deps) |

If `decode_ptp_ip.py` later grows dependencies, declare them in a `requirements.txt`.

## Edge cases the eval set should grow to cover

The current `evals/evals.json` has 3 cases (Sony / pcap analysis / Tuya guidance). Before tagging a v1.0, add:

- A non-standard MTU device (e.g., older Bluetooth peripherals that don't ATT-MTU-negotiate up — verifies handle filters still work when packet boundaries fall mid-attribute)
- A pcap from a device the model has zero prior knowledge about (forces the skill's "from raw bytes" path to do the work, not the model's training data)
- A WiFi-only iOS app that uses HTTPS for everything — verifies the skill correctly says "you need mitmproxy" rather than promising decryption

## Publishing announcement

When ready to publicize:

| Channel | Title pattern | Notes |
|---------|---------------|-------|
| Hacker News | `Show HN: Capture iPhone↔device traffic with libimobiledevice + rvictl` | post mid-week, 8am PT |
| /r/reverseengineering | `Reverse-engineering iOS app protocols without a $300 BLE sniffer` | embed demo GIF |
| /r/cybersecurity | same as above | crosspost |
| Mastodon (infosec.exchange) | thread with the GIF + 3 tweets of technical detail | tag #infosec #BLE |
| Twitter/X | thread, lead with the screencap | mention `@anthropicai` if the Claude angle is in the pitch |

Always include:

- Link to the Sony A7M4 case study (separate writeup at `docs/sony-a7m4-case-study.md`)
- Note that this packages tools that have existed for years (`libimobiledevice`, `rvictl`) into a workflow — credit the upstream projects
- DISCLAIMER link near the top
