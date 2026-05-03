# ios-protocol-capture

> **Zero-jailbreak. USB only.** Reverse-engineer how iOS apps talk to external devices — BLE pairing, WiFi commands, private protocols. iPhone exposes its full HCI + WiFi packet stream over USB, already decrypted, with no Configuration Profile, no jailbreak, no $300 hardware sniffer. This is a Claude Code skill packaging the workflow.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![macOS](https://img.shields.io/badge/macOS-required-black)
![Zero Jailbreak](https://img.shields.io/badge/jailbreak-not%20required-success)
![Claude Code](https://img.shields.io/badge/Claude%20Code-skill-orange)

> ⚠️ **For research on devices you own or are authorized to test.** See [DISCLAIMER.md](DISCLAIMER.md).

## How it works (no jailbreak, no hardware sniffer)

```
iPhone (target app)  ─USB─▶  rvictl  ─▶  rvi0 (decrypted IP packets)  ─▶  tcpdump  ─▶  pcap
                  ╲
                   ─USB─▶  idevicebtlogger  ─▶  pcap (decrypted HCI)
                                                                  ╲
                                                                   ─▶  tshark + decode_ptp_ip.py
                                                                   ─▶  Claude / your AI agent
                                                                   ─▶  protocol timeline + payload bytes
```

iOS is the endpoint of both the BLE link-layer encryption and the WiFi WPA association, so its kernel sees plaintext. Apple ships `rvictl` for IP and Apple co-maintains `idevicebtlogger` (via libimobiledevice) for HCI — both have existed for years. This skill packages them into a workflow and adds a Sony-aware decoder.

## What

Trying to figure out how the official vendor app talks to your camera / smart lock / IoT plug, so you can build your own client? You don't need a $300 BLE sniffer or Charles Proxy on the iPhone. The iPhone exposes:

- Its **full Bluetooth HCI stream** over USB via `idevicebtlogger` (libimobiledevice) — already decrypted because iOS is the BLE endpoint
- Its **full WiFi packet stream** over USB via Apple's `rvictl` Remote Virtual Interface — already decrypted because iOS is the WPA endpoint

This skill packages those tools into a 3-script workflow:

```
scripts/
├── capture-ble.sh      # BLE-only
├── capture-wifi.sh     # WiFi-only (rvictl + sudo tcpdump)
└── capture-both.sh     # Time-aligned BLE + WiFi (most reverse engineering tasks)
```

…plus a Python decoder for **PTP-IP + Sony private opcodes** (extensible to other protocols), and reference docs for analyzing BLE GATT/SMP and WiFi flows with `tshark`.

## Why this exists

While integrating a Sony A7 IV camera into a custom iOS app, every standard PTP-IP client failed: `OpenSession` succeeded, then everything hung. Capturing what a working third-party camera-control app does on the wire surfaced the answer instantly — Sony cameras require a private three-step handshake (`SonySDIOConnect 0x9201` with params `(1,0,0)`, `(2,0,0)`, `(3,0,0)`) before they accept any commands. You can't find this in Sony's public Camera Remote API docs because that's a different protocol on a different port. The same opcode set is documented in [libgphoto2's ptp.h](https://github.com/gphoto/libgphoto2/blob/master/camlibs/ptp2/ptp.h), so the dictionary in `decode_ptp_ip.py` builds on prior public reverse-engineering effort, not original derivation from a proprietary binary.

That kind of finding takes 30 minutes with this skill, vs. days with a hardware sniffer or no sniffer at all. The full Sony A7 IV protocol breakdown is in [docs/sony-a7m4-case-study.md](docs/sony-a7m4-case-study.md) (separate write-up).

## Install

You need **macOS** with an **iPhone connected via USB** (and "Trust this computer" tapped).

```bash
# clone into Claude's user-level skills dir
git clone https://github.com/<your-handle>/iphone-protocol-sniffer ~/.claude/skills/ios-protocol-capture

# verify toolchain (offers brew commands for anything missing)
~/.claude/skills/ios-protocol-capture/scripts/check-tools.sh
```

The verifier checks for `libimobiledevice` (provides `idevicebtlogger`), `wireshark` CLI (provides `tshark`), Apple's `rvictl` (built-in to macOS), and an iPhone connection. Missing pieces get a one-line `brew install` suggestion.

## Quick start (in Claude Code)

The skill auto-triggers when you mention reverse-engineering iOS↔device communication. Examples:

> *"My app's PTP/15740 connection to a Sony camera hangs after OpenSession — can you help me see what the vendor app does differently?"*

> *"Here's a pcap of my iPhone talking to a smart lock — figure out what's wrong with the pairing."*

> *"How do I see what API the official Tuya app uses to set up a smart plug?"*

Claude reads the skill, runs the right capture script, and walks you through the analysis.

## For AI agents

This repo doubles as a [Claude Code skill](https://docs.claude.com/en/docs/claude-code/skills). The `SKILL.md` at the repo root is what Claude reads — it has the YAML frontmatter Claude Code expects, plus instructions structured for an LLM agent rather than a human reader. Drop the whole repo into `~/.claude/skills/ios-protocol-capture/` and Claude auto-triggers it on relevant prompts.

If you're building your own agent (LangChain, custom tool-use loop, OpenAI function calling, etc.), the integration shape is:

| Capability | Tool | Input | Output |
|------------|------|-------|--------|
| Capture BLE | `scripts/capture-ble.sh <out.pcap>` | output path | pcap file |
| Capture WiFi | `scripts/capture-wifi.sh <out.pcap>` | output path | pcap file (requires sudo) |
| Capture both, time-aligned | `scripts/capture-both.sh <prefix>` | prefix path | `<prefix>_ble.pcap` + `<prefix>_wifi.pcap` |
| Decode PTP-IP frames | `python3 scripts/decode_ptp_ip.py` | tshark `-T fields` output via stdin | line-per-frame text |
| Verify environment | `scripts/check-tools.sh` | — | exit 0 if ready |

The decoder emits structured text (one decoded packet per line) that's easy to feed back into an LLM context for analysis. Wrap it in your agent's tool schema — for example, expose "capture session" as one tool and "decode pcap" as another, then have the agent call them in sequence.

The reference docs in `references/` (BLE / WiFi / tshark recipes / sanitization) are written so an LLM consulting them mid-task gets the right next move without reading the whole skill. Treat them as context-on-demand.

### System prompt snippet for your own agent

If you're not on Claude Code and want an LLM to drive this workflow, paste this into your system prompt:

```
You have access to ios-protocol-capture, a toolkit for analyzing iPhone↔device
traffic on macOS. Capture happens on the user's machine via these scripts (you
invoke, user has USB+sudo):

  - capture-ble.sh   <out.pcap>           BLE HCI capture (decrypted)
  - capture-wifi.sh  <out.pcap>           WiFi capture via rvi0 (decrypted)
  - capture-both.sh  <prefix>             both, time-aligned
  - decode_ptp_ip.py                      pipe tshark output → annotated frames

Workflow: (1) scope what to capture from the user's question, (2) run the right
capture script, (3) wait for user to perform the action on iPhone, (4) parse
the pcap with tshark+decoder, (5) report a *timeline* (T+0.0s relative) with
hex payloads and decoded structure for non-trivial commands.

Never fabricate hex bytes or opcodes. Quote what's actually in the pcap.
Apply sanitization rules from references/sanitization.md before showing
captures to the user.
```

## Manual usage (no Claude)

```bash
# Capture both BLE and WiFi while you do something on the iPhone
./scripts/capture-both.sh /tmp/myapp_session

# … iPhone does its thing, then Ctrl+C …

# See PTP-IP traffic decoded with Sony private opcodes
tshark -r /tmp/myapp_session_wifi.pcap -Y "ptpip" \
  -T fields -e frame.time_relative -e ip.src -e tcp.payload \
  | python3 scripts/decode_ptp_ip.py
```

Output looks like:

```
[137.504s →cam]    [InitCmdReq] Name='ExampleApp' GUID=4186d4f7…
[137.522s →cam]    [OpReq] Op=0x1002(OpenSession) Txn=1 params=['0x41']
[137.535s →cam]    [OpReq] Op=0x9201(SonySDIOConnect) Txn=3 params=['0x1','0x0','0x0']
[137.544s →cam]    [OpReq] Op=0x9201(SonySDIOConnect) Txn=4 params=['0x2','0x0','0x0']
[137.560s →cam]    [OpReq] Op=0x9201(SonySDIOConnect) Txn=6 params=['0x3','0x0','0x0']
[142.174s →cam]    [OpReq] Op=0x9207(SDIOControlDeviceB) Txn=14  (PropID 0xd2c1 = S1_Button)
```

## Repo layout

```
.
├── SKILL.md                    Skill manifest (Claude reads this)
├── scripts/
│   ├── check-tools.sh          Toolchain verifier
│   ├── capture-ble.sh          BLE HCI capture
│   ├── capture-wifi.sh         WiFi via rvi0 + tcpdump
│   ├── capture-both.sh         Time-aligned BLE + WiFi
│   └── decode_ptp_ip.py        PTP-IP + Sony opcode decoder
├── references/
│   ├── tools.md                Per-tool reference (idevicebtlogger, rvictl, tshark…)
│   ├── tshark-recipes.md       Common analysis filters
│   ├── ble-analysis.md         GATT, ATT, SMP playbook
│   ├── wifi-analysis.md        HTTP / PTP-IP / private-protocol playbook
│   └── sanitization.md         How to strip secrets before sharing pcaps
├── evals/evals.json            Test cases (used by Claude's skill-creator)
├── LICENSE
├── DISCLAIMER.md               Legal / ethical use
└── README.md
```

## What devices does this work on?

Anything that runs on your iPhone and talks to local hardware. Verified against:

- Sony cameras (PTP-IP + private 0x92xx + private 60152 liveview HTTP)

Should also work on, but not yet contributed:

- Canon, Nikon cameras (PTP-IP, similar private opcodes)
- Smart locks (BLE GATT only; vendors include August, Yale, Schlage; payloads often app-encrypted)
- Smart home (Tuya, Mi, HomeKit non-secure devices) — usually mDNS + JSON over HTTP
- Fitness scales / bands (BLE GATT, sometimes WiFi for firmware OTA)
- Action cameras (GoPro WiFi protocols, DJI)

If you successfully reverse-engineer a new protocol with this, **PRs welcome** to extend `scripts/decode_ptp_ip.py` and `references/`.

## Scope of support

This skill operates strictly on **observable wire traffic** at the network, transport, and application layers as seen from the iPhone's own kernel. It does not, will not, and is not designed to:

- Bypass Apple's code signing, app entitlements, or the Secure Enclave
- Extract keys from device firmware, app binaries, or system keychains
- Defeat application-layer encryption that uses keys you don't already have access to
- Circumvent technological measures protecting copyrighted works (DMCA §1201 / equivalent)

Reverse-engineering the **shape** of a protocol from packets you legitimately observe is generally protected research activity. Extracting **secrets** from a device or app you don't own is not, and isn't what this is for.

## Limitations

- **macOS only** (libimobiledevice + rvictl are macOS).
- **Cannot decrypt application-layer encryption.** If a smart lock wraps its payload in AES with a per-device key established at first pairing, the BLE capture won't reveal cleartext — you'd need to also extract the key (decompile / Frida / runtime hooking, outside this skill's scope).
- **Cannot capture iPhone↔cloud TLS in cleartext.** Apps reaching internet APIs use HTTPS; SNI is plaintext but bodies are not. For that, set up `mitmproxy` with the iPhone trusting your CA — separate workflow.
- **WPA3 SAE handshakes** on rvi0 — the captured packets are decrypted at the kernel level, so this works, but very new iOS / WiFi stack changes might affect it. File an issue if rvi0 stops yielding decrypted output on a new iOS version.

## Contributing

PRs welcome for:
- Additional protocol decoders (Canon, Nikon, GoPro, action cams)
- New device class playbooks in `references/`
- macOS / Apple Silicon edge cases discovered during use
- Translations (this README, DISCLAIMER) into other languages

Please **don't** contribute device-specific decryption keys, jailbreak-only techniques, or anything that would change this from "observe wire traffic" to "extract secrets from device firmware."

## Acknowledgments

- [libimobiledevice](https://libimobiledevice.org) — `idevicebtlogger` and friends
- Apple — `rvictl` (Remote Virtual Interface for iOS development since 2010s)
- [Wireshark](https://www.wireshark.org) — pcap analysis
- The Sony / PTP-IP reverse-engineering community ([gphoto2](https://github.com/gphoto/libgphoto2), [libsony-ptp](https://github.com/Bloodevil/sony_camera_api), various forums) for prior art that informed the opcode dictionary

## Trademarks

iPhone, iOS, and Apple are trademarks of Apple Inc. Sony and Alpha are trademarks of Sony Corporation. This project is not affiliated with, endorsed by, or sponsored by any of these companies. References to their products are nominative use describing what this tool helps analyze, not a claim of any commercial relationship. Other product names mentioned may be trademarks of their respective owners.

## License

[MIT](LICENSE) — do what you want, just don't sue the maintainers.
