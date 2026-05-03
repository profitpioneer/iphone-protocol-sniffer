# Disclaimer

**For research on devices you own or are authorized to test.**

This skill is a packaging of standard, public, command-line tools (`idevicebtlogger` from libimobiledevice, Apple's `rvictl`, `tcpdump`, `tshark`) into a workflow for analyzing how iOS apps communicate with external devices. It contains no exploits, no key-extraction code, no DRM bypass, and no copyrighted protocol secrets — just a parser for publicly-observable wire formats.

By using this skill, you agree to the following:

## Permitted

- Analyzing traffic between **your own iPhone** and **devices you own or have explicit permission to test**.
- Reverse-engineering protocols of devices you legitimately purchased to enable interoperability (allowed under e.g. EU Software Directive Art. 6, US §1201(f) for interoperability research).
- Security research on devices within scope of an authorized engagement (e.g. penetration test, bug bounty).
- Personal projects where you build an alternative client for hardware you own.

## Not permitted (don't do this)

- Capturing traffic from someone else's iPhone without their consent.
- Bypassing technological measures designed to prevent unauthorized access to copyrighted works (this varies by jurisdiction — US DMCA §1201, EU InfoSoc Directive, etc.).
- Violating the terms of service of an app or device when those terms are enforceable in your jurisdiction.
- Commercial competitive intelligence (capturing a competitor's app traffic to clone their service).
- Anything illegal where you live or where the device manufacturer is located.

## You are responsible

Your use of this skill is **your responsibility, not the maintainer's**. Laws vary widely:

- **United States**: DMCA §1201 prohibits circumventing access controls, with exemptions for interoperability (§1201(f)) and security research (§1201(j)). Reverse-engineering for interoperability of programs you own is generally protected (Sega v. Accolade, Sony v. Connectix). Selling the resulting clone is more legally fraught than studying the protocol.
- **European Union**: Software Directive Art. 6 explicitly permits decompilation for interoperability when "indispensable" and the information isn't readily available. The Trade Secrets Directive (2016/943) restricts misappropriation of secret information, but observing traffic on your own device is generally not misappropriation.
- **China**: 反不正当竞争法 (Anti-Unfair Competition Law) and 网络安全法 (Cybersecurity Law) have provisions that may apply depending on use.
- **Other jurisdictions**: Consult local counsel if you're publishing your findings or building a commercial product.

## No warranty

The tools are provided as-is. They may break with future iOS versions, libimobiledevice updates, or device firmware changes. Captures may contain sensitive personal data (WiFi credentials, device serial numbers, third-party SDK tokens running concurrently on your iPhone) — see `references/sanitization.md` before sharing pcaps externally.

## Reporting issues

If you discover this skill is being used to enable abuse (e.g. shipped as part of a tool that harvests credentials from victims' iPhones), please open an issue or contact the maintainer.
