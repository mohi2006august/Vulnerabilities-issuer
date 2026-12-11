# FAQ

## General

**What is BugRaiser?**
An open-source Rust tool that finds vulnerabilities and bugs, verifies them, checks for duplicates, and helps you report them responsibly to the right owner.

**Does it hack things?**
No. It detects and confirms issues with minimal, non-destructive checks. It does not ship exploit payloads or try to gain access.

**Does it report automatically?**
No. A human must review and approve every report. There is no bulk-submit command, by design.

**Why Rust?**
A single static binary that is easy to install, memory safety for a tool that parses hostile input, and good performance for concurrent, rate-limited scanning.

**What license is it under?**
MIT OR Apache-2.0, at your choice. See `LICENSE-MIT` and `LICENSE-APACHE`.

## Legal and ethical

**Can I scan any website?**
No. Only sites you own, or where you have written permission or a published scope (bug bounty or VDP) that covers your activity. See `RESPONSIBLE_USE.md`.

**Is scanning open-source code allowed?**
Reading public source code and analyzing a clone is fine. Testing a live deployment of that project is not, unless authorized.

**I found something serious. What now?**
Stop, do not exploit further, and report privately. See `DISCLOSURE_POLICY.md`.

**Can I get a bounty?**
Only through programs that offer one and whose rules you follow. Never demand payment or threaten disclosure.

**Am I legally safe if I follow these docs?**
These docs reduce risk but are not legal advice. Laws differ by country. Get permission first.

## Usage

**Why was my finding marked duplicate?**
A reviewer marked it with `findings review <id> duplicate`, usually after `intel duplicates` or `disclosure duplicates` showed a matching advisory, CVE, or issue. Repeated scan results are skipped automatically by fingerprint and never stored twice.

**The router couldn't find a private channel. What now?**
Look for a maintainer contact manually. If none exists, file a minimal public issue asking for a private contact, with no technical details.

**Can I run it in CI?**
Yes, for your own repositories (`scan repo .`). `disclosure raise` without `--confirm` is a dry run. Do not run network scans of third-party sites from CI.

**Does it work offline?**
Partly. `scan repo --offline` skips OSV lookups and still runs the secret scanner and any local tools (Semgrep with a local rules path, Trivy with a prepared cache). Lookups and submission need the network.

**It missed a bug I know exists.**
Scanners have limits. Open an issue with a safe reproduction (a fixture, not a live target) so we can improve coverage.

## Contributing

**How do I add a scanner?**
See `PLUGIN_GUIDE.md`.

**Can I add an exploit module?**
No. See `CONTRIBUTING.md`: weaponized exploits are rejected.

**Where do I report a vulnerability in BugRaiser?**
Privately, via `SECURITY.md`.
