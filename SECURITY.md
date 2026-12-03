# Security policy

Pizzini is a messenger for people whose safety can depend on it. We take
every report seriously, answer every one, and say openly what we fixed.

## Reporting a vulnerability

Report privately through GitHub:

**https://github.com/bytepotato-ug/pizzini/security/advisories/new**

Only the maintainers and you can see the report. Please do not open a
public issue, pull request or discussion for a vulnerability.

If you cannot use GitHub, the legal notice of the publisher
(BYTEPOTATO UG (haftungsbeschränkt), Göttingen, Germany) lists other ways
to reach us: https://bytepotato.com/impressum.html

Helpful in a report:

- the affected component (iOS app, `crypto-core`, relay, transparency
  log, build scripts) and the commit or build number,
- what an attacker needs (network position, physical access, a
  contact relationship, a compromised relay) and what they gain,
- steps or a proof of concept, and whether you have already told
  anyone else.

English or German, whichever is easier for you.

## What happens next

- We confirm that the report arrived within 7 days.
- Within 30 days we tell you our assessment: whether we can reproduce
  it, how severe we think it is, and what we plan to do.
- We aim to ship a fix within 90 days of the report and publish an
  advisory at the same time. If a fix needs longer, we agree on a new
  date with you instead of going quiet.
- You decide whether and how you are named (see the hall of fame
  below). We never publish your contact details.

## Scope

In scope:

- the iOS app in `pizzini/` and its notification extension,
- the Rust core in `crypto-core/` and its C interface,
- the relay in `relay/` and the relays in the built-in fleet
  (`swift/Sources/PizziniCryptoCore/RelayRegistry.swift`). This includes
  the UnifiedPush sender, which makes the relay POST to an HTTPS URL
  chosen by a client: any way to make it connect to a private,
  loopback, link local or otherwise non-public address, to follow a
  redirect, to send anything but the constant wake-up body, or to
  leak a URL or message data is a vulnerability
  (`docs/PROTOCOL.md` 10.1; the provider of a push endpoint learns the
  relay host's IP address and the time of each wake-up, nothing else),
- the transparency log (`transparency-log.ndjson`, both operator
  signatures, `scripts/*transparency*`),
- the reproducible relay build and the release manifest
  (`scripts/build-relay-release.sh`, `scripts/source-manifest.sh`),
- anything in the documentation that promises more protection than the
  code delivers (`docs/PROTOCOL.md`, the in-app FAQ). A false security
  claim is a vulnerability.

Out of scope: volumetric denial of service against the relays, social
engineering, physical attacks on our staff or premises, and the other
websites and services of the publisher. Bugs in libsignal, Tor, Apple's
platforms or other upstream projects belong to their maintainers; please
tell us too if Pizzini is affected, so we can protect users until the
upstream fix arrives.

## Testing in good faith

Test against your own devices, your own accounts and your own relay
(`cargo build -p pizzini-relay --release` runs one locally). Do not read,
change or delete messages or data of other people, do not degrade the
built-in relays for other users, and stop and report as soon as you have
shown the issue. If you keep to this, we consider your research
authorised and will not take legal action against you for it.

## Rewards

There is no paid bug bounty. Every confirmed report earns a place in the
hall of fame, if you want one, and a line in the release notes of the
fix.

## Hall of fame

People who reported confirmed vulnerabilities, in order of report:

*No external reports yet.*

## What is protected, and what is not

[docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) says, layer by layer, which
attacker each protection holds against and where it does not: message
contents, authentication of contacts, device lists and groups, the link to the
relays, local storage, backup and transfer, relay releases, and a list of
limits. A claim there that the code does not deliver is in scope (see above).

## Verifying what we ship

- Relay binaries are reproducible and listed in the transparency log,
  signed twice: Ed25519 and SLH-DSA-SHA2-128s (hash-based, post-quantum).
- Every release carries a `SOURCE-MANIFEST.txt` with the SHA-256 of
  every source file.

How to check both: [docs/VERIFYING.md](docs/VERIFYING.md).
