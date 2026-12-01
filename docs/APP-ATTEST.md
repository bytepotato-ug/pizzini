# App Attest: decision

Status: decided 2026-12-01, not adopted as a relay gate. Revisit if the
reasons below change.

The README listed "App Attest" as a pending release gate: the relay would
accept only clients that prove, through Apple's App Attest service, that
they are the unmodified Pizzini build from the App Store. We looked at it
again for Phase 1 (`docs/ROADMAP.md`) and decided against it.

## Why not

1. **It locks out open source.** Pizzini is AGPL. Anyone may build it
   from source, run a modified build, or write a second client from
   `docs/PROTOCOL.md`. Phase 3 plans an Android app and F-Droid builds.
   A relay that admits only Apple-attested binaries turns the App Store
   build into the only allowed client and makes every independent build
   a second-class citizen. That contradicts the project's goal of a
   messenger that can be verified and rebuilt by anyone.

2. **It adds a channel to Apple and a stable ID at the relay.** Creating
   an App Attest key contacts Apple's servers directly, outside Tor, so
   Apple learns the device's IP address and that Pizzini is installed.
   The attested key is then a long-lived identifier per installation. A
   relay that checks it can link every connection of that installation,
   which undoes the pairwise IDs and unlinkable delivery tokens the
   protocol is built on.

3. **It protects nothing the protocol does not already protect.** A
   forged client cannot read anyone's messages: content is end-to-end
   encrypted with libsignal, and the relay never holds keys. What a
   forged client could do is abuse the relays, and that is already
   limited without knowing who the client is:
   - first contact costs a BLAKE3 hashcash proof of work,
   - mail is only accepted with a recipient-issued delivery token,
   - a HELLO must prove possession of the identity key,
   - queues are capped per peer and expire after at most 7 days.
   An honest client and a forged one are held to the same rules, which
   is the property we want.

4. **Its guarantee is weaker than it sounds.** App Attest tells the
   relay that some genuine device ran the genuine app when the key was
   made. It says nothing about a jailbroken device after that, and
   Apple's own guidance treats it as a risk signal, not proof. A gate
   built on it would give a false sense of control.

## What we do instead

- Keep abuse limits that apply to every client equally (list above) and
  tighten them where measurements show abuse.
- Make the app itself verifiable instead of the device: reproducible
  relay builds, a transparency log signed with Ed25519 and SLH-DSA, a
  source manifest for every release (`docs/VERIFYING.md`).
- Phase 4: rotating, recipient-chosen delivery queues, so a relay sees
  even less about who connects.

## What would change the decision

A way to attest an installation that works for source builds and other
platforms, does not contact a third party outside Tor, and does not give
the relay a stable identifier. Nothing like that exists today.
