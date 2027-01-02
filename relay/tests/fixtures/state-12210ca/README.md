# Relay state written by the relay at commit 12210ca (test fixture)

A complete state directory as that release wrote it: push targets, one queued
seed frame, one delivery-token chain (the snapshot plus two advances still in
the journal), a bundle-request counter, a post-quantum pin and a pinned device
key. `relay/src/state_load_tests.rs` copies it to a temporary directory and
checks that the current relay loads every entry. Timestamps are far in the
future so that no entry expires.

The `*.key` files are the 32-byte keys that encrypt these test files at rest.
They were generated for this fixture only, protect nothing but the fixture,
and have never been used on any relay. The data is synthetic.
