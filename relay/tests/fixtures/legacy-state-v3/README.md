# Relay state written by the v3 relay (test fixture)

A complete relay state directory as the relay wrote it before protocol
version 4 (queued frames, push tokens, delivery-token chains with journal,
bundle-request counters). The migration tests in `relay/src/devices.rs` copy
it to a temporary directory and check that the v4 relay loads every entry as
device 1 without loss.

The `*.key` files are the 32-byte keys that encrypt these test files at rest.
They were generated for this fixture only, protect nothing but the fixture,
and have never been used on any relay. The data in the `*.bin` files is
synthetic (random peer ids, test tokens).
