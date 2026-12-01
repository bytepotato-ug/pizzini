# Arti instead of embedded C tor: evaluation

Status: measured 2026-12-01, decision proposed. Roadmap Phase 0, step 4.

## Question

The iOS app embeds C tor (iCepa Tor.framework v409.8.1) and drives it over
the control port (`swift/Sources/PizziniTor/TorController.swift`, about 1,900
lines: bootstrap events, `HSFETCH` descriptor prefetch, a fixed local SOCKS
port 39150). Can Arti, the Rust implementation of Tor, replace it on the
client side? Relays are out of scope; they can keep C tor.

## What Arti offers today

- `arti-client` 0.48.0 (2026-11-04) has `onion-service-client` and
  `hs-pow-full` (client-side solving of onion-service proof of work, the
  Equi-X path Pizzini currently patches into the C tor build).
- It is a Rust library, so it can live inside `crypto-core` next to
  libsignal: one toolchain, one FFI boundary, memory-safe parsing of
  untrusted network input.
- Streams are available in process. The app would no longer need a
  listening SOCKS port on localhost, which removes a local attack surface.
- bitchat ships it on iOS and macOS today (`localPackages/Arti` in
  permissionlesstech/bitchat, arti-client 0.38, release static library
  4.2 MB per slice with size-oriented flags, provenance notes in
  `docs/ARTI-BINARY-PROVENANCE.md`; that code is public domain).

## Measurement

Same Mac (MacBook M5 Max), same network, same target: the Tor Project's own
onion service (`2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion`), `HEAD /` over port 80, three cold runs
(empty state directory) and three warm runs (state reused). C tor 0.4.9.17
from Homebrew via SOCKS and curl; Arti 0.48.0 via a minimal Rust probe with
`onion-service-client`, `hs-pow-full`, `rustls` (ring), release build with
`opt-level = "z"`, fat LTO, stripped.

| Run | Arti bootstrap | Arti onion connect | C tor bootstrap | C tor onion connect |
| --- | ---: | ---: | ---: | ---: |
| cold 1 | 4.1 s | 2.1 s | 7.5 s | 6.8 s |
| cold 2 | 3.5 s | 2.0 s | 3.4 s | 11.3 s |
| cold 3 | 1.3 s | 3.0 s | 4.4 s | 2.3 s |
| warm 1 | 0.2 s | 1.9 s | 1.8 s | 9.1 s |
| warm 2 | 0.2 s | 2.7 s | 1.8 s | 3.0 s |
| warm 3 | 0.2 s | 2.9 s | 1.8 s | 2.7 s |

All twelve runs returned `HTTP/1.1 200 OK`. The complete probe program
(Tor client plus TLS plus Tokio) is 3.3 MB on macOS; the state directory
after a run is 11 MB (C tor: 8.1 MB). The C tor timings include up to about
100 ms of polling overhead from the measurement script.

Limits of this measurement: three runs per case on one network, on a Mac,
not on an iPhone. Memory, battery, behaviour after background suspension and
on cellular were not measured. App size impact on iOS was not measured
(the current `build/Tor.xcframework/ios-arm64` is 64 MB of unstripped static
libraries, which says nothing about the linked size).

## Assessment

Arti was at least as fast in every warm run and never slower to bootstrap
by more than noise. Nothing in Pizzini's use of tor needs the control port
except bootstrap progress (Arti has bootstrap events) and `HSFETCH`
prefetch (replaceable by opening the onion stream early, which fetches the
descriptor). Proposal: **migrate the client to Arti.**

## Migration plan

1. `crypto-core` feature `arti`: start/stop with a state directory in
   Application Support, bootstrap status stream, `connect(onion, port)`
   returning a stream handle, read/write/close over the existing C ABI.
   No SOCKS listener.
2. Swift: keep the public surface of `TorController` (`bootstrap()`,
   `prepareHiddenService(_:)`, `bootstrapProgress`, phase label) and swap
   the implementation, so `RelayClient` and the UI stay unchanged.
3. Keep C tor behind a build flag for one release as the fallback.
4. On device: measure cold and warm bootstrap, relay connect, memory, and
   resume after suspension on Wi-Fi and cellular, against the C tor build.
5. Pin the Arti version and lockfile, record the static library hash in a
   provenance document like bitchat does, and add it to the release
   manifest (Roadmap Phase 1).
6. Remove C tor, `PizziniTorObjC` and `scripts/build-tor-xcframework.sh`
   once the device numbers hold.
