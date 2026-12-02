# Arti instead of embedded C tor: evaluation

Status: **implemented 2026-12-02**, Arti is the default Tor transport of the
iOS app, C tor stays selectable for one release (`PIZZINI_C_TOR=1`).
Measured on a Mac 2026-12-01, then in the iOS Simulator 2026-12-02 (see
"Implementation status" at the end). Not yet measured on a real iPhone.
Roadmap Phase 0, step 4.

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

## Implementation status (2026-12-02)

Migration plan, step by step:

1. **`crypto-core` feature `arti`: done**, with one change to the plan. The
   Rust side does not hand streams across the C ABI. It runs a minimal SOCKS5
   server (CONNECT, domain names only, v3 onion addresses only, no
   authentication) on a **Unix domain socket** and forwards each CONNECT to
   `TorClient::connect`. The C ABI is four calls: `pizzini_tor_start`,
   `pizzini_tor_status`, `pizzini_tor_retire_circuits`, `pizzini_tor_stop`.
   They are always declared; without the feature they return
   `PIZZINI_ERR_UNSUPPORTED`, so the committed header is identical either
   way.
   Reason: `RelayClient`, its SOCKS5 code and its failure handling stay
   byte-for-byte what they were, only the `NWConnection` endpoint changes, and
   there is still **no TCP listener** anywhere. Tests: SOCKS5 parser and
   replies (in memory), the server over a real Unix socket with a fake
   upstream, the lifecycle (start, policy refusals, stop, restart) against
   the real client without network, and an ignored live test.
2. **Swift: done.** `TorController` keeps its public surface;
   `bootstrap()` returns `TorSocksEndpoint` (`.tcp(port)` or
   `.unix(path:)`). Arti status is mapped onto the existing 0 to 100 scale
   and the existing phase tags, so onboarding and the connection pill are
   unchanged. `prepareHiddenService` only checks the order: Arti fetches the
   descriptor as part of the first CONNECT, so the HSFETCH prefetch is gone.
   `NWConnection` with a Unix endpoint works on iOS 26 in the Simulator, but
   only with `.tcp` parameters (empty `NWParameters` wait forever with
   `ENETDOWN`). The socket lives in the container's temporary directory, not
   in Application Support: a device's Application Support path is already
   longer than the 103 bytes of `sockaddr_un`. In the Simulator the container
   path is far longer still, so a short per-container directory under `/tmp`
   is used there.
3. **C tor behind a build flag: done.** `PIZZINI_C_TOR=1` in the build
   environment (read by `Package.swift`) selects `TorControllerCTor.swift`
   and links `PizziniTorObjC` and `Tor.xcframework`. Without it those targets
   are declared but neither compiled nor linked. All 568 unit tests pass in
   both builds.
4. **Measurement: Simulator done, device open.** See below.
5. **Pin and provenance: done**, `docs/ARTI-BINARY-PROVENANCE.md` (version,
   lockfile hash, build, per-slice hashes, advisories, the two dependency
   changes the build needed). Adding the library hash to the release
   manifest is still open.
6. **Remove C tor: open**, after the device numbers and one release.

`TransparencyLog` used a `URLSession` SOCKS proxy dictionary for an optional
`.onion` log mirror. A URLSession cannot use a Unix socket, so with Arti that
path now throws a clear `FetchError` (a hand-written HTTP client over the
SOCKS stream was out of proportion for a mirror that does not exist; the
configured log is HTTPS on GitHub and unaffected). It still works in the C
tor build.

### Simulator measurements

iPhone 18 Pro Max Simulator (iOS 26), MacBook M5 Max, same network, app
container wiped for "cold" (no state directory), kept for "warm". The test is
`pizziniTests/TorLiveTests` (opt-in): `TorController.bootstrap()` to
`bootstrapProgress == 100`, then one `RelayClient` per bundled relay, time to
`.connected` (descriptor, circuits, SOCKS reply). Three runs of each.

| Run | Arti bootstrap | C tor bootstrap |
| --- | ---: | ---: |
| cold 1 | 3.05 s | 26.88 s |
| cold 2 | 1.49 s | 16.48 s |
| cold 3 | 1.28 s | 21.27 s |
| warm 1 | 0.40 s | 13.33 s |
| warm 2 | 0.60 s | 13.33 s |
| warm 3 | 0.51 s | 13.16 s |

Bootstrap includes everything the app waits for: for C tor the start of the
daemon thread, the control port files, authentication and the first circuit
(which is why it is 13 s even with a warm cache); for Arti the client
creation and the first usable directory.

Time for each relay to reach `.connected`, in seconds (relay 1, 2, 3 per run):

| Run | Arti | C tor |
| --- | --- | --- |
| cold 1 | 1.63, 1.43, 1.83 | 2.77, 0.21, 0.31 |
| cold 2 | 3.65, 0.93, 1.42 | failed after 90 s (descriptor timeout), 13.25, 1.02 |
| cold 3 | 3.97, 0.40, 13.69 | 4.09, 0.41, 0.51 |
| warm 1 | 2.76, 0.20, 0.61 | 3.37, 0.92, 1.73 |
| warm 2 | 4.27, 1.83, 0.20 | 4.09, 0.31, 0.31 |
| warm 3 | 2.13, 1.23, 58.89 | 4.08, 0.51, 0.41 |

Two more Arti runs (a first run and one after the last Rust change) gave 3.35,
0.71, 37.87 and 6.02, 57.04, 1.73, with bootstrap 2.08 s and 2.46 s. All 24
Arti relay connects succeeded; the median is 1.8 s and 4 of 24 took longer
than 13 s (13.7, 37.9, 57.0, 58.9). C tor: 17 of 18 connected, median 0.9 s,
one failed after the 90 s descriptor deadline, one took 13 s. So Arti
bootstraps 10 to 30 times faster, but in this sample its onion connect is
slower in the median and the slow tail is not better than C tor's; the cause
of the tail (relay side, descriptor retrieval, or Arti's retry policy) is
not known and should be looked at on a device and with Arti logging on.

App size, Release build for a device, unsigned, the `pizzini` executable:
**17.8 MB with Arti, 19.7 MB with C tor** (the whole `.app` directory 24.9 MB
against 26.6 MB), so the switch makes the app about 1.8 MB smaller. Linked
Arti alone is about 6.6 MB per slice (`docs/ARTI-BINARY-PROVENANCE.md`).

### What remains

- **On-device measurement** on a real iPhone: cold and warm bootstrap, relay
  connect, memory (Arti's quota is set to 256 MiB, untuned), battery, and
  resume after suspension on Wi-Fi and on cellular. The foreground path
  (`probeAndRecover`) restarts Arti if iOS removed the socket file while the
  app was suspended; that case has not been exercised on a device.
- Look into the onion-connect tail above.
- Release manifest entry for the static library (Roadmap Phase 1).
- Remove C tor (`TorControllerCTor.swift`, `PizziniTorObjC`,
  `scripts/build-tor-xcframework.sh`, `Tor.xcframework`), the legacy
  `Application Support/tor` directory that C tor builds left on existing
  installs, and the `purgeStaleControlFiles` helper, one release after
  Arti shipped without regressions.
