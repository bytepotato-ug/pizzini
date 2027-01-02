# Arti binary provenance

What is in the Tor client the iOS app ships, how the static library is
built, and the hashes of what was built. Written 2026-12-02 together with
the migration from embedded C tor to Arti (`docs/ARTI-EVALUATION.md`).

## What is pinned

| Item | Value |
| --- | --- |
| Tor client | Arti, `arti-client` **0.48.0** (crates.io, released 2026-11-04) and the 36 `tor-*` packages of the same release |
| Pin | `=0.48.0` in `crypto-core/Cargo.toml`; every transitive crate with its crates.io checksum in `Cargo.lock` |
| `Cargo.lock` SHA-256 | `4c2a72370f0e9dced7259af2c1788ef1ffca41f0cd6d8fa95f8c14be1ef95a13` |
| Packages in `Cargo.lock` | 621 (334 before Arti). Normal dependencies linked for `aarch64-apple-ios`: 448 with the `arti` feature, 182 without |
| Rust toolchain | 1.95.0 (`rust-toolchain.toml`; Arti 0.48 needs 1.92 or newer) |
| Arti features | `tokio`, `rustls`, `onion-service-client`, `hs-pow-full`. Not enabled: `compression`, `static-sqlite` (iOS), `native-tls`, `bridge-client`, `pt-client`, `onion-service-service`, `rpc`, `keymgr` |
| TLS | `rustls` 0.23 with the `ring` provider, installed once at start (`crypto-core/src/tor/mod.rs`). No OpenSSL, no aws-lc |
| Integration | `crypto-core/src/tor/` (runtime, status, circuit retirement) and `crypto-core/src/tor/socks.rs` (SOCKS5 server on a Unix domain socket), C ABI in `crypto-core/src/tor_ffi.rs` |

Three of the Arti crates (`tor-llcrypto`, `tor-key-forge`, `tor-keymgr`) are
vendored with an upstream backport since 2027-01-02, item 3 below; the others
come unpatched from crates.io. The changes to the dependency graph are
recorded here so they can be undone. The table above and the build hashes
below describe the build of 2026-12-02, before item 3.

1. **`sysinfo` stand-in** (`third_party/sysinfo`, selected by
   `[patch.crates-io]` in the workspace `Cargo.toml`). `tor-memquota` uses
   `sysinfo` 0.38.4 only to read the total physical memory. That version does
   not compile for iOS against `libc` 0.2.190 or later (`proc_pidinfo` is
   macOS only there), and `mio` (through `tokio`) requires that `libc`. The
   stand-in has the same name and version, provides exactly the four calls
   `tor-memquota` makes, and reads `hw.memsize` through `sysctlbyname`. See
   `third_party/sysinfo/README.md`. Remove it when upstream builds for iOS
   again.
2. **`slh-dsa` 0.1.0 became 0.2.0-rc.5.** 0.1.0 needs `signature`
   2.3.0-pre.4, Arti's `rsa` 0.9 needed `signature` below 2.3, and one
   lockfile can hold only one 2.x. 0.2.0-rc.5 uses `signature` 3. It is a
   release candidate. The FIPS 205 verification the transparency log relies
   on is unchanged in behaviour: the OpenSSL known-answer test
   (`crypto-core/tests/vectors/slh-dsa-sha2-128s`) and the tamper and
   wrong-context tests pass on both. Move to the final 0.2.0 when it ships.
3. **`rsa` 0.9.10 became 0.10.0** (2027-01-02, RUSTSEC-2023-0071). Every
   published Arti up to 0.49.0 requires `rsa` 0.9, so the three crates that
   touch it are in `third_party/` as 0.48.0 plus the two merge requests with
   which Arti itself made the switch. `ssh-key` 0.7 replaces
   `ssh-key-fork-arti`. Details, and when to remove it:
   `third_party/ARTI-RSA.md`.

Nothing else in the lockfile changed version on 2026-12-02: the other 329 packages that
were in the lockfile before are identical (compared by name and version).

### SQLite

Arti stores its directory cache in SQLite through `rusqlite`. Linking a second
bundled SQLite into the app would collide with the SQLCipher amalgamation
(`swift/Sources/PizziniSQLCipher`), which exports the same `sqlite3_*`
symbols. So the `static-sqlite` feature is on for host builds only
(`[target.'cfg(not(target_os = "ios"))'.dependencies]` in `crypto-core`), and
on iOS the `sqlite3_*` references resolve to the SQLCipher amalgamation, used
without a key (plain SQLite behaviour). The app links and runs this way
(checked in the Simulator: bootstrap to 100 percent and relay connects).

## How the static library is built

```sh
scripts/build-xcframework.sh          # release, device and Apple Silicon simulator
PIZZINI_ARTI=0 scripts/build-xcframework.sh   # without Arti (stubs only)
```

The script runs, for `aarch64-apple-ios` and `aarch64-apple-ios-sim`:

```sh
cargo build --locked -p pizzini-crypto-core --release --features arti --target <triple>
```

with `IPHONEOS_DEPLOYMENT_TARGET=18.0`, `SOURCE_DATE_EPOCH` from the git
commit, `RUSTFLAGS=--remap-path-prefix <repo>=.` and
`CFLAGS=-ffile-prefix-map=<repo>=.`. The workspace release profile applies:
`opt-level = 3`, fat LTO, one codegen unit, `panic = "abort"`, symbols
stripped, overflow checks on. `panic = "abort"` is required: a panic must
never unwind across the C ABI into Swift.

Size flags were tried and rejected: for the linked, stripped arm64 device
binary of a test program that references the whole C ABI, `opt-level` 3 gave
the smallest total (7.0 MB, so Arti adds 6.6 MB), `"s"` gave 7.9 MB and `"z"`
7.7 MB. The profile is therefore unchanged.

## Hashes of the build described here

`libpizzini_crypto_core.a` as packed into `build/PizziniCryptoCore.xcframework`
(built from the `worktree-agent-af839298ea21ed501` branch (Rust sources as of
2026-12-02, including the 256 MiB memory quota), on macOS with the toolchain above, with the `arti` feature):

| Slice | Bytes | SHA-256 |
| --- | ---: | --- |
| `ios-arm64` (device) | 112,559,600 | `929241994316dbf36ca9c25fb09ba83851ad3e41fb2215e50b6967e2e4b9f956` |
| `ios-arm64-simulator` | 112,480,848 | `6876564d796810069ca424cd1606b8a35a16cd67ffd6f8469e6f4e3ce842d42b` |

The archives are large because they hold every object of the Rust dependency
tree (including libsignal); the linked size is what the app pays. Measured on
2026-12-02 by linking a small C program that calls `pizzini_store_new` and the
four `pizzini_tor_*` functions against the device slice with `-dead_strip`,
then `strip -x`: **7.0 MB with Arti, 0.4 MB without** (the Signal core alone),
so Arti adds about 6.6 MB to the app binary per slice before App Store
compression. The C tor it replaces is measured in `docs/ARTI-EVALUATION.md`.

**Reproducibility across machines is not claimed.** Two clean builds
(`target/` for both iOS triples deleted in between) on the same machine and
at the same path gave identical hashes for both slices. A different machine or
checkout path has not been tried; the script removes the known sources of
difference (repository path, timestamps) but `~/.cargo/registry` paths inside
dependencies and the Xcode packaging step are not normalized. Until a second
builder reproduces the hashes, treat them as a record, not as a verification
target. Adding the library hash to the release manifest
(`scripts/source-manifest.sh`) is open (Roadmap Phase 1).

## Verifying the inputs

```sh
cargo test -p pizzini-crypto-core --features arti --locked   # also run in CI
cargo audit                                                  # see below
cargo tree -p pizzini-crypto-core --features arti --target aarch64-apple-ios -e normal
shasum -a 256 Cargo.lock
```

## Advisories on the new lockfile (`cargo audit`, 2026-12-02)

Three vulnerability advisories and four "unmaintained" notices appeared with
the Arti tree. Two of them, `rsa` and `crypto-bigint`, are fixed since
2027-01-02 and no longer ignored. None of the other five is reachable in a way
that matters for Pizzini; they are ignored explicitly and individually in `.github/workflows/ci.yml`, with
the reason next to them. Re-check them at every Arti bump.

| ID | Crate | What | Why accepted, or how fixed |
| --- | --- | --- | --- |
| RUSTSEC-2023-0071 | `rsa` 0.9.10 | Marvin timing attack on RSA decryption and signing, no fixed 0.9 release | **Fixed 2027-01-02**: `rsa` 0.10.0 through the backport in `third_party/` (item 3 above). It was not reachable before either: the Tor client only verifies relay RSA identity signatures, it never decrypts or signs with an RSA key |
| RUSTSEC-2026-0387 | `crypto-bigint` 0.5.5 | timing variability in constant-time operations | **Fixed 2027-01-02** with the same change: it came in through `ssh-key-fork-arti` (`p256` 0.13), the graph now has only `crypto-bigint` 0.7 |
| RUSTSEC-2026-0459 | `libsqlite3-sys` 0.38.2 | CVE in the bundled C SQLite | Linked into host test builds only. The iOS library resolves SQLite against the app's SQLCipher amalgamation. The SQLCipher amalgamation's own SQLite version is outside this change and should be checked against that CVE separately |
| RUSTSEC-2025-0141, 2026-0543, 2026-0542, 2024-0436 | `bincode`, `chrono`, `humantime`, `paste` | unmaintained | notices only, no vulnerability |

## What is not verified

- Behaviour on a real iPhone: memory, battery, resume after suspension,
  cellular. Only the iOS Simulator was measured.
- The 256 MiB Arti memory quota (`MEMORY_QUOTA_BYTES`) is a guess that
  has not been tuned against a device.
- Arti's own dependency tree has not been audited by us beyond `cargo audit`.
