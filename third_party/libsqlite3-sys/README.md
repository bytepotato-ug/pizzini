# libsqlite3-sys, Pizzini patch

A copy of `libsqlite3-sys` 0.38.2 (crates.io, the rusqlite developers, MIT) with a different
`build.rs`, selected by `[patch.crates-io]` in the workspace `Cargo.toml`. Why it exists
(docs/ANDROID.md 3.3 point 1, measured in stage 3): Arti's directory cache uses SQLite through
`rusqlite`, and `pizzini-storage` uses SQLCipher. Two SQLite builds in one library collide at link
time (duplicate `sqlite3_*` symbols). With this patch there is **one** `libsqlite3-sys` for the
whole dependency graph and it is built from the amalgamation the iOS app already ships, pinned in
`swift/Sources/PizziniSQLCipher/` (SQLCipher 4.6.1, SQLite 3.46.1, sha256 sidecar and commit pin
checked in CI). Nothing is downloaded and no second SQLite or OpenSSL source enters the tree.

## What differs from upstream

| Upstream | Here |
|---|---|
| `build.rs` with bundled SQLite 3.53.2, `sqlcipher/` (a second SQLCipher), pkg-config, vcpkg, bindgen | `build.rs` (about 100 lines): link `-lsqlite3` on Apple targets, otherwise compile the pinned amalgamation |
| `sqlite3/` and `sqlcipher/` source (20 MB) | removed |
| `bindgen-bindings/` two files | only `bindgen_3.34.1.rs` (the bindings of the minimum SQLite version rusqlite supports; all of it exists in 3.46.1) |
| `src/lib.rs` | identical except that the `openssl_sys` line is removed |
| `src/error.rs` | identical |
| features | the upstream names stay (as no-ops, except the unsupported ones, which panic) plus `pizzini-sqlcipher`, `pizzini-cc-shim`, `pizzini-external` |

`shim/` is a stand-in for the few CommonCrypto calls that the CommonCrypto provider of the amalgamation makes,
so Android and Linux run the **same provider code** as iOS and the same file format. It calls four function
pointers that the Rust crate `pizzini-storage` fills with `ring` and RustCrypto `aes` and `cbc`.

## Behaviour per target

* Apple target without `pizzini-sqlcipher`: `-lsqlite3`, exactly as before. The iOS app links the
  amalgamation from Swift, every `sqlite3_*` reference resolves to it.
* Any other target without `pizzini-sqlcipher`: the amalgamation as plain SQLite (no codec).
* `pizzini-sqlcipher`: with the codec. On Apple targets the real CommonCrypto, with `pizzini-cc-shim` the shim.
* `pizzini-external`: nothing is compiled, the host provides the symbols (for a future iOS build in which the
  Rust library is linked into the app next to the Swift copy).

`crypto-core` no longer enables `static-sqlite` of Arti (that feature selects rusqlite's bundled SQLite, which
would bring back a second copy and the 3.53 bindings).

## Updating

When `rusqlite` moves to another `libsqlite3-sys` version, copy `src/` and the lowest bindings file again and
diff against this folder. Remove the patch when `pizzini-storage` and Arti can share a SQLCipher in another way.
