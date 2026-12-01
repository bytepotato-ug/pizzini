# Verifying Pizzini

This page says what you can check yourself, how, and what you cannot check
yet. Nothing here asks you to trust a binary, a server or the maintainer's
word where a hash comparison will do.

Three things can be verified or not:

1. Source: does the code you have match what was tagged for a release?
2. Relay binary: does the program running on a relay match the public source?
3. iOS app: not verifiable yet (see the last section).

## 1. Source checkout against SOURCE-MANIFEST.txt

Every release tag (`v*`) gets a `SOURCE-MANIFEST.txt` attached to its GitHub
release by `.github/workflows/release-manifest.yml`. It is produced by
`scripts/source-manifest.sh` from the git objects of the tag, not from a
working tree.

Header lines start with `# `:

```
# pizzini source manifest
# tag: v0.1.0
# commit: <40 hex>
# tree: <40 hex>
# commit-date-utc: 2026-12-01T14:21:07Z
# files: 343
```

Every other line is `<sha256>  <path>`, sorted by path in the C locale. A
symlink is hashed as git stores it (the link target string). Submodules, if
any ever exist, appear as `# submodule <commit> <path>` header lines.

### Verify

```bash
git clone https://github.com/bytepotato-ug/pizzini
cd pizzini
git checkout v0.1.0                       # the tag you want to check
curl -L -o /tmp/SOURCE-MANIFEST.txt \
  https://github.com/bytepotato-ug/pizzini/releases/download/v0.1.0/SOURCE-MANIFEST.txt

# 1. The tag points at the commit and tree the manifest names.
git rev-parse HEAD 'HEAD^{tree}'
grep -E '^# (commit|tree):' /tmp/SOURCE-MANIFEST.txt

# 2. Every file in the checkout has the listed hash.
grep -v '^#' /tmp/SOURCE-MANIFEST.txt | shasum -a 256 -c     # macOS
grep -v '^#' /tmp/SOURCE-MANIFEST.txt | sha256sum -c         # Linux
```

`grep -v '^#'` is required: `shasum` and `sha256sum` do not skip the header.
Each line should print `OK`. A line printing `FAILED` means that file differs
from the tagged one.

To recompute the manifest yourself and compare byte for byte:

```bash
scripts/source-manifest.sh v0.1.0 | diff - /tmp/SOURCE-MANIFEST.txt && echo identical
```

The output is identical on macOS and Linux. The workflow also attaches
`SOURCE-MANIFEST.txt.sha256`, the SHA-256 of the manifest itself.

### Limits

* The manifest covers tracked files only. Untracked or ignored files in your
  checkout are not checked. Extra files can still change a build.
* Hashes are of the stored blobs. If your git applies line-ending conversion
  on checkout (`core.autocrlf`, `.gitattributes`), text files may differ on
  your disk. On macOS and Linux with default settings this does not happen.
* The manifest is published by the same account that publishes the source.
  It proves a checkout matches a tag. It does not prove the tag is honest.
  Compare the commit SHA with an independent copy (a second clone, a mirror,
  another person's notes) if that matters to you.

## 2. Relay binary: reproducible build and transparency log

The relay is built reproducibly. The operator signs the SHA-256 of each
released binary and appends it to `transparency-log.ndjson`. You can rebuild
the binary from source and compare, and you can check the operator signature.

### 2a. Rebuild

`scripts/build-relay-release.sh` builds `pizzini-relay` for
`x86_64-unknown-linux-gnu` inside a pinned Docker image. Requirements:

* Docker.
* A clean checkout of the commit under test (the script refuses a dirty tree
  and untracked files).
* Three pins in the environment, which the script requires (the values the
  operator used are not yet published in this repository): `RELAY_BASE_IMAGE` (digest pinned,
  `...@sha256:<64 hex>`), `APT_PINS` (`name=version` for each package) and
  `DEBIAN_SNAPSHOT` (`YYYYMMDDThhmmssZ`).

```bash
git checkout <git_sha from the log entry>
RELAY_BASE_IMAGE='...@sha256:...' \
APT_PINS='...' \
DEBIAN_SNAPSHOT='...' \
  scripts/build-relay-release.sh
```

It prints the binary path, its size and SHA-256, and a one-line entry:

```
{"git_sha":"<40 hex>","binary_sha256":"<64 hex>","binary_size":3590304}
```

If `scripts/relay-expected-sha256.txt` exists the script fails when the build
does not match it. Compare your `binary_sha256` and `binary_size` with the
log entry for that `git_sha`. Equal digests mean your build is bit-identical
to what the operator signed. Different digests mean either a pin differs from
the operator's or the build is not reproducible. Report it, do not ignore it.

### 2b. Log format

`transparency-log.ndjson` has one JSON object per line:

```json
{"entry":{"binary_sha256":"<64 hex>","binary_size":3590304,"git_sha":"<40 hex>"},"signed_at":"2026-05-13T23:54:21Z","sig_b64":"<base64>","sig_slh_dsa_b64":"<base64>"}
```

* `entry` is the object printed by `build-relay-release.sh`, with keys sorted.
* `signed_at` is UTC, ISO 8601.
* `sig_b64` is an Ed25519 signature (64 bytes, base64) made by
  `scripts/sign-transparency-entry.sh`.
* `sig_slh_dsa_b64` is an SLH-DSA-SHA2-128s signature (7856 bytes, base64)
  over the same message. See "Post-quantum signature" below. An entry counts
  only if both signatures verify.

The signed message is, byte for byte:

```
<entry as compact JSON with sorted keys, as `jq -cS .entry` prints it>
<LF>
<signed_at>
```

That is the canonical `entry`, one newline (0x0A), the `signed_at` string,
and nothing after it (no trailing newline). The operator public key is
`operator-key.pub.pem` in the repository root. The iOS app pins the same key
as raw bytes (`TransparencyLogConfig.operatorVerifyKeyBase64` in
`pizzini/pizzini/TransparencyLog.swift`). Check that both are the same key
before relying on either:

```bash
openssl pkey -pubin -in operator-key.pub.pem -outform DER | tail -c 32 | base64
# must print the operatorVerifyKeyBase64 value
```

### 2c. Check the Ed25519 signature

Needs `jq` and an OpenSSL that supports Ed25519 with `-rawin` (OpenSSL 3.x;
the LibreSSL shipped with older macOS does not).

```bash
n=0
while IFS= read -r line; do
  n=$((n+1))
  entry=$(printf '%s' "$line" | jq -cS .entry)
  signed_at=$(printf '%s' "$line" | jq -r .signed_at)
  printf '%s\n%s' "$entry" "$signed_at" > /tmp/msg
  printf '%s' "$line" | jq -r .sig_b64 | base64 -d > /tmp/sig
  printf 'line %d: ' "$n"
  openssl pkeyutl -verify -pubin -inkey operator-key.pub.pem \
    -rawin -in /tmp/msg -sigfile /tmp/sig
done < transparency-log.ndjson
```

Each line should print `Signature Verified Successfully`. Use `printf`, not
`echo`, so no extra newline is added to the message.

### 2d. Compare with a running relay

A relay reports the SHA-256 of its own executable in its status response, and
the app compares it with the log. Know what this does and does not show:

* It shows that the reported hash was signed by the operator at some point.
* The log is append-only and has no revocation. A match means a build was
  signed once, not that it is the current or a safe one.
* A compromised relay host can report a genuine hash while running something
  else. This is self-reporting, not hardware attestation.

### 2e. Both signatures in one command

`scripts/verify-transparency-log.sh` checks every line with both keys and
prints one result per entry. It needs `jq` and OpenSSL 3.5 or later (on macOS
`brew install openssl@3`). CI runs it on every push.

```bash
PATH="$(brew --prefix openssl@3)/bin:$PATH" scripts/verify-transparency-log.sh
# entry 1  binary 9d0d6ed4178b18f6  signed_at 2026-05-11T18:19:35Z  ed25519 ok  slh-dsa ok
# ...
# OK: all 4 entries carry a valid Ed25519 and a valid SLH-DSA signature
```

## Post-quantum signature (SLH-DSA)

Since 2026-12-01 every log entry carries a second signature made with
SLH-DSA-SHA2-128s (FIPS 205, the standardised form of SPHINCS+). Its
security rests on SHA-256 alone: no elliptic curves, no lattices. To forge a
log entry an attacker now has to break Ed25519 and SHA-256, so a large
quantum computer (which would break Ed25519) is not enough.

* Public key: `operator-key-slh-dsa.pub.pem` in the repository root. The app
  pins the raw 32 bytes (`TransparencyLogConfig.operatorPQVerifyKeyBase64`).
  Compare them:

  ```bash
  openssl pkey -pubin -in operator-key-slh-dsa.pub.pem -outform DER | tail -c 32 | base64
  # must print the operatorPQVerifyKeyBase64 value
  ```

* Message: the same bytes as the Ed25519 signature (canonical entry, LF,
  `signed_at`).
* Variant: pure SLH-DSA (not the pre-hash variant) with the FIPS 205 context
  string `pizzini-transparency-log-v1`. A signature made with another or an
  empty context does not verify.
* Check one entry by hand (OpenSSL 3.5 or later):

  ```bash
  printf '%s' "$line" | jq -r .sig_slh_dsa_b64 | base64 -d > /tmp/slh.sig
  openssl pkeyutl -verify -pubin -inkey operator-key-slh-dsa.pub.pem -rawin \
    -in /tmp/msg -sigfile /tmp/slh.sig -pkeyopt context-string:pizzini-transparency-log-v1
  ```

The four entries signed before 2026-12-01 were co-signed on that day with
`scripts/cosign-transparency-log.sh`. It signs only entries whose Ed25519
signature verifies and keeps entry and `signed_at` unchanged, so the second
signature attests the same statement as the first. In the app, an entry
without `sig_slh_dsa_b64` does not count as verified.

The app checks the SLH-DSA signature in the Rust core
(`pizzini_slh_dsa_sha2_128s_verify`, RustCrypto `slh-dsa`), because CryptoKit
has no SLH-DSA. A test vector made by OpenSSL (an independent implementation)
lives in `crypto-core/tests/vectors/slh-dsa-sha2-128s/`.

## 3. What is not verifiable yet

* **iOS App Store binaries are not reproducible.** The app you install from
  the App Store is compiled and signed by Apple's toolchain and re-signed by
  Apple. There is no published procedure that rebuilds it from source and
  produces the same bytes, and there is no hash you can compare. You can read
  the source and build your own copy with Xcode, but that is a different
  binary from the store one. Today you trust the App Store build.
* **The relay's running state.** See 2d: self-reported, not attested.
* **Dependencies.** `Cargo.lock` pins versions and checksums, and the relay
  build vendors crates from it. Reviewing the dependencies themselves is not
  covered by any check on this page.
* **Who holds the operator key.** The log proves a signature by that key.
  It does not prove how the key is stored. Single operator, no co-signing yet.
* **Build inputs outside the repository.** The Docker base image, apt
  snapshot and package versions come from the pins of whoever builds.
  A reproducible result requires the same pins as the operator's.
