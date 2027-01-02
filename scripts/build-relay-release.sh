#!/usr/bin/env bash
# Build the pizzini-relay binary deterministically and report its
# SHA-256 (reproducible builds + transparency log).
#
# Two operators running this script on the same git commit MUST get
# the same hex digest. If they don't, this build script has
# acquired a non-reproducible input: investigate before
# publishing the digest to the transparency log.
#
# The relay runs on `x86_64-unknown-linux-gnu` (Hetzner / Cherry
# Servers); macOS / arm64 / musl native builds produce DIFFERENT
# binaries that cannot match the production hash. To keep "two
# operators get the same digest" honest across host platforms, we
# always build inside a pinned Docker image that fixes:
#
#   * the target triple        : `x86_64-unknown-linux-gnu`
#   * the rust toolchain       : from `rust-toolchain.toml`
#   * the OS distribution      : debian bookworm
#   * the system packages      : `protobuf-compiler` + `pkg-config`,
#                                 required by the libsignal
#                                 `sparsepostquantumratchet` build.rs
#   * the path-remap sentinels : `/work` for the sources, `/build-home`
#                                 for $HOME, both inside the container
#                                 so the host's actual paths never
#                                 reach the DWARF section
#   * SOURCE_DATE_EPOCH        : pinned to the commit timestamp so
#                                 any embedded build clock is
#                                 deterministic
#
# The build runs in two containers so that untrusted build scripts of the
# dependencies never see the network or the operator's checkout:
#
#   A (network, throwaway root container): install the pinned apt packages
#     and run `cargo vendor --locked`, then `docker commit` the result to a
#     local image that is never pushed.
#   B (no network, no capabilities, read-only root file system, not root):
#     `cargo build --frozen` on the vendored tree.
#
# The sources come from `git archive HEAD` into a fresh throwaway
# directory. Nothing ignored or untracked (vendor/, .cargo/, target/ of an
# earlier build) can flow into the build, and the operator's repository is
# never mounted into a container.
#
# Docker is required: there is no host opt-out (F-SUP-06), so every
# operator's build runs in the identical pinned environment and the
# hash published to the transparency log is always the docker-built one.
#
# The pins come from the environment (scripts/relay-build-pins.env read by
# scripts/relay-pins-read.sh) and are checked against strict patterns first.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# The binary to build. The relay by default; `BUILD_BIN=pizzini-review-contact` builds the review contact
# (docs/REVIEW-CONTACT.md) in the same pinned image, so it is reproducible the same way. Nothing else is accepted: the name
# ends up in a command line and a path.
BUILD_BIN="${BUILD_BIN:-pizzini-relay}"
case "$BUILD_BIN" in
    pizzini-relay|pizzini-review-contact|pizzini-review-probe) ;;
    *) echo "error: BUILD_BIN must be pizzini-relay, pizzini-review-contact or pizzini-review-probe." >&2; exit 2 ;;
esac

# HARD-FAIL on unpinned or malformed reproducibility inputs BEFORE any
# build work (and before the docker probe, so a misconfiguration is
# caught even where docker is absent). A mutable base tag, unversioned apt
# packages, or an unpinned Debian snapshot each float the binary digest
# between two builds of the same commit, and a value that is not shaped
# like a pin could smuggle an option into a command line. There is
# deliberately NO working default: the operator must commit the exact pins.
# shellcheck source=scripts/relay-pins-read.sh
source "$REPO_ROOT/scripts/relay-pins-read.sh"
if ! relay_pins_check; then
    echo "error: refusing to build without pinned, reproducible inputs." >&2
    exit 1
fi

# 1. Reject a working tree that differs from the commit being built. The
#    build uses HEAD only, so a difference would make what the operator
#    sees on disk not what is hashed. Publishing a non-reproducible build
#    to a transparency log is worse than not publishing at all.
if ! git diff --quiet HEAD --; then
    echo "error: working tree has uncommitted changes." >&2
    echo "       Reproducible builds require a clean checkout. Commit or stash first." >&2
    exit 1
fi

GIT_SHA="$(git rev-parse HEAD)"
SHORT_SHA="$(git rev-parse --short HEAD)"
# Provenance is computed HERE, on the host where git is clean, and
# injected into the container as env vars; relay/build.rs reads them
# instead of shelling to git inside the build (which made the digest
# depend on the build host's git). The archive of HEAD is clean by
# construction.
GIT_DIRTY="0"

# Pin SOURCE_DATE_EPOCH to the commit timestamp so any "embedded
# build time" anywhere in the dep tree (cargo metadata, build.rs
# scripts that bake a `BUILT_AT` constant, etc.) is deterministic.
SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct HEAD)"
export SOURCE_DATE_EPOCH

# If docker isn't available, fail fast with a clear message: building
# outside the pinned image silently produces a different hash and breaks
# the reproducibility promise.
if ! command -v docker >/dev/null 2>&1; then
    echo "error: docker not found. Reproducible relay builds run inside a pinned image." >&2
    echo "       Install docker and re-run; there is no non-docker build path." >&2
    exit 1
fi

sha256_text() {
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s' "$1" | sha256sum | awk '{print $1}'
    else
        printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
    fi
}

echo "==> Reproducible relay build (two containers)"
echo "    repo  : $REPO_ROOT"
echo "    commit: $GIT_SHA"
echo "    image : $RELAY_BASE_IMAGE"
echo "    apt   : $APT_PINS @ snapshot $DEBIAN_SNAPSHOT"

# A fresh, throwaway source tree and local image per run: nothing is ever
# reused. The image tag carries the hash of the pins plus the process id so
# two runs side by side do not collide.
# RELAY_BUILD_TMP moves it where the container runtime can bind-mount from
# (some setups share only the home directory, not the system temp dir).
WORK="${RELAY_BUILD_TMP:-${TMPDIR:-/tmp}}"
WORK="${WORK%/}/pizzini-relay-build.$$"
mkdir -m 0700 "$WORK"
PINS_TAG="$(sha256_text "$RELAY_BASE_IMAGE
$APT_PINS
$DEBIAN_SNAPSHOT" | cut -c1-16)"
STAGE_IMAGE="pizzini-relay-build:${PINS_TAG}-$$"
STAGE_CONTAINER="pizzini-relay-build-a-$$"
cleanup() {
    docker rm -f "$STAGE_CONTAINER" >/dev/null 2>&1 || true
    docker rmi -f "$STAGE_IMAGE" >/dev/null 2>&1 || true
    if [[ -n "${WORK:-}" && -d "$WORK" ]]; then
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

# 2. Sources straight from git, nothing else.
git archive HEAD | tar -x -C "$WORK"

HOST_UID="$(id -u)"
HOST_GID="$(id -g)"

# 3. Step A, with network: packages and vendored crates. Root is needed for
#    apt-get; the container is thrown away after `docker commit`.
echo "==> Step A: apt packages and cargo vendor (network)"
docker run --name "$STAGE_CONTAINER" \
    -e CARGO_HOME=/work/.cargo \
    -e HOME=/build-home \
    -e HOST_UID="$HOST_UID" \
    -e HOST_GID="$HOST_GID" \
    -e APT_PINS="$APT_PINS" \
    -e DEBIAN_SNAPSHOT="$DEBIAN_SNAPSHOT" \
    -v "$WORK":/work:rw \
    -w /work \
    "$RELAY_BASE_IMAGE" \
    bash -c '
        set -euo pipefail
        # Pin apt to the frozen Debian snapshot so the name=version specs
        # resolve to the EXACT archived packages. The rolling mirror
        # garbage-collects old versions, which would either fail the
        # install or float the binary digest. Replace all default sources
        # (bookworm images ship deb822 .sources files) with the snapshot
        # archive; disable the Valid-Until check (snapshot Release files
        # are intentionally stale-dated).
        rm -f /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list 2>/dev/null || true
        {
          echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}/ bookworm main"
          echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}/ bookworm-security main"
        } > /etc/apt/sources.list
        apt-get -o Acquire::Check-Valid-Until=false update -qq
        # The pins are validated name=version words; split them into an
        # array so each one is exactly one argument.
        read -ra pins <<< "$APT_PINS"
        apt-get install -y --no-install-recommends "${pins[@]}" >/dev/null
        mkdir -p /build-home /work/.cargo
        # The toolchain of rust-toolchain.toml is made complete here, while
        # the network is still available, so step B never needs it.
        cargo --version
        rustc --version
        cargo vendor --locked /work/vendor > /work/.cargo/config.toml
        # Hand the tree to the host user: step B runs unprivileged.
        chown -R "$HOST_UID:$HOST_GID" /work
    '
docker commit "$STAGE_CONTAINER" "$STAGE_IMAGE" >/dev/null
docker rm -f "$STAGE_CONTAINER" >/dev/null

# 4. Step B, without network, rights or write access outside the work
#    tree. Inside-container path-remap: every host-side path disappears,
#    replaced by the fixed sentinels. The two pairs are given twice on
#    purpose: the earlier container build ended up with exactly this
#    RUSTFLAGS string (the wrapper and the inner script each set it), and
#    cargo mixes the flags into its crate hashes, so changing the string
#    would change the bytes of every logged digest.
REMAPS="--remap-path-prefix=/work=/build --remap-path-prefix=/build-home=/build-home"
echo "==> Step B: cargo build (no network)"
docker run --rm \
    --network none \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --read-only \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=2g \
    --tmpfs /build-home:rw,nosuid,nodev,mode=1777,size=1g \
    --user "$HOST_UID:$HOST_GID" \
    -e CARGO_HOME=/work/.cargo \
    -e HOME=/build-home \
    -e CARGO_NET_OFFLINE=true \
    -e SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
    -e RUSTFLAGS="$REMAPS $REMAPS" \
    -e GIT_SHA="$GIT_SHA" \
    -e GIT_DIRTY="$GIT_DIRTY" \
    -e BUILD_BIN="$BUILD_BIN" \
    -v "$WORK":/work:rw \
    -w /work \
    "$STAGE_IMAGE" \
    bash -c '
        set -euo pipefail
        # --locked --frozen keep Cargo.lock and the vendored tree
        # authoritative; the network is closed anyway.
        cargo build --release --locked --frozen --target x86_64-unknown-linux-gnu --bin "$BUILD_BIN"
    '

BUILT="$WORK/target/x86_64-unknown-linux-gnu/release/$BUILD_BIN"
if [[ ! -f "$BUILT" ]]; then
    echo "error: expected binary at $BUILT but it does not exist" >&2
    exit 1
fi
BIN_DIR="$REPO_ROOT/target/x86_64-unknown-linux-gnu/release"
BIN_PATH="$BIN_DIR/$BUILD_BIN"
mkdir -p "$BIN_DIR"
rm -f "$BIN_PATH"
cp "$BUILT" "$BIN_PATH"

# 5. Digest.
if command -v sha256sum >/dev/null 2>&1; then
    BIN_SHA256="$(sha256sum "$BIN_PATH" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
    BIN_SHA256="$(shasum -a 256 "$BIN_PATH" | awk '{print $1}')"
else
    echo "error: neither sha256sum nor shasum found in PATH" >&2
    exit 1
fi
BIN_SIZE_BYTES="$(wc -c <"$BIN_PATH" | awk '{print $1}')"

echo
echo "==> Docker-built binary complete."
echo "    binary    : $BIN_PATH"
echo "    size      : $BIN_SIZE_BYTES bytes"
echo "    sha256    : $BIN_SHA256"
echo "    git commit: $GIT_SHA ($SHORT_SHA)"
echo
# Nothing here is meant to be pasted into the log: the signer computes every
# value itself from the files and refuses what it cannot confirm.
echo "Next: scripts/sign-transparency-entry.sh build --binary $BIN_PATH --rebuilt <second build of the same commit> --name $BUILD_BIN --git-sha $GIT_SHA"
