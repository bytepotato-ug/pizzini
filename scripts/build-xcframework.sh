#!/usr/bin/env bash
# Build crypto-core as an XCFramework for iOS and macOS.
#
# Default targets:
#   aarch64-apple-ios          (device)
#   aarch64-apple-ios-sim      (Apple Silicon simulator)
#   aarch64-apple-darwin       (Mac, Apple silicon)  } lipo'd into one
#   x86_64-apple-darwin        (Mac, Intel)          } macos slice
#
# Set BUILD_MACOS=0 to skip the macOS slice (iOS-only XCFramework, the
# layout before the Mac app). Set MACOS_ARCHS=arm64 to build the Mac slice
# for Apple silicon only. The iOS slices are built exactly as before.
# Set BUILD_X86_64_SIM=1 to also bundle the legacy Intel simulator slice
# (needed only if running tests/builds on an Intel Mac).
# Set PROFILE=debug for a debug build (default: release).
# Set PIZZINI_ARTI=0 to build WITHOUT the in-process Arti Tor client (the
# pizzini_tor_* functions then return PIZZINI_ERR_UNSUPPORTED). Default 1:
# the app's Tor transport is Arti. The C tor fallback (Swift condition
# PIZZINI_C_TOR) does not need it but is harmless with it.
#
# Size note (measured 2026-12-02, aarch64-apple-ios, linked and stripped):
# the workspace release profile (opt-level 3, fat LTO, one codegen unit,
# panic=abort, strip) gave the smallest result, 7.0 MB of Arti on top of
# 0.4 MB; opt-level "s" gave 7.9 MB and "z" 7.7 MB, so the profile is
# deliberately left alone. See docs/ARTI-BINARY-PROVENANCE.md.
#
# Output: build/PizziniCryptoCore.xcframework

set -euo pipefail

PROFILE="${PROFILE:-release}"
BUILD_X86_64_SIM="${BUILD_X86_64_SIM:-0}"
BUILD_MACOS="${BUILD_MACOS:-1}"
MACOS_ARCHS="${MACOS_ARCHS:-arm64 x86_64}"
PIZZINI_ARTI="${PIZZINI_ARTI:-1}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATE_DIR="$REPO_ROOT/crypto-core"
TARGET_DIR="$REPO_ROOT/target"
BUILD_DIR="$REPO_ROOT/build"
HEADER_PATH="$CRATE_DIR/include/pizzini_crypto_core.h"
LIB_NAME="libpizzini_crypto_core.a"
FRAMEWORK="PizziniCryptoCore"

DEVICE_TARGETS=(aarch64-apple-ios)
SIM_TARGETS=(aarch64-apple-ios-sim)
if [[ "$BUILD_X86_64_SIM" = "1" ]]; then
    SIM_TARGETS+=(x86_64-apple-ios)
fi
ALL_TARGETS=("${DEVICE_TARGETS[@]}" "${SIM_TARGETS[@]}")
MAC_TARGETS=()
if [[ "$BUILD_MACOS" = "1" ]]; then
    for a in $MACOS_ARCHS; do
        case "$a" in
            arm64)  MAC_TARGETS+=(aarch64-apple-darwin) ;;
            x86_64) MAC_TARGETS+=(x86_64-apple-darwin) ;;
            *) echo "MACOS_ARCHS entries must be arm64 or x86_64 (got '$a')" >&2; exit 1 ;;
        esac
    done
    ALL_TARGETS+=("${MAC_TARGETS[@]}")
fi

case "$PROFILE" in
    debug)   CARGO_PROFILE_FLAG="" ;;
    release) CARGO_PROFILE_FLAG="--release" ;;
    *) echo "PROFILE must be 'debug' or 'release' (got '$PROFILE')" >&2; exit 1 ;;
esac

echo "==> Ensuring Rust targets installed: ${ALL_TARGETS[*]}"
rustup target add "${ALL_TARGETS[@]}" >/dev/null

echo "==> Building crypto-core ($PROFILE) for ${#ALL_TARGETS[@]} target(s)"
# Match the iOS app's deployment target. Fix: the
# `Package.swift` SwiftPM target is `.iOS(.v18)` (bumped 2026-05-11);
# the previous default `17.0` here would build crypto-core against
# iOS 17 SDK while the app linked against iOS 18. Stale link
# warnings + drift. Sync to 18.0; override per build only via the
# env var.
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-18.0}"
# Deliberately NO MACOSX_DEPLOYMENT_TARGET here. Cargo hands it to the host
# linker too, and with Xcode 27's ld the host proc-macro dylibs linked for a
# macOS 15 minimum are rejected by macOS 27's dlopen ("mis-aligned LINKEDIT
# string pool", measured 2026-12-02: thiserror_impl, then "can't find crate"
# errors all over the Arti tree). Without it the Mac objects carry rustc's
# own default minimum (11.0 arm64, 10.12 x86_64), which links without any
# warning into an app whose deployment target is macOS 15 (older objects
# into a newer target is always fine; only the reverse warns).

# reproducible-build hardening. Three changes:
#
#   1. `SOURCE_DATE_EPOCH` from the git commit time of the working
#      tree. Tools that honour it (lipo on recent Xcode, some
#      strip variants, the cc crate) embed this timestamp instead
#      of `time(2)` so two builds at different wall-clocks produce
#      identical bytes.
#   2. `--remap-path-prefix` so the absolute repo path
#      (`/Users/username/Software/pizzini/`) doesn't end up in
#      Rust debug info / panic strings. Without it, anyone signing
#      a release can't share bit-identical binaries.
#   3. Equivalent `-ffile-prefix-map` for the C compiler used by
#      blake3's NEON sources. Passed through `CFLAGS` which the cc
#      crate picks up.
#
# Reproducibility is still best-effort — `xcodebuild -create-xcframework`
# stamps creation timestamps into the Info.plist, and lipo writes
# Mach-O headers with a creation timestamp. The README's claim that
# every release should be reproducible by a third party stands as a
# work-item; this script gets the Cargo half right so a future
# Apple-tool wrapper completes the picture.
if SOURCE_DATE_EPOCH_AUTO="$(git -C "$REPO_ROOT" log -1 --format=%ct 2>/dev/null)" \
   && [ -n "$SOURCE_DATE_EPOCH_AUTO" ]; then
    export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$SOURCE_DATE_EPOCH_AUTO}"
fi
# Combine RUSTFLAGS rather than overwrite — caller may have set
# their own (e.g. for code coverage instrumentation).
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix $REPO_ROOT=."
export CFLAGS="${CFLAGS:-} -ffile-prefix-map=$REPO_ROOT=."
# C objects for the Mac slice (blake3, ring) carry the macOS version of the
# machine that built them unless told otherwise, and the app link then
# warns "built for newer macOS (27.2) than being linked (15.0)". Pin them
# to the app's deployment target through the per-target variable the cc
# crate reads (it replaces CFLAGS for that target, so repeat them). Not via
# MACOSX_DEPLOYMENT_TARGET, see above.
export CFLAGS_aarch64_apple_darwin="$CFLAGS -mmacosx-version-min=15.0"
export CFLAGS_x86_64_apple_darwin="$CFLAGS -mmacosx-version-min=15.0"

# Crates with C/asm sources (notably blake3's NEON assembly) bake the
# deployment target into the Mach-O `.o` header at build time. cargo
# doesn't treat env-var changes as a rebuild trigger, so a build that
# ran once without IPHONEOS_DEPLOYMENT_TARGET set sticks with the
# wrong header forever — Xcode then warns "Object file was built for
# newer iOS version (26.0) than being linked (17.0)" on every link.
# Stamp the iOS targets with the current value; if it changes, force
# a clean of the affected crates so they pick it up.
target_marker="$TARGET_DIR/.iphoneos-deployment-target"
if [[ ! -f "$target_marker" || "$(cat "$target_marker")" != "$IPHONEOS_DEPLOYMENT_TARGET" ]]; then
    echo "==> IPHONEOS_DEPLOYMENT_TARGET changed (-> $IPHONEOS_DEPLOYMENT_TARGET); forcing native-code rebuild"
    for t in "${DEVICE_TARGETS[@]}" "${SIM_TARGETS[@]}"; do
        cargo clean -p blake3 -p signal-crypto -p libsignal-protocol --target "$t" 2>/dev/null || true
    done
    mkdir -p "$TARGET_DIR"
    echo -n "$IPHONEOS_DEPLOYMENT_TARGET" > "$target_marker"
fi

feature_args=()
case "$PIZZINI_ARTI" in
    1) feature_args+=(--features arti) ;;
    0) ;;
    *) echo "PIZZINI_ARTI must be 0 or 1 (got '$PIZZINI_ARTI')" >&2; exit 1 ;;
esac

# --locked: the build must never change Cargo.lock (the Arti dependency
# tree is pinned there, see docs/ARTI-BINARY-PROVENANCE.md).
#
# One cargo invocation per target. A single invocation with several
# --target flags that includes the host triple (aarch64-apple-darwin on an
# Apple silicon Mac) fails with "can't find crate for proc_macro_error_attr3"
# (measured 2026-12-02, rustc 1.95.0): the host proc-macro artifacts and the
# host-triple target artifacts collide when RUSTFLAGS is set. Separate runs
# give each target its own flags and the same bytes as a combined run.
for t in "${ALL_TARGETS[@]}"; do
    echo "==> cargo build --target $t"
    # shellcheck disable=SC2086 # CARGO_PROFILE_FLAG is empty or one flag
    cargo build --locked -p pizzini-crypto-core $CARGO_PROFILE_FLAG ${feature_args[@]+"${feature_args[@]}"} --target "$t"
done

echo "==> Lipoing simulator slices into a fat archive"
mkdir -p "$BUILD_DIR/sim"
sim_lib_paths=()
for t in "${SIM_TARGETS[@]}"; do
    sim_lib_paths+=("$TARGET_DIR/$t/$PROFILE/$LIB_NAME")
done
lipo -create "${sim_lib_paths[@]}" -output "$BUILD_DIR/sim/$LIB_NAME"

mac_args=()
if [[ ${#MAC_TARGETS[@]} -gt 0 ]]; then
    echo "==> Lipoing macOS slices (${MAC_TARGETS[*]}) into one archive"
    mkdir -p "$BUILD_DIR/macos"
    mac_lib_paths=()
    for t in "${MAC_TARGETS[@]}"; do
        mac_lib_paths+=("$TARGET_DIR/$t/$PROFILE/$LIB_NAME")
    done
    lipo -create "${mac_lib_paths[@]}" -output "$BUILD_DIR/macos/$LIB_NAME"
    mac_args=(-library "$BUILD_DIR/macos/$LIB_NAME" -headers "$BUILD_DIR/headers")
fi

echo "==> Assembling $FRAMEWORK.xcframework"
# Per-slice headers + module map so Swift can `import PizziniCryptoCoreFFI`.
mkdir -p "$BUILD_DIR/headers"
cp "$HEADER_PATH" "$BUILD_DIR/headers/"
cat > "$BUILD_DIR/headers/module.modulemap" <<'MODMAP'
module PizziniCryptoCoreFFI {
    header "pizzini_crypto_core.h"
    export *
}
MODMAP

rm -rf "$BUILD_DIR/$FRAMEWORK.xcframework"
xcodebuild -create-xcframework \
    -library "$TARGET_DIR/aarch64-apple-ios/$PROFILE/$LIB_NAME" \
    -headers "$BUILD_DIR/headers" \
    -library "$BUILD_DIR/sim/$LIB_NAME" \
    -headers "$BUILD_DIR/headers" \
    ${mac_args[@]+"${mac_args[@]}"} \
    -output "$BUILD_DIR/$FRAMEWORK.xcframework"

# Bind the finished framework to the source it was built from. The app's
# build phase compares git_sha with HEAD and refuses a dirty or stale
# build/ folder, so a framework from another commit (or edited after the
# build) is not linked unnoticed. One line per slice library lets that
# check, or a person, confirm the bytes too. The sha256 lines are sorted
# by path in the C locale so the file is stable for the same inputs.
echo "==> Writing build stamp"
stamp_sha="$(git -C "$REPO_ROOT" rev-parse HEAD)"
if [[ -n "$(git -C "$REPO_ROOT" status --porcelain)" ]]; then
    stamp_dirty=1
else
    stamp_dirty=0
fi
{
    echo "git_sha=$stamp_sha"
    echo "dirty=$stamp_dirty"
    (
        cd "$BUILD_DIR/$FRAMEWORK.xcframework"
        find . -name "$LIB_NAME" -type f | sed 's|^\./||' | LC_ALL=C sort |
            while IFS= read -r lib; do
                echo "sha256=$(shasum -a 256 "$lib" | cut -d' ' -f1) $lib"
            done
    )
} > "$BUILD_DIR/$FRAMEWORK.xcframework/PizziniBuildStamp.txt"

echo "==> Done: $BUILD_DIR/$FRAMEWORK.xcframework"
