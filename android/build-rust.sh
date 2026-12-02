#!/usr/bin/env bash
# Build the Rust side of the Android library.
#
#   android/build-rust.sh [--release] [--arti] [--targets "aarch64-linux-android x86_64-linux-android"] [--host-only]
#
# Produces, under android/core/build/rust/:
#   jniLibs/<abi>/libpizzini_ffi.so   one per Android target (arm64-v8a, x86_64)
#   host/libpizzini_ffi.<dylib|so>    the host library the JVM unit tests load
#   kotlin/                           Kotlin bindings from the uniffi-bindgen of Cargo.lock
#
# No cargo-ndk: the NDK clang for each target is handed to cargo directly, which
# is all cargo-ndk does, and it is one tool fewer in a reproducible build.
# Needs: the pinned toolchain of rust-toolchain.toml with the Android targets
# (`rustup target add aarch64-linux-android x86_64-linux-android`) and an NDK
# (ANDROID_NDK_HOME, or ANDROID_HOME/ndk/<version>, or the Homebrew location).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/android/core/build/rust"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
API=29
# Cargo profiles android-dev / android-release (root Cargo.toml): the workspace profiles with panic = "unwind"
# (docs/ANDROID.md 3.3 point 2). iOS and the relay keep `abort`.
PROFILE=android-dev
CARGO_PROFILE_ARG=(--profile android-dev)
FEATURES=()
TARGETS="aarch64-linux-android x86_64-linux-android"
HOST_ONLY=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --release) PROFILE=android-release; CARGO_PROFILE_ARG=(--profile android-release) ;;
        --arti) FEATURES=(--features arti) ;;
        --targets) TARGETS="$2"; shift ;;
        --host-only) HOST_ONLY=1 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

cd "$ROOT"

# Rust toolchain: honour rust-toolchain.toml; fall back to the rustup toolchain
# directory when `cargo` on PATH is not the rustup proxy.
if [[ -d "$HOME/.rustup/toolchains/1.95.0-aarch64-apple-darwin/bin" ]]; then
    export PATH="$HOME/.rustup/toolchains/1.95.0-aarch64-apple-darwin/bin:$PATH"
fi

# 1. Host library and bindings (always, and always the debug profile): the host
# library only serves the JVM unit tests and the bindgen. The release profile
# (`strip = "symbols"`) produces a macOS dylib that dyld refuses ("mis-aligned
# LINKEDIT string pool", measured on macOS 27), and the bindings do not depend
# on the profile.
# The host library also carries the loopback transport (plain TCP to 127.0.0.1) so the JVM tests can
# talk to a relay started on this machine; the Android libraries below never do. The relay binary the
# tests start is built here too (docs/ANDROID.md, stage 1).
HOST_FEATURES="loopback-transport"
[[ ${#FEATURES[@]} -gt 0 ]] && HOST_FEATURES="arti,$HOST_FEATURES"
cargo build -p pizzini-ffi --profile android-dev --features "$HOST_FEATURES"
cargo build -p pizzini-relay
HOST_DIR="$TARGET_DIR/android-dev"
mkdir -p "$OUT/host" "$OUT/kotlin"
case "$(uname -s)" in
    Darwin) HOST_LIB="libpizzini_ffi.dylib" ;;
    *) HOST_LIB="libpizzini_ffi.so" ;;
esac
cp "$HOST_DIR/$HOST_LIB" "$OUT/host/$HOST_LIB"

# The bindgen of android/uniffi-bindgen (own lockfile, see its Cargo.toml). It
# must be the SAME uniffi version as the library; library mode then reads the
# metadata out of the built library, so bindings and library cannot disagree.
LIB_VER="$(grep -o 'uniffi = { version = "=[0-9.]*"' ffi-uniffi/Cargo.toml | grep -o '[0-9][0-9.]*')"
GEN_VER="$(grep -o 'uniffi = { version = "=[0-9.]*"' android/uniffi-bindgen/Cargo.toml | grep -o '[0-9][0-9.]*')"
[[ -n "$LIB_VER" && "$LIB_VER" == "$GEN_VER" ]] || { echo "uniffi version mismatch: library '$LIB_VER', bindgen '$GEN_VER'" >&2; exit 1; }
CARGO_TARGET_DIR="$TARGET_DIR/uniffi-bindgen" cargo run -q --locked \
    --manifest-path android/uniffi-bindgen/Cargo.toml -- \
    generate "$OUT/host/$HOST_LIB" --language kotlin \
    --config "$ROOT/ffi-uniffi/uniffi.toml" --no-format --out-dir "$OUT/kotlin"

[[ "$HOST_ONLY" == 1 ]] && exit 0

# 2. Android targets.
NDK="${ANDROID_NDK_HOME:-}"
if [[ -z "$NDK" ]]; then
    SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/opt/homebrew/share/android-commandlinetools}}"
    NDK="$(ls -d "$SDK"/ndk/* 2>/dev/null | sort -V | tail -1 || true)"
fi
[[ -d "$NDK" ]] || { echo "no Android NDK found (set ANDROID_NDK_HOME)" >&2; exit 1; }
case "$(uname -s)-$(uname -m)" in
    Darwin-*) TAG=darwin-x86_64 ;;   # universal clang, runs natively on Apple silicon
    Linux-x86_64) TAG=linux-x86_64 ;;
    *) echo "unsupported build host" >&2; exit 1 ;;
esac
BIN="$NDK/toolchains/llvm/prebuilt/$TAG/bin"

for TARGET in $TARGETS; do
    case "$TARGET" in
        aarch64-linux-android) ABI=arm64-v8a ;;
        x86_64-linux-android) ABI=x86_64 ;;
        armv7-linux-androideabi) ABI=armeabi-v7a ;;
        i686-linux-android) ABI=x86 ;;
        *) echo "unknown target $TARGET" >&2; exit 2 ;;
    esac
    CLANG="$BIN/${TARGET/armv7-linux-androideabi/armv7a-linux-androideabi}$API-clang"
    UPPER="$(echo "${TARGET//-/_}" | tr '[:lower:]' '[:upper:]')"
    LOWER="${TARGET//-/_}"
    export "CARGO_TARGET_${UPPER}_LINKER=$CLANG"
    export "CC_${LOWER}=$CLANG"
    export "AR_${LOWER}=$BIN/llvm-ar"
    # 16 KiB page alignment (Google Play requirement for targetSdk 35 and up),
    # and every absolute build path mapped to a fixed one. Without the mapping
    # the library embeds the Cargo target directory (build scripts write
    # generated sources there) and the checkout path, so two builds in two
    # directories differ (measured). The values contain no whitespace.
    CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
    SYSROOT="$(rustc --print sysroot)"
    for p in "$ROOT" "$TARGET_DIR" "$CARGO_HOME_DIR" "$SYSROOT"; do
        [[ "$p" != *[[:space:]]* ]] || { echo "path with whitespace not supported: $p" >&2; exit 1; }
    done
    export "CARGO_TARGET_${UPPER}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384 --remap-path-prefix=$ROOT=/src --remap-path-prefix=$TARGET_DIR=/target --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$SYSROOT=/rust"
    export "CFLAGS_${LOWER}=-ffile-prefix-map=$ROOT=/src -ffile-prefix-map=$TARGET_DIR=/target -ffile-prefix-map=$CARGO_HOME_DIR=/cargo"
    cargo build -p pizzini-ffi ${CARGO_PROFILE_ARG[@]+"${CARGO_PROFILE_ARG[@]}"} ${FEATURES[@]+"${FEATURES[@]}"} --target "$TARGET"
    mkdir -p "$OUT/jniLibs/$ABI"
    cp "$TARGET_DIR/$TARGET/$PROFILE/libpizzini_ffi.so" "$OUT/jniLibs/$ABI/libpizzini_ffi.so"
done
echo "built: $(ls -d "$OUT"/jniLibs/* | xargs -n1 basename | tr '\n' ' ')"
