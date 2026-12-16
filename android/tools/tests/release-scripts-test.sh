#!/usr/bin/env bash
# Offline tests of the Android build and Play upload scripts: input checks, no committed host names, locked cargo
# builds, pinned NDK, and the comparison with the CI hash list. Nothing here builds, uploads or opens a connection.
#   bash android/tools/tests/release-scripts-test.sh [repo-root]
set -uo pipefail
ROOT="${1:-$(cd "$(dirname "$0")/../../.." && pwd)}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
FAILS=0
ok()   { echo "ok    $1"; }
fail() { echo "FAIL  $1"; FAILS=$((FAILS + 1)); }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else fail "$name"; fi; }
refuse() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$name"; else ok "$name"; fi; }

LIB="$ROOT/android/tools/release-checks.sh"
NDKLIB="$ROOT/android/tools/ndk-resolve.sh"
[[ -f "$LIB" && -f "$NDKLIB" ]] || { echo "FAIL  helper scripts missing"; exit 1; }
# shellcheck source=../release-checks.sh
source "$LIB"
# shellcheck source=../ndk-resolve.sh
source "$NDKLIB"

# versionName
for v in 1.0.0 1.0-rc+2_x 2.10.3 7; do check "versionName accepted: $v" pizzini_valid_version_name "$v"; done
for v in '' '1.0; touch x' 'a b' '$(id)' '1.0`id`' "1.0'" '1.0|x' $'1.0\n2'; do refuse "versionName rejected: ${v//$'\n'/<nl>}" pizzini_valid_version_name "$v"; done
check "versionCode accepted" pizzini_valid_version_code 42
refuse "versionCode rejected" pizzini_valid_version_code '4;2'

# upload environment
unset PIZZINI_PLAY_UPLOAD_HOST PIZZINI_PLAY_UPLOAD_NODE PIZZINI_PLAY_UPLOAD_ACCOUNT
refuse "no default upload host" pizzini_require_upload_env
export PIZZINI_PLAY_UPLOAD_HOST=upload.example PIZZINI_PLAY_UPLOAD_NODE=/opt/node/bin/node PIZZINI_PLAY_UPLOAD_ACCOUNT=/etc/play/key.json
check "plain upload environment accepted" pizzini_require_upload_env
PIZZINI_PLAY_UPLOAD_HOST='h; id' refuse "host with shell characters rejected" pizzini_require_upload_env
PIZZINI_PLAY_UPLOAD_NODE='/opt/n ode' refuse "node path with space rejected" pizzini_require_upload_env
PIZZINI_PLAY_UPLOAD_ACCOUNT='relative.json' refuse "relative key path rejected" pizzini_require_upload_env

# the scripts themselves, run in a copy so nothing real is touched
mkdir -p "$TMP/work/android/tools" "$TMP/work/android/app"
cp "$ROOT"/android/tools/*.sh "$TMP/work/android/tools/" 2>/dev/null
printf '    versionCode = 7\n    versionName = "1.0; touch %s/pwned"\n' "$TMP" > "$TMP/work/android/app/build.gradle.kts"
out="$(cd "$TMP/work" && bash android/tools/play-hochladen.sh 2>&1)"; rc=$?
[[ $rc -ne 0 && "$out" == *"versionName"* ]] && ok "play-hochladen.sh refuses a bad versionName before anything runs" || fail "play-hochladen.sh refuses a bad versionName"
[[ ! -e "$TMP/pwned" ]] && ok "nothing executed from versionName" || fail "versionName was executed"
printf '    versionCode = 7\n    versionName = "1.0.0"\n' > "$TMP/work/android/app/build.gradle.kts"
out="$(cd "$TMP/work" && env -u PIZZINI_PLAY_UPLOAD_HOST bash android/tools/play-hochladen.sh 2>&1)"; rc=$?
[[ $rc -ne 0 && "$out" == *"PIZZINI_PLAY_UPLOAD_HOST is not set"* ]] && ok "play-hochladen.sh needs the upload host" || fail "play-hochladen.sh needs the upload host"
out="$(env -u PIZZINI_PLAY_UPLOAD_HOST bash "$ROOT/tools/store/upload-play.sh" 2>&1)"; rc=$?
[[ $rc -ne 0 && "$out" == *"PIZZINI_PLAY_UPLOAD_HOST is not set"* ]] && ok "upload-play.sh needs the upload host" || fail "upload-play.sh needs the upload host"

# no deployment details in the committed scripts
for f in android/tools/play-hochladen.sh android/tools/play-release.mjs tools/store/upload-play.sh; do
  if grep -nE 'social-1|europe-social|/opt/[a-z-]+/node' "$ROOT/$f" >/dev/null; then fail "no host or server path in $f"; else ok "no host or server path in $f"; fi
done
grep -q 'git -C "\$REPO" status --porcelain)"' "$ROOT/android/tools/play-hochladen.sh" && ok "cleanliness check covers the whole tree" || fail "cleanliness check covers the whole tree"
grep -q 'diff --exit-code -- Cargo.lock' "$ROOT/android/tools/play-hochladen.sh" && ok "Cargo.lock checked after the build" || fail "Cargo.lock checked after the build"

# play-release.mjs: metadata file instead of command line arguments
M="$TMP/meta"; mkdir -p "$M"; : > "$M/app.aab"
printf '{"versionCode":"7","name":"7 (1.0; id)"}' > "$M/meta.json"
refuse "play-release.mjs rejects a bad name in meta.json" env DIENSTKONTO=/nonexistent node "$ROOT/android/tools/play-release.mjs" "$M/app.aab"
printf '{"versionCode":"7","name":"7 (1.0.0)"}' > "$M/meta.json"
out="$(env -u DIENSTKONTO node "$ROOT/android/tools/play-release.mjs" "$M/app.aab" 2>&1)"; rc=$?
[[ $rc -eq 2 && "$out" == *DIENSTKONTO* ]] && ok "play-release.mjs needs the key file path" || fail "play-release.mjs needs the key file path"

# locked cargo calls
bad="$(grep -nE '^[[:space:]]*(CARGO_TARGET_DIR=[^ ]+ )?cargo (build|run)' "$ROOT/android/build-rust.sh" | grep -v -- '--locked' || true)"
[[ -z "$bad" ]] && ok "every cargo build and run in build-rust.sh is --locked" || fail "cargo without --locked: $bad"

# pinned NDK
SDK="$TMP/sdk"; mkdir -p "$SDK/ndk/29.0.14206865" "$SDK/ndk/30.1.0"
FAKE="$TMP/droid"; mkdir -p "$FAKE"; echo 29.0.14206865 > "$FAKE/ndk-version.txt"
[[ "$(ANDROID_HOME=$SDK pizzini_resolve_ndk "$FAKE")" == "$SDK/ndk/29.0.14206865" ]] && ok "pinned NDK wins over a newer one" || fail "pinned NDK wins over a newer one"
[[ "$(ANDROID_NDK_HOME=/x/ndk ANDROID_HOME=$SDK pizzini_resolve_ndk "$FAKE")" == "/x/ndk" ]] && ok "ANDROID_NDK_HOME still wins" || fail "ANDROID_NDK_HOME still wins"
echo 28.0.1 > "$FAKE/ndk-version.txt"
refuse "missing pinned NDK is an error, not a fallback" env ANDROID_HOME="$SDK" ANDROID_NDK_HOME= bash -c "source '$NDKLIB'; pizzini_resolve_ndk '$FAKE'"
yml="$ROOT/.github/workflows/android.yml"
pinned="$(tr -d '[:space:]' < "$ROOT/android/ndk-version.txt")"
if grep -q 'NDK_VERSION: "' "$yml"; then
  grep -q "NDK_VERSION: \"$pinned\"" "$yml" && ok "ndk-version.txt equals the CI NDK_VERSION" || fail "ndk-version.txt equals the CI NDK_VERSION"
fi

# comparison with the CI hash list
LIBS="$TMP/ci/android/core/build/rust/jniLibs"; mkdir -p "$LIBS/arm64-v8a" "$LIBS/x86_64"
echo a > "$LIBS/arm64-v8a/libpizzini_ffi.so"; echo b > "$LIBS/x86_64/libpizzini_ffi.so"
(cd "$TMP/ci" && shasum -a 256 android/core/build/rust/jniLibs/*/libpizzini_ffi.so) > "$TMP/hashes.txt"
echo "0000  android/app/build/outputs/apk/release/app-release.apk" >> "$TMP/hashes.txt"
check "matching libraries pass" pizzini_compare_library_hashes "$TMP/hashes.txt" "$TMP/ci"
echo changed > "$LIBS/arm64-v8a/libpizzini_ffi.so"
refuse "a changed library is refused" pizzini_compare_library_hashes "$TMP/hashes.txt" "$TMP/ci"
echo a > "$LIBS/arm64-v8a/libpizzini_ffi.so"; mkdir "$LIBS/armeabi-v7a"; echo c > "$LIBS/armeabi-v7a/libpizzini_ffi.so"
refuse "an extra local library is refused" pizzini_compare_library_hashes "$TMP/hashes.txt" "$TMP/ci"
echo "0000  android/app/x.apk" > "$TMP/nolibs.txt"
refuse "a CI list without libraries is refused" pizzini_compare_library_hashes "$TMP/nolibs.txt" "$TMP/ci"

echo; [[ $FAILS -eq 0 ]] && echo "all passed" || { echo "$FAILS failed"; exit 1; }
