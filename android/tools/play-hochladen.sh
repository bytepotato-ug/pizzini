#!/bin/bash
# Builds the Pizzini bundle and uploads it to the INTERNAL test track at Google Play (never production: Pizzini is
# released publicly only after tests on real devices and an independent review, ops/deploy-zugaenge/README.txt).
# Signed with the upload key in ~/.pizzini-android/ (MacBook M5 Max only; Play App Signing signs what users get).
#   bash android/tools/play-hochladen.sh
#   NUR_PRUEFEN=1   upload and let Google validate, then discard the edit
#   ENTWURF=0       create the release as completed (only once the app was ever published; default: draft)
#   OHNE_BAU=1      take the existing app/build/outputs/bundle/playRelease/app-play-release.aab
#   PIZZINI_ALLOW_UNVERIFIED_BUILD=1   upload even when no successful CI run of this commit offers hashes to compare with
# The upload goes through the one host that holds the service account key (ONE Keyhatch approval). Host and paths are
# deployment details and come from the environment, nothing of them is committed:
#   PIZZINI_PLAY_UPLOAD_HOST, PIZZINI_PLAY_UPLOAD_NODE, PIZZINI_PLAY_UPLOAD_ACCOUNT (see android/tools/release-checks.sh)
# Play accepts each versionCode once: raise versionCode in app/build.gradle.kts and commit before uploading.
set -euo pipefail
HIER="$(cd "$(dirname "$0")" && pwd)"
ANDROID="$(cd "$HIER/.." && pwd)"
REPO="$(cd "$ANDROID/.." && pwd)"
# shellcheck source=release-checks.sh
source "$HIER/release-checks.sh"
NUR_PRUEFEN="${NUR_PRUEFEN:-0}"
AAB="$ANDROID/app/build/outputs/bundle/playRelease/app-play-release.aab"
export JAVA_HOME="${JAVA_HOME:-/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home}"
export ANDROID_HOME="${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO/target}"

VC="$(sed -nE 's/^ *versionCode = ([0-9]+)$/\1/p' "$ANDROID/app/build.gradle.kts" | head -1)"
VN="$(sed -nE 's/^ *versionName = "([^"]+)"$/\1/p' "$ANDROID/app/build.gradle.kts" | head -1)"
[ -n "$VC" ] && [ -n "$VN" ] || { echo "versionCode/versionName not found" >&2; exit 1; }
# Both values are handed to the upload host as data (meta.json), never as part of its command line, and are checked anyway.
pizzini_valid_version_code "$VC" && pizzini_valid_version_name "$VN" || exit 1
pizzini_require_upload_env || exit 1
NAME="$VC ($VN)"
echo "Pizzini Android $NAME"

# The whole tree must be committed (untracked files included), not only the app and the core: the bundle is built from
# the working tree, and the CI comparison below only means something for exactly the committed state.
if [ "$NUR_PRUEFEN" != 1 ] && [ -n "$(git -C "$REPO" status --porcelain)" ]; then
  echo "Uncommitted or untracked changes in the working tree. Commit first." >&2; exit 1
fi
[ -f "$HOME/.pizzini-android/keystore.properties" ] || { echo "Upload key ~/.pizzini-android/ missing" >&2; exit 1; }

if [ "${OHNE_BAU:-0}" != 1 ]; then
  echo "▸ Building the bundle (Rust release, R8)"
  (cd "$ANDROID" && ./gradlew -q -PrustProfile=release :app:bundlePlayRelease)
fi
[ -f "$AAB" ] || { echo "No bundle at $AAB" >&2; exit 1; }

# The build must not have changed the lock files (a stale lock makes cargo resolve anew), and the native libraries must be
# the very ones CI built from this commit. A workstation build alone proves nothing about the commit.
if [ "$NUR_PRUEFEN" != 1 ]; then
  git -C "$REPO" diff --exit-code -- Cargo.lock android/uniffi-bindgen/Cargo.lock >&2 || { echo "The build changed a Cargo.lock. Nothing uploaded." >&2; exit 1; }
  echo "▸ Comparing the native libraries with the CI build of this commit"
  SHA="$(git -C "$REPO" rev-parse HEAD)"
  CI_DIR="$(mktemp -d)"
  RUN="$(cd "$REPO" && gh run list --workflow android.yml --commit "$SHA" --status success --limit 1 --json databaseId --jq '.[0].databaseId // empty' 2>/dev/null || true)"
  if [ -n "$RUN" ] && (cd "$REPO" && gh run download "$RUN" --name android-core --pattern android-hashes.txt --dir "$CI_DIR") >/dev/null 2>&1 && [ -f "$CI_DIR/android-hashes.txt" ]; then
    pizzini_compare_library_hashes "$CI_DIR/android-hashes.txt" "$REPO" || { rm -rf "$CI_DIR"; echo "Local build differs from CI. Nothing uploaded." >&2; exit 1; }
    echo "  libraries match CI run $RUN"
  elif [ "${PIZZINI_ALLOW_UNVERIFIED_BUILD:-0}" = 1 ]; then
    echo "!!!!!! WARNING: no successful CI run with hashes found for $SHA; uploading an UNVERIFIED local build !!!!!!" >&2
  else
    rm -rf "$CI_DIR"
    echo "No successful CI run with hashes for $SHA (push the commit and wait for CI, or set PIZZINI_ALLOW_UNVERIFIED_BUILD=1). Nothing uploaded." >&2; exit 1
  fi
  rm -rf "$CI_DIR"
fi
"$JAVA_HOME/bin/jarsigner" -J-Duser.language=en -verify "$AAB" 2>&1 | grep -q "jar verified" || { echo "Bundle not signed" >&2; exit 1; }
echo "  $(du -h "$AAB" | cut -f1), signed"

# No platform call above minSdk from our own code (Unfog 1.1.0 crashed on Android 12 at ByteArrayOutputStream.toString(Charset)).
echo "▸ Checking API level"
python3 "$ANDROID/tools/api-min-pruefung.py" --apk "$AAB" \
  --mapping "$ANDROID/app/build/outputs/mapping/playRelease/mapping.txt" || { echo "API level check failed, nothing uploaded" >&2; exit 1; }

PAKET="$(mktemp -d)"; trap 'rm -rf "$PAKET"' EXIT
cp "$AAB" "$PAKET/app.aab"; cp "$HIER/play-release.mjs" "$HIER/versionshinweise.json" "$PAKET/"
MAPPING="$ANDROID/app/build/outputs/mapping/playRelease/mapping.txt"
# Gradle reuses an up-to-date R8 result for the bundle, so the mapping file can be older than this run and still belong to
# exactly this bundle. Missing mapping with R8 on is an error: Play cannot take it later for an uploaded version.
if [ -f "$MAPPING" ]; then cp "$MAPPING" "$PAKET/mapping.txt"; echo "  with the R8 mapping file"; else echo "R8 mapping file missing" >&2; exit 1; fi
printf '{"versionCode":"%s","name":"%s"}\n' "$VC" "$NAME" > "$PAKET/meta.json"
ZUSATZ=""; [ "$NUR_PRUEFEN" = 1 ] && ZUSATZ="--nur-pruefen"; [ "${ENTWURF:-1}" = 1 ] && ZUSATZ="$ZUSATZ --entwurf"
echo "▸ Through the upload host to Google Play (internal test)"
COPYFILE_DISABLE=1 tar --no-mac-metadata -C "$PAKET" -czf - . | /Applications/Keyhatch.app/Contents/Helpers/keyhatch with \
  --reason "Pizzini: Android $NAME über den Upload-Host in den internen Test bei Google Play" --seconds 300 -- \
  ssh "$PIZZINI_PLAY_UPLOAD_HOST" "D=\$(mktemp -d) && trap 'rm -rf \"\$D\"' EXIT && tar -xzf - -C \"\$D\" && DIENSTKONTO='$PIZZINI_PLAY_UPLOAD_ACCOUNT' '$PIZZINI_PLAY_UPLOAD_NODE' \"\$D/play-release.mjs\" \"\$D/app.aab\" $ZUSATZ"
