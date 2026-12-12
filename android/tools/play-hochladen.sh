#!/bin/bash
# Builds the Pizzini bundle and uploads it to the INTERNAL test track at Google Play (never production: Pizzini is
# released publicly only after tests on real devices and an independent review, ops/deploy-zugaenge/README.txt).
# Signed with the upload key in ~/.pizzini-android/ (MacBook M5 Max only; Play App Signing signs what users get).
#   bash android/tools/play-hochladen.sh
#   NUR_PRUEFEN=1   upload and let Google validate, then discard the edit
#   ENTWURF=0       create the release as completed (only once the app was ever published; default: draft)
#   OHNE_BAU=1      take the existing app/build/outputs/bundle/release/app-release.aab
# The upload goes through social-1, the only place the service account key lives (ONE Keyhatch approval).
# Play accepts each versionCode once: raise versionCode in app/build.gradle.kts and commit before uploading.
set -euo pipefail
HIER="$(cd "$(dirname "$0")" && pwd)"
ANDROID="$(cd "$HIER/.." && pwd)"
REPO="$(cd "$ANDROID/.." && pwd)"
NUR_PRUEFEN="${NUR_PRUEFEN:-0}"
AAB="$ANDROID/app/build/outputs/bundle/release/app-release.aab"
export JAVA_HOME="${JAVA_HOME:-/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home}"
export ANDROID_HOME="${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO/target}"

VC="$(sed -nE 's/^ *versionCode = ([0-9]+)$/\1/p' "$ANDROID/app/build.gradle.kts" | head -1)"
VN="$(sed -nE 's/^ *versionName = "([^"]+)"$/\1/p' "$ANDROID/app/build.gradle.kts" | head -1)"
[ -n "$VC" ] && [ -n "$VN" ] || { echo "versionCode/versionName not found" >&2; exit 1; }
NAME="$VC ($VN)"
echo "Pizzini Android $NAME"

if [ "$NUR_PRUEFEN" != 1 ] && [ -n "$(git -C "$REPO" status --porcelain -- android crypto-core client-core ffi-uniffi pizzini/Localization)" ]; then
  echo "Uncommitted changes to the app or the core. Commit first." >&2; exit 1
fi
[ -f "$HOME/.pizzini-android/keystore.properties" ] || { echo "Upload key ~/.pizzini-android/ missing" >&2; exit 1; }

if [ "${OHNE_BAU:-0}" != 1 ]; then
  echo "▸ Building the bundle (Rust release, R8)"
  (cd "$ANDROID" && ./gradlew -q -PrustProfile=release :app:bundleRelease)
fi
[ -f "$AAB" ] || { echo "No bundle at $AAB" >&2; exit 1; }
"$JAVA_HOME/bin/jarsigner" -J-Duser.language=en -verify "$AAB" 2>&1 | grep -q "jar verified" || { echo "Bundle not signed" >&2; exit 1; }
echo "  $(du -h "$AAB" | cut -f1), signed"

# No platform call above minSdk from our own code (Unfog 1.1.0 crashed on Android 12 at ByteArrayOutputStream.toString(Charset)).
echo "▸ Checking API level"
python3 "$ANDROID/tools/api-min-pruefung.py" --apk "$AAB" \
  --mapping "$ANDROID/app/build/outputs/mapping/release/mapping.txt" || { echo "API level check failed, nothing uploaded" >&2; exit 1; }

PAKET="$(mktemp -d)"; trap 'rm -rf "$PAKET"' EXIT
cp "$AAB" "$PAKET/app.aab"; cp "$HIER/play-release.mjs" "$HIER/versionshinweise.json" "$PAKET/"
MAPPING="$ANDROID/app/build/outputs/mapping/release/mapping.txt"
# Gradle reuses an up-to-date R8 result for the bundle, so the mapping file can be older than this run and still belong to
# exactly this bundle. Missing mapping with R8 on is an error: Play cannot take it later for an uploaded version.
if [ -f "$MAPPING" ]; then cp "$MAPPING" "$PAKET/mapping.txt"; echo "  with the R8 mapping file"; else echo "R8 mapping file missing" >&2; exit 1; fi
ZUSATZ=""; [ "$NUR_PRUEFEN" = 1 ] && ZUSATZ="--nur-pruefen"; [ "${ENTWURF:-1}" = 1 ] && ZUSATZ="$ZUSATZ --entwurf"
echo "▸ Through social-1 to Google Play (internal test)"
COPYFILE_DISABLE=1 tar --no-mac-metadata -C "$PAKET" -czf - . | /Applications/Keyhatch.app/Contents/Helpers/keyhatch with \
  --reason "Pizzini: Android $NAME über social-1 in den internen Test bei Google Play" --seconds 300 -- \
  ssh social-1 "D=\$(mktemp -d) && trap 'rm -rf \"\$D\"' EXIT && tar -xzf - -C \"\$D\" && /opt/europe-social/node/bin/node \"\$D/play-release.mjs\" \"\$D/app.aab\" '$VC' '$NAME' $ZUSATZ"
