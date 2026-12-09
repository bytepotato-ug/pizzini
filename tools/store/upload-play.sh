#!/bin/bash
# Uploads the Google Play listing texts (docs/store/texts/*.json) through social-1, where the service account key is.
#   bash tools/store/upload-play.sh [--validate-only]      One Keyhatch approval.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TEXTS="$(cd "$HERE/../../docs/store/texts" && pwd)"
python3 "$HERE/check-texts.py" "$TEXTS"
PKG="$(mktemp -d)"; trap 'rm -rf "$PKG"' EXIT
cp "$HERE/upload-play.mjs" "$TEXTS"/*.json "$TEXTS/../play-data-safety.csv" "$PKG/"
COPYFILE_DISABLE=1 tar --no-mac-metadata -C "$PKG" -czf - . | /Applications/Keyhatch.app/Contents/Helpers/keyhatch with \
  --reason "Pizzini: Store-Texte über social-1 zu Google Play" --seconds 300 -- \
  ssh social-1 "D=\$(mktemp -d) && trap 'rm -rf \"\$D\"' EXIT && tar -xzf - -C \"\$D\" && \
    SERVICE_ACCOUNT=/etc/europe-social/google-dienstkonto.json /opt/europe-social/node/bin/node \"\$D/upload-play.mjs\" \"\$D\" ${1:-}"
