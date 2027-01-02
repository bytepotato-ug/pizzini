#!/bin/bash
# Uploads the Google Play listing texts (docs/store/texts/*.json) through the host that holds the service account key.
#   bash tools/store/upload-play.sh [--validate-only]      One Keyhatch approval.
# The host, the node path and the key file path come from the environment (PIZZINI_PLAY_UPLOAD_HOST, _NODE, _ACCOUNT),
# nothing of them is committed.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../../android/tools/release-checks.sh
source "$HERE/../../android/tools/release-checks.sh"
pizzini_require_upload_env || exit 1
case "${1:-}" in ""|--validate-only) ;; *) echo "usage: upload-play.sh [--validate-only]" >&2; exit 2 ;; esac
TEXTS="$(cd "$HERE/../../docs/store/texts" && pwd)"
python3 "$HERE/check-texts.py" "$TEXTS"
PKG="$(mktemp -d)"; trap 'rm -rf "$PKG"' EXIT
cp "$HERE/upload-play.mjs" "$TEXTS"/*.json "$TEXTS/../play-data-safety.csv" "$PKG/"
COPYFILE_DISABLE=1 tar --no-mac-metadata -C "$PKG" -czf - . | /Applications/Keyhatch.app/Contents/Helpers/keyhatch with \
  --reason "Pizzini: Store-Texte über den Upload-Host zu Google Play" --seconds 300 -- \
  ssh "$PIZZINI_PLAY_UPLOAD_HOST" "D=\$(mktemp -d) && trap 'rm -rf \"\$D\"' EXIT && tar -xzf - -C \"\$D\" && \
    SERVICE_ACCOUNT='$PIZZINI_PLAY_UPLOAD_ACCOUNT' '$PIZZINI_PLAY_UPLOAD_NODE' \"\$D/upload-play.mjs\" \"\$D\" ${1:-}"
