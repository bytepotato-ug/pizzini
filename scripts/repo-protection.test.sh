#!/usr/bin/env bash
# Checks the repository-level protections that live in files: CODEOWNERS
# covers the paths that decide what is built, signed and rolled out,
# .gitignore keeps signing keys and service-account files out of the tree,
# and dependabot.yml covers every dependency graph. Runs in well under a
# second and needs only git and awk.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
ok() { printf 'ok: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }

# CODEOWNERS ---------------------------------------------------------------

owners=.github/CODEOWNERS
if [[ ! -f $owners ]]; then
  bad "$owners is missing"
else
  patterns=()
  while IFS= read -r line; do
    [[ -z ${line//[[:space:]]/} || $line == \#* ]] && continue
    # shellcheck disable=SC2206
    parts=($line)
    if ((${#parts[@]} < 2)); then bad "CODEOWNERS line without an owner: $line"; continue; fi
    for o in "${parts[@]:1}"; do
      [[ $o =~ ^@[A-Za-z0-9][A-Za-z0-9-]*(/[A-Za-z0-9._-]+)?$ ]] || bad "CODEOWNERS owner is not a handle: $o"
    done
    patterns+=("${parts[0]}")
  done <"$owners"

  covered() {
    local f=$1 p
    for p in "${patterns[@]}"; do
      p=${p#/}
      if [[ $p == */ ]]; then
        [[ $f == "$p"* ]] && return 0
      else
        # shellcheck disable=SC2053
        [[ $f == $p ]] && return 0
      fi
    done
    return 1
  }

  # One real file per protected area; a rename that leaves the pattern behind
  # shows up as a missing file or an uncovered path.
  required=(
    .github/workflows/ci.yml
    .github/workflows/relay-build.yml
    .github/workflows/audit-weekly.yml
    deny.toml
    .cargo/audit.toml
    scripts/check-audit-config.sh
    scripts/relay-build-pins.env
    scripts/build-relay-release.sh
    scripts/release-gate.sh
    scripts/check-operator-pins.sh
    scripts/generate-operator-key.sh
    scripts/sign-transparency-entry.sh
    scripts/verify-transparency-log.sh
    scripts/deploy/bootstrap.sh
    operator-key.pub.pem
    operator-key-slh-dsa.pub.pem
    transparency-log.ndjson
    android/gradle/verification-metadata.xml
  )
  for f in "${required[@]}"; do
    [[ -e $f ]] || { bad "protected path does not exist any more: $f"; continue; }
    if covered "$f"; then ok "CODEOWNERS covers $f"; else bad "CODEOWNERS does not cover $f"; fi
  done
fi

# .gitignore ---------------------------------------------------------------

must_ignore=(
  android/upload.jks
  android/app/release.keystore
  android/keystore.properties
  play-service-account.json
  scripts/pizzini-service-account-prod.json
  play-dienstkonto.json
  android/app/release/app-release.aab
  app-release.apk
  android/mapping.txt
  .cargo/config-vendor.toml
)
for f in "${must_ignore[@]}"; do
  if git check-ignore --no-index -q -- "$f"; then ok "ignored: $f"; else bad "not ignored: $f"; fi
done

must_track=(
  operator-key.pub.pem
  operator-key-slh-dsa.pub.pem
  android/app/src/main/kotlin/app/pizzini/android/security/KeystoreEpochKeys.kt
  android/gradle/verification-metadata.xml
  .cargo/audit.toml
)
for f in "${must_track[@]}"; do
  if git check-ignore --no-index -q -- "$f"; then bad "wrongly ignored: $f"; else ok "not ignored: $f"; fi
done

tracked_ignored=$(git ls-files -ci --exclude-standard)
if [[ -z $tracked_ignored ]]; then ok "no tracked file matches an ignore rule"; else bad "tracked files match an ignore rule: $tracked_ignored"; fi

# dependabot.yml -----------------------------------------------------------

dep=.github/dependabot.yml
if [[ ! -f $dep ]]; then
  bad "$dep is missing"
else
  entries=$(awk '
    /^  - package-ecosystem:/ { if (e != "") print e "|" d "|" i; e = $3; d = ""; i = "" }
    /^    directory:/ { d = $2 }
    /^      interval:/ { i = $2 }
    END { if (e != "") print e "|" d "|" i }
  ' "$dep")
  want=(
    "cargo|/|Cargo.toml"
    "cargo|/android/uniffi-bindgen|android/uniffi-bindgen/Cargo.toml"
    "gradle|/android|android/build.gradle.kts"
    "github-actions|/|.github/workflows"
  )
  for w in "${want[@]}"; do
    eco=${w%%|*}; rest=${w#*|}; dir=${rest%%|*}; manifest=${rest#*|}
    if grep -qxF "$eco|$dir|weekly" <<<"$entries"; then ok "dependabot: $eco $dir weekly"; else bad "dependabot lacks a weekly entry for $eco $dir"; fi
    [[ -e $manifest ]] || bad "dependabot target has no manifest: $manifest"
  done
fi

exit "$fail"
