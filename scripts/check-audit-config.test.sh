#!/usr/bin/env bash
# Self-test of the dependency audit setup: scripts/check-audit-config.sh on
# the real configuration and on broken copies, the audit calls in ci.yml and
# audit-weekly.yml, and the source rules of deny.toml against the sources
# that Cargo.lock really contains. No network, no cargo needed.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$(pwd -P)

fail=0
ok() { printf 'ok: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

checker=$repo/scripts/check-audit-config.sh
today=2026-12-16

# expect_exit NAME WANT ROOT [TODAY]: run the checker against ROOT.
expect_exit() {
  local name=$1 want=$2 root=$3 day=${4:-$today} got=0
  AUDIT_ROOT=$root AUDIT_TODAY=$day "$checker" >"$work/out" 2>&1 || got=$?
  if [[ $got -eq $want ]]; then ok "$name"; else bad "$name (exit $got, wanted $want)"; sed 's/^/    /' "$work/out" >&2; fi
}

# fresh_tree DIR: a copy of the real files the checker reads.
fresh_tree() {
  mkdir -p "$1/.cargo" "$1/.github/workflows"
  cp "$repo/.cargo/audit.toml" "$1/.cargo/audit.toml"
  cp "$repo/Cargo.lock" "$1/Cargo.lock"
  cp "$repo/.github/workflows/"*.yml "$1/.github/workflows/"
}

# The real setup passes, a day before and on the last day of the shortest entry.
expect_exit "real configuration passes" 0 "$repo"
expect_exit "real configuration passes on the day of expiry" 0 "$repo" 2027-03-16

# Each entry expires: one day later every one of them fails.
expect_exit "expired entries fail" 1 "$repo" 2027-03-17
if grep -q 'expired on' "$work/out"; then ok "message names the expiry"; else bad "message does not name the expiry"; fi

# An expiry that is too far ahead is refused.
t=$work/far; fresh_tree "$t"
sed 's/# expires: 2027-03-16/# expires: 2028-01-01/' "$repo/.cargo/audit.toml" >"$t/.cargo/audit.toml"
expect_exit "an expiry more than 120 days ahead fails" 1 "$t"

# Missing expiry on one entry.
t=$work/noexp; fresh_tree "$t"
awk '{lines[NR]=$0} END{for(i=1;i<=NR;i++){ if (lines[i] ~ /# expires:/ && lines[i+1] ~ /RUSTSEC-2026-0542/) continue; print lines[i]}}' "$repo/.cargo/audit.toml" >"$t/.cargo/audit.toml"
expect_exit "an entry without an expiry line fails" 1 "$t"
if grep -q 'RUSTSEC-2026-0542 has no' "$work/out"; then ok "message names the entry"; else bad "message does not name the entry"; fi

# Invalid date.
t=$work/baddate; fresh_tree "$t"
awk '!done && /^ +# expires: 2/ {sub(/expires: .*/, "expires: 2027-13-45"); done=1} {print}' "$repo/.cargo/audit.toml" >"$t/.cargo/audit.toml"
expect_exit "an invalid date fails" 1 "$t"

# An entry without any reason.
t=$work/noreason; fresh_tree "$t"
cat >"$t/.cargo/audit.toml" <<'TOML'
[advisories]
ignore = [
    # expires: 2027-01-31
    "RUSTSEC-2026-0001",
]

[output]
deny = ["warnings"]
TOML
expect_exit "an entry with an expiry but no reason fails" 1 "$t"

# The same entry with a reason passes (proves the failure above is the reason).
t=$work/withreason; fresh_tree "$t"
cat >"$t/.cargo/audit.toml" <<'TOML'
[advisories]
ignore = [
    # Some crate, only in the lockfile.
    # expires: 2027-01-31
    "RUSTSEC-2026-0001",
]

[output]
deny = ["warnings"]
TOML
expect_exit "an entry with reason and expiry passes" 0 "$t"

# Duplicate identifier.
t=$work/dup; fresh_tree "$t"
cat >"$t/.cargo/audit.toml" <<'TOML'
[advisories]
ignore = [
    # Reason one.
    # expires: 2027-01-31
    "RUSTSEC-2026-0001",

    # Reason two.
    # expires: 2027-01-31
    "RUSTSEC-2026-0001",
]

[output]
deny = ["warnings"]
TOML
expect_exit "a duplicate identifier fails" 1 "$t"

# A comment block does not carry over to the next entry.
t=$work/carry; fresh_tree "$t"
cat >"$t/.cargo/audit.toml" <<'TOML'
[advisories]
ignore = [
    # Reason one.
    # expires: 2027-01-31
    "RUSTSEC-2026-0001",
    "RUSTSEC-2026-0002",
]

[output]
deny = ["warnings"]
TOML
expect_exit "an entry cannot reuse the previous entry's reason and date" 1 "$t"

# Warnings must stay fatal.
t=$work/nodeny; fresh_tree "$t"
grep -v '^deny = ' "$repo/.cargo/audit.toml" >"$t/.cargo/audit.toml"
expect_exit "a config that does not deny warnings fails" 1 "$t"

# An empty ignore list is an error of the parser, not a pass.
t=$work/empty; fresh_tree "$t"
printf '[advisories]\nignore = []\n\n[output]\ndeny = ["warnings"]\n' >"$t/.cargo/audit.toml"
expect_exit "an empty or unparsable list fails" 1 "$t"

# A command-line ignore in a workflow bypasses the list.
t=$work/flag; fresh_tree "$t"
printf '      - run: cargo audit --ignore RUSTSEC-2026-0001\n' >>"$t/.github/workflows/ci.yml"
expect_exit "an --ignore flag in a workflow fails" 1 "$t"

# basic-toml in the root lockfile would be hidden by the shared entry.
t=$work/basic; fresh_tree "$t"
printf '\n[[package]]\nname = "basic-toml"\nversion = "0.1.10"\n' >>"$t/Cargo.lock"
expect_exit "basic-toml in the root lockfile fails" 1 "$t"

# Missing config: exit 2.
t=$work/missing; fresh_tree "$t"; rm "$t/.cargo/audit.toml"
expect_exit "a missing config is an input error" 2 "$t"

# Workflows ---------------------------------------------------------------

ci=.github/workflows/ci.yml
weekly=.github/workflows/audit-weekly.yml

if grep -qE -e '--ignore[[:space:]=]+RUSTSEC' "$ci" "$weekly"; then bad "a workflow still carries --ignore"; else ok "no workflow carries --ignore"; fi
for wf in "$ci" "$weekly"; do
  if grep -qE '^[[:space:]]+run: cargo audit$' "$wf"; then ok "$wf audits the root lockfile"; else bad "$wf does not audit the root lockfile"; fi
  if grep -qE '^[[:space:]]+run: cargo audit --file android/uniffi-bindgen/Cargo.lock$' "$wf"; then ok "$wf audits the binding generator lockfile"; else bad "$wf does not audit the binding generator lockfile"; fi
  if grep -qE '^[[:space:]]+run: scripts/check-audit-config.sh$' "$wf"; then ok "$wf checks the expiry dates"; else bad "$wf does not check the expiry dates"; fi
done
if grep -qE '^[[:space:]]+- cron: ' "$weekly"; then ok "weekly audit has a schedule"; else bad "weekly audit has no schedule"; fi
if grep -E '^[[:space:]]+runs-on:' "$weekly" | grep -qviE 'ubuntu-latest$'; then bad "weekly audit uses a macOS or self-hosted runner"; else ok "weekly audit runs on ubuntu-latest only"; fi
if [[ $(grep -c 'issues: write' "$weekly") -eq 1 ]]; then ok "issues: write appears once"; else bad "issues: write must appear exactly once"; fi
if [[ $(grep -c 'timeout-minutes:' "$weekly") -eq $(grep -c '^    runs-on:' "$weekly") ]]; then ok "every weekly job has a timeout"; else bad "a weekly job has no timeout"; fi
if grep -q '^concurrency:' "$weekly"; then ok "weekly audit has a concurrency group"; else bad "weekly audit has no concurrency group"; fi
# issues: write must sit in the report job, after its `permissions:` line.
if awk '/^  report:/ {r=1} r && /issues: write/ {f=1} END{exit !f}' "$weekly"; then ok "issues: write belongs to the report job"; else bad "issues: write is outside the report job"; fi

# deny.toml sources against the lockfiles -------------------------------------

allow_git=$(sed -n '/^allow-git = \[/,/^\]/p' deny.toml | grep -o '"[^"]*"' | tr -d '"')
if grep -q '^allow-registry = \["https://github.com/rust-lang/crates.io-index"\]$' deny.toml; then ok "deny.toml allows only crates.io as registry"; else bad "deny.toml registry list changed"; fi
for lock in Cargo.lock android/uniffi-bindgen/Cargo.lock; do
  sources=$(sed -n 's/^source = "\(.*\)"$/\1/p' "$lock" | sort -u)
  while IFS= read -r src; do
    [[ -n $src ]] || continue
    case $src in
      registry+https://github.com/rust-lang/crates.io-index) ;;
      git+*)
        url=${src#git+}; url=${url%%\?*}; url=${url%%#*}
        if grep -qxF "$url" <<<"$allow_git"; then ok "$lock: git source $url is allowed"; else bad "$lock: git source $url is not in allow-git"; fi ;;
      *) bad "$lock: unexpected source $src" ;;
    esac
  done <<<"$sources"
done
# Every allowed git source is used (a stale entry would widen the policy).
for url in $allow_git; do
  if grep -q "git+$url" Cargo.lock; then ok "allow-git entry is used: $url"; else bad "allow-git entry is not used in Cargo.lock: $url"; fi
done
if grep -q '^wildcards = "warn"$' deny.toml; then ok "wildcards stay a warning (git dependencies carry no version)"; else bad "deny.toml wildcards is not warn: tag-pinned git dependencies would fail the weekly run"; fi
if grep -q '^unknown-git = "deny"$' deny.toml && grep -q '^unknown-registry = "deny"$' deny.toml; then ok "unknown sources are denied"; else bad "deny.toml does not deny unknown sources"; fi

exit "$fail"
