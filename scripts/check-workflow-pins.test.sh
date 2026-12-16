#!/usr/bin/env bash
# Self-test of check-workflow-pins.sh: a clean tree passes, and each kind of
# unpinned input is reported. Works in a scratch directory, needs no network.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CHECK="$HERE/check-workflow-pins.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

SHA=11bd71901bbe5b1630ceea73d27597364c9af683
fail=0
n=0

# fresh_tree DIR: a minimal repository root that passes the checker.
fresh_tree() {
  mkdir -p "$1/.github/workflows"
  printf '[toolchain]\nchannel = "1.95.0"\n' > "$1/rust-toolchain.toml"
  cat > "$1/.github/workflows/w.yml" <<YML
name: w
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@$SHA # v4.2.2
        with:
          persist-credentials: false
      - name: Rust
        uses: dtolnay/rust-toolchain@21dc36fb71dd22e3317045c0c31a3f4249868b17 # pinned
        with:
          toolchain: "1.95.0"
      - name: protoc
        uses: arduino/setup-protoc@c65c819552d16ad3c9b72d9dfd5ba5237b9c906b # v3.0.0
        with:
          version: "37.0"
      - name: audit
        run: cargo install --locked cargo-audit --version "=0.22.2"
      - name: swift
        run: |
          set -o pipefail
          swift test 2>&1 | tee /tmp/x.log
      - uses: ./.github/actions/local
YML
}

# expect NAME WANT_EXIT [GREP]: run the checker on tree "$TMP/t" and compare.
expect() {
  local name="$1" want="$2" pat="${3:-}" out got=0
  n=$((n + 1))
  out="$("$CHECK" "$TMP/t" 2>&1)" || got=$?
  if [ "$got" != "$want" ]; then
    echo "FAIL $name: exit $got, wanted $want"; echo "$out"; fail=1; return
  fi
  if [ -n "$pat" ] && ! printf '%s\n' "$out" | grep -q -e "$pat"; then
    echo "FAIL $name: output lacks '$pat'"; echo "$out"; fail=1; return
  fi
  echo "ok   $name"
}

mutate() { # mutate PYTHON-EXPRESSION-ON-s
  python3 - "$TMP/t/.github/workflows/w.yml" "$1" <<'PY'
import sys
p, expr = sys.argv[1], sys.argv[2]
s = open(p).read()
s2 = eval(expr, {"s": s})
assert s2 != s, "mutation changed nothing"
open(p, "w").write(s2)
PY
}

fresh_tree "$TMP/t"
expect "clean tree passes" 0 "all actions pinned"

fresh_tree "$TMP/t"; mutate 's.replace("actions/checkout@'$SHA' # v4.2.2", "actions/checkout@v4")'
expect "tag instead of SHA" 1 "not pinned by a full commit SHA: actions/checkout@v4"

fresh_tree "$TMP/t"; mutate 's.replace("@c65c819552d16ad3c9b72d9dfd5ba5237b9c906b", "@main")'
expect "branch instead of SHA" 1 "setup-protoc@main"

fresh_tree "$TMP/t"; mutate 's.replace("@21dc36fb71dd22e3317045c0c31a3f4249868b17", "@21dc36fb71dd22e3317045c0c31a3f4249868b1")'
expect "short SHA" 1 "not pinned"

fresh_tree "$TMP/t"; mutate 's.replace("@21dc36fb71dd22e3317045c0c31a3f4249868b17", "@21DC36FB71DD22E3317045C0C31A3F4249868B17")'
expect "upper case SHA" 1 "not pinned"

fresh_tree "$TMP/t"; mutate 's.replace("        with:\n          persist-credentials: false\n", "", 1)'
expect "checkout keeps credentials" 1 "persist-credentials"

fresh_tree "$TMP/t"; mutate 's.replace("          version: \"37.0\"\n", "")'
expect "protoc without version" 1 "setup-protoc without a fixed version"

fresh_tree "$TMP/t"; mutate 's.replace("\"=0.22.2\"", "\"^0.22\"")'
expect "cargo install with a range" 1 "exact --version"

fresh_tree "$TMP/t"; mutate 's.replace("toolchain: \"1.95.0\"", "toolchain: \"1.84.0\"")'
expect "other Rust toolchain" 1 "differs from rust-toolchain.toml (1.95.0)"

fresh_tree "$TMP/t"; mutate 's.replace("toolchain: \"1.95.0\"", "toolchain: stable")'
expect "floating toolchain" 1 "toolchain stable"

fresh_tree "$TMP/t"; mutate 's.replace("actions/checkout@'$SHA' # v4.2.2", "docker://alpine:3")'
expect "docker reference" 1 "docker://alpine:3"

fresh_tree "$TMP/t"; mutate 's.replace("          set -o pipefail\n          swift test 2>&1 | tee /tmp/x.log", "          swift test 2>&1 | tee /tmp/x.log || true")'
expect "swift test result swallowed" 1 "swallowed by"

fresh_tree "$TMP/t"; mutate 's.replace("          set -o pipefail\n", "")'
expect "swift test without pipefail" 1 "without set -o pipefail"

fresh_tree "$TMP/t"; mutate 's.replace("          swift test 2>&1 | tee /tmp/x.log", "          swift test 2>&1 | tee /tmp/x.log \\\\\n            || true")'
expect "swift test result swallowed on a continuation line" 1 "swallowed by"

fresh_tree "$TMP/t"; mutate 's.replace("      - name: swift\n", "      - name: swift\n        continue-on-error: true\n")'
expect "swift test step may fail silently" 1 "cannot fail the job"

fresh_tree "$TMP/t"; mutate 's.replace("          set -o pipefail\n", "          set -o pipefail\n          set +e\n")'
expect "swift test after set +e" 1 "cannot fail the job"

fresh_tree "$TMP/t"
printf 'jobs:\n  j:\n    runs-on: ubuntu-latest\n' > "$TMP/t/.github/workflows/ci.yml"
expect "ci.yml without the reproducibility job" 1 "no job calls relay-build.yml"
printf 'jobs:\n  j:\n    uses: ./.github/workflows/relay-build.yml\n' > "$TMP/t/.github/workflows/ci.yml"
expect "ci.yml with the reproducibility job" 0

fresh_tree "$TMP/t"
printf 'concurrency:\n  cancel-in-progress: true\n' > "$TMP/t/.github/workflows/relay-build.yml"
expect "relay build cancels running builds" 1 "cancel-in-progress must be false"
printf 'concurrency:\n  cancel-in-progress: false\n' > "$TMP/t/.github/workflows/relay-build.yml"
expect "relay build keeps running builds" 0

# A violation in a second workflow file is found too, with its file name.
fresh_tree "$TMP/t"
sed 's/@'$SHA'/@v4/' "$TMP/t/.github/workflows/w.yml" > "$TMP/t/.github/workflows/other.yml"
expect "second file reported" 1 "other.yml"

# Missing inputs are a tool error, not a pass.
fresh_tree "$TMP/t"; rm "$TMP/t/rust-toolchain.toml"
expect "missing toolchain file" 2

# The real repository must pass.
n=$((n + 1))
if "$CHECK" >/dev/null; then echo "ok   this repository"; else echo "FAIL this repository"; "$CHECK" || true; fail=1; fi

[ "$fail" = 0 ] && echo "all $n checks passed"
exit "$fail"
