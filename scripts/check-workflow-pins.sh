#!/usr/bin/env bash
# Check that the CI workflows run only code that is pinned.
#
# A mutable tag or branch lets whoever controls an action repository change
# what runs in our jobs, so every `uses:` must name a full 40-character
# commit SHA (a local path such as ./.github/actions/x is fine). On top of
# that: every actions/checkout step sets persist-credentials: false, every
# arduino/setup-protoc step names a protoc version, every `cargo install`
# names an exact crate version (=x.y.z), and every Rust toolchain input
# equals the channel of rust-toolchain.toml, so no job quietly builds with
# another compiler than the one the transparency log hashes are tied to.
# Two more rules keep checks honest: a `swift test` step may not end in
# `|| true` (also on a continuation line), `continue-on-error: true` or
# `set +e`, and needs pipefail when piped; relay-build.yml may not cancel a
# running build (an aborted run leaves no comparable pair of digests), and
# ci.yml must keep the job that calls it, so reproducibility stays checked.
#
# Usage: scripts/check-workflow-pins.sh [repository-root]
# Exit 0: all pinned. Exit 1: a violation (listed). Exit 2: input missing.
# Runs in CI (release-policy job); needs bash and python3, no network.

set -euo pipefail

ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"

[ -d "$ROOT/.github" ] || { echo "no .github directory in $ROOT" >&2; exit 2; }
[ -f "$ROOT/rust-toolchain.toml" ] || { echo "rust-toolchain.toml missing in $ROOT" >&2; exit 2; }

python3 - "$ROOT" <<'PY'
import os, re, sys

root = sys.argv[1]
channel = None
for line in open(os.path.join(root, "rust-toolchain.toml"), encoding="utf-8"):
    m = re.match(r'\s*channel\s*=\s*"([^"]+)"', line)
    if m:
        channel = m.group(1)
if not channel:
    print("rust-toolchain.toml has no channel", file=sys.stderr)
    sys.exit(2)

files = []
for base, _dirs, names in os.walk(os.path.join(root, ".github")):
    for n in names:
        if n.endswith((".yml", ".yaml")) and "dependabot" not in n:
            files.append(os.path.join(base, n))
if not files:
    print("no workflow files found", file=sys.stderr)
    sys.exit(2)

errors = []
SHA = re.compile(r"@[0-9a-f]{40}$")
KEY = re.compile(r"^(\s*)- (?:name|uses|run|id|if|env|with|shell|working-directory):")

for path in sorted(files):
    rel = os.path.relpath(path, root)
    lines = open(path, encoding="utf-8").read().split("\n")
    # Split into steps: a step starts at a list item whose first key is a
    # step key, at the indent of the previous step.
    blocks, cur, indent = [], [], None
    for i, line in enumerate(lines, 1):
        m = KEY.match(line)
        if m and (indent is None or len(m.group(1)) == indent):
            if cur:
                blocks.append(cur)
            cur, indent = [], len(m.group(1))
        cur.append((i, line))
    if cur:
        blocks.append(cur)
    for block in blocks:
        text = "\n".join(l for _, l in block)
        for i, line in block:
            code = line.split("#", 1)[0]
            m = re.match(r"\s*(?:- )?uses:\s*(\S+)", code)
            if m:
                ref = m.group(1).strip("\"'")
                if not (ref.startswith("./") or SHA.search(ref)):
                    errors.append(f"{rel}:{i}: not pinned by a full commit SHA: {ref}")
                if ref.startswith("actions/checkout@") and not re.search(
                        r"persist-credentials:\s*false\b", text):
                    errors.append(f"{rel}:{i}: actions/checkout without persist-credentials: false")
                if ref.startswith("arduino/setup-protoc@") and not re.search(
                        r'^\s*version:\s*"?\d', text, re.M):
                    errors.append(f"{rel}:{i}: setup-protoc without a fixed version")
            m = re.match(r'\s*toolchain:\s*"?([^"\s]+)"?', code)
            if m and m.group(1) != channel:
                errors.append(f"{rel}:{i}: toolchain {m.group(1)} differs from rust-toolchain.toml ({channel})")
            if re.search(r"\bswift test\b", code) and re.search(r"\|\|\s*(true|:)(\s|$)", text):
                errors.append(f"{rel}:{i}: swift test result is swallowed by || true")
            if re.search(r"\bswift test\b", code) and (
                    re.search(r"^\s*continue-on-error:\s*true\b", text, re.M)
                    or re.search(r"^\s*set \+e\b", text, re.M)):
                errors.append(f"{rel}:{i}: swift test step cannot fail the job (continue-on-error or set +e)")
            if re.search(r"\bswift test\b.*\|\s*tee\b", code) and "pipefail" not in text:
                errors.append(f"{rel}:{i}: swift test piped to tee without set -o pipefail")
            if re.search(r"\bcargo install\b", code) and not re.search(
                    r'--version\s+"?=\d+\.\d+\.\d+"?', code):
                errors.append(f"{rel}:{i}: cargo install without an exact --version =x.y.z")

relay = os.path.join(root, ".github", "workflows", "relay-build.yml")
if os.path.isfile(relay) and re.search(
        r"^\s*cancel-in-progress:\s*true\b", open(relay, encoding="utf-8").read(), re.M):
    errors.append(".github/workflows/relay-build.yml: cancel-in-progress must be false")

ci = os.path.join(root, ".github", "workflows", "ci.yml")
if os.path.isfile(ci) and not re.search(
        r"^\s*uses:\s*\./\.github/workflows/relay-build\.yml\s*$",
        open(ci, encoding="utf-8").read(), re.M):
    errors.append(".github/workflows/ci.yml: no job calls relay-build.yml (reproducibility check missing)")

if errors:
    print("\n".join(errors))
    sys.exit(1)
print(f"ok: {len(files)} workflow files, all actions pinned, toolchain {channel}")
PY
