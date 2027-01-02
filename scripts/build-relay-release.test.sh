#!/usr/bin/env bash
# Self-test of scripts/build-relay-release.sh, scripts/relay-pins-read.sh and
# the shape of .github/workflows/relay-build.yml.
#
# No container is ever started: a fake `docker` first in PATH records every
# call and, for the offline build step, drops a stand-in binary into the
# mounted work directory. What is checked is what the script hands to docker
# and what it refuses before it gets there: malformed pins, a leading '-' in
# the image, options smuggled into the apt list, a pins file that tries to
# run code, a dirty tree, a foreign binary name; the two-container split (the
# network only in step A, no network, no capabilities and a read-only root
# file system in step B), sources from `git archive` only (a planted vendor/
# and .cargo/ never reach a container), the repository never mounted, the
# throwaway directory removed, and the new final line. The workflow is read
# as data: no input expression inside a run block, two build jobs and a
# compare job, the 40-hex and ancestor checks, no attestation step.
#
# Usage: scripts/build-relay-release.test.sh
# Runs under bash 3.2 and GNU bash. Needs git and python3 with PyYAML (the
# workflow part is reported as skipped when PyYAML is missing).

set -euo pipefail
export LC_ALL=C

SRC="$(cd "$(dirname "$0")/.." && pwd)"
for tool in git tar; do
    command -v "$tool" >/dev/null 2>&1 || { echo "error: $tool not found" >&2; exit 2; }
done

REAL_HOME="$HOME"
# Found before HOME is replaced: a user-site PyYAML lives under the real HOME.
PY=""
for p in python3 /usr/bin/python3; do
    if command -v "$p" >/dev/null 2>&1 && "$p" -c 'import yaml' 2>/dev/null; then PY="$p"; break; fi
done
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
export HOME="$W/home"
mkdir -p "$HOME" "$W/bin" "$W/tmp"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export TMPDIR="$W/tmp"
unset RELAY_BUILD_TMP

pass=0
failed=0
ok() { pass=$((pass + 1)); }
note_fail() { echo "FAIL: $1" >&2; failed=$((failed + 1)); }
expect() { # description, command...
    local d="$1"; shift
    if "$@"; then ok; else note_fail "$d"; fi
}

IMAGE='rust:1.95.0-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1'
APT='protobuf-compiler=3.21.12-3+deb12u1 pkg-config=1.8.1-1'
SNAP='20261201T000000Z'

# Fake docker. One line per call in $DOCKER_LOG: the call number, then the
# arguments separated by a unit separator so that spaces inside one argument
# stay visible. The offline step (--network none) creates the binary.
cat > "$W/bin/docker" <<'FAKE'
#!/usr/bin/env bash
sep=$'\037'
n=$(( $(wc -l < "$DOCKER_LOG") + 1 ))
line="$n"
for a in "$@"; do line="$line$sep$a"; done
printf '%s\n' "$line" >> "$DOCKER_LOG"
if [[ "${1:-}" == run ]]; then
    mount="" bin="" offline=0 prev=""
    for a in "$@"; do
        [[ "$prev" == -v ]] && mount="${a%%:*}"
        [[ "$a" == BUILD_BIN=* ]] && bin="${a#BUILD_BIN=}"
        [[ "$prev" == --network && "$a" == none ]] && offline=1
        prev="$a"
    done
    if [[ "$offline" -eq 0 ]]; then
        # Step A: record what the work directory holds at this moment.
        { ls -A "$mount"; } > "$DOCKER_LOG.stepA.ls"
    else
        mkdir -p "$mount/target/x86_64-unknown-linux-gnu/release"
        printf 'stand-in binary\n' > "$mount/target/x86_64-unknown-linux-gnu/release/$bin"
    fi
fi
exit 0
FAKE
chmod +x "$W/bin/docker"

new_repo() { # dir
    local d="$1"
    mkdir -p "$d/scripts" "$d/relay"
    cp "$SRC/scripts/build-relay-release.sh" "$SRC/scripts/relay-pins-read.sh" "$d/scripts/"
    printf 'fn main() {}\n' > "$d/relay/main.rs"
    printf '[workspace]\n' > "$d/Cargo.toml"
    printf 'target/\nvendor/\n.cargo/\n' > "$d/.gitignore"
    git -C "$d" init -q
    git -C "$d" add -A
    git -C "$d" -c user.name=t -c user.email=t@invalid commit -q -m init
    # Ignored state that an old build would have picked up.
    mkdir -p "$d/vendor/evil" "$d/.cargo"
    printf 'planted\n' > "$d/vendor/evil/lib.rs"
    printf 'planted\n' > "$d/.cargo/config.toml"
}

REPO="$W/repo"
new_repo "$REPO"

run_build() { # extra env assignments are given through the environment
    : > "$DOCKER_LOG"
    set +e
    ( cd "$REPO" && PATH="$W/bin:$PATH" RELAY_BUILD_TMP="$W/tmp" "$@" scripts/build-relay-release.sh ) > "$W/out" 2> "$W/err"
    RC=$?
    set -e
}
DOCKER_LOG="$W/docker.log"
export DOCKER_LOG
: > "$DOCKER_LOG"

US=$'\037'
has() { grep -qF -e "$2" <<< "$1"; }       # text, needle
run_good() { run_build env RELAY_BASE_IMAGE="$IMAGE" APT_PINS="$APT" DEBIAN_SNAPSHOT="$SNAP"; }
in_file() { grep -qF -e "$2" "$1"; }       # file, needle
not_in_file() { ! grep -qF -e "$2" "$1"; }
no_lines() { ! grep -q -e "$2" "$1"; }     # file, regex

# 1. Happy path.
run_good
expect "good pins: exit 0" test "$RC" -eq 0
expect "good pins: Next line" grep -q '^Next: scripts/sign-transparency-entry.sh build --binary .* --name pizzini-relay --git-sha ' "$W/out"
expect "good pins: no paste-in entry" not_in_file "$W/out" "Transparency-log entry to publish"
expect "good pins: no expected-digest talk" bash -c "! grep -qi expected '$W/out'"
expect "good pins: sha256 reported" grep -Eq '^    sha256    : [0-9a-f]{64}$' "$W/out"
expect "good pins: binary copied" test -f "$REPO/target/x86_64-unknown-linux-gnu/release/pizzini-relay"
expect "good pins: exactly two docker runs" test "$(grep -c "^[0-9]*${US}run${US}" "$DOCKER_LOG")" -eq 2
stepA="$(grep "^[0-9]*${US}run${US}" "$DOCKER_LOG" | sed -n 1p)"
stepB="$(grep "^[0-9]*${US}run${US}" "$DOCKER_LOG" | sed -n 2p)"
expect "step A has the network (no --network option)" bash -c "! grep -qF -e '--network' <<< \"\$1\"" _ "$stepA"
expect "step B has --network none" has "$stepB" "--network${US}none"
expect "step B drops all capabilities" has "$stepB" "--cap-drop${US}ALL"
expect "step B no-new-privileges" has "$stepB" "--security-opt${US}no-new-privileges"
expect "step B read-only root" has "$stepB" "--read-only"
expect "step B runs as the host user" has "$stepB" "--user${US}$(id -u):$(id -g)"
expect "step B uses the local image, not the base image" bash -c "! grep -qF -e '@sha256:' <<< \"\$1\"" _ "$stepB"
expect "repo is never mounted" not_in_file "$DOCKER_LOG" "$REPO:"
expect "mount is a throwaway dir" in_file "$DOCKER_LOG" "$W/tmp/pizzini-relay-build."
expect "step B RUSTFLAGS keeps the logged string" in_file "$DOCKER_LOG" "RUSTFLAGS=--remap-path-prefix=/work=/build --remap-path-prefix=/build-home=/build-home --remap-path-prefix=/work=/build --remap-path-prefix=/build-home=/build-home"
expect "planted vendor/ never reached step A" no_lines "$DOCKER_LOG.stepA.ls" '^vendor$'
expect "planted .cargo/ never reached step A" no_lines "$DOCKER_LOG.stepA.ls" '^[.]cargo$'
expect "tracked files reached step A" grep -q '^relay$' "$DOCKER_LOG.stepA.ls"
expect "throwaway dir removed" test -z "$(ls -A "$W/tmp")"
expect "stage image committed and removed" bash -c "grep -q 'commit' '$DOCKER_LOG' && grep -q 'rmi' '$DOCKER_LOG'"

# 2. Malformed pins are refused before docker is called.
refuse() { # description, VAR=value...
    local d="$1"; shift
    run_build env RELAY_BASE_IMAGE="$IMAGE" APT_PINS="$APT" DEBIAN_SNAPSHOT="$SNAP" "$@"
    expect "$d: refused" test "$RC" -eq 1
    expect "$d: docker untouched" test ! -s "$DOCKER_LOG"
}
DIGEST=6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1
refuse "image with leading dash" RELAY_BASE_IMAGE="-rust:1.95.0-bookworm@sha256:$DIGEST"
refuse "image with option and space" RELAY_BASE_IMAGE="--privileged x:1@sha256:$DIGEST"
refuse "image without digest" RELAY_BASE_IMAGE="rust:1.95.0-bookworm"
refuse "image with short digest" RELAY_BASE_IMAGE="rust:1.95.0@sha256:abc"
refuse "image digest suffix smuggled" RELAY_BASE_IMAGE="rust:1@sha256:${DIGEST}x"
refuse "apt option smuggled" APT_PINS="protobuf-compiler=3.21.12-3 -o APT::Update::Pre-Invoke::=id"
refuse "apt leading dash" APT_PINS="-oFoo=bar"
refuse "apt semicolon" APT_PINS="pkg-config=1.8.1-1;id"
refuse "apt substitution" APT_PINS="pkg-config=\$(id)"
refuse "apt missing version" APT_PINS="pkg-config"
refuse "apt empty" APT_PINS=""
refuse "apt double space" APT_PINS="a=1  b=2"
refuse "snapshot malformed" DEBIAN_SNAPSHOT="2026-12-01"
refuse "snapshot empty" DEBIAN_SNAPSHOT=""
run_build env RELAY_BASE_IMAGE="$IMAGE" APT_PINS="$APT" DEBIAN_SNAPSHOT="$SNAP" BUILD_BIN="pizzini-relay; id"
expect "foreign binary name refused with exit 2" test "$RC" -eq 2
expect "foreign binary name: docker untouched" test ! -s "$DOCKER_LOG"

# 3. A dirty tree is refused, then restored.
printf 'changed\n' >> "$REPO/relay/main.rs"
run_good
expect "dirty tree refused" test "$RC" -eq 1
expect "dirty tree: docker untouched" test ! -s "$DOCKER_LOG"
git -C "$REPO" checkout -q -- relay/main.rs

# 4. The pins reader treats the file as data.
PINS_LIB="$SRC/scripts/relay-pins-read.sh"
pins_file() { printf '%s\n' "$@" > "$W/pins.env"; }
reads() { ( # shellcheck source=scripts/relay-pins-read.sh
    source "$PINS_LIB"; relay_pins_read "$1" ) > /dev/null 2>&1; }
refuses() { ! reads "$1"; }
pins_file "# comment" "" "RELAY_BASE_IMAGE='$IMAGE'" "APT_PINS='$APT'" "DEBIAN_SNAPSHOT='$SNAP'"
expect "pins file: good file read" reads "$W/pins.env"
got="$( ( # shellcheck source=scripts/relay-pins-read.sh
    source "$PINS_LIB"; relay_pins_read "$W/pins.env"; echo "$RELAY_BASE_IMAGE|$APT_PINS|$DEBIAN_SNAPSHOT" ) )"
expect "pins file: values read" test "$got" = "$IMAGE|$APT|$SNAP"
expect "committed pins file passes" reads "$SRC/scripts/relay-build-pins.env"
rm -f "$W/pwned"
pins_file "RELAY_BASE_IMAGE='$IMAGE'" "APT_PINS='x=1'; touch $W/pwned" "DEBIAN_SNAPSHOT='$SNAP'"
expect "pins file: trailing command refused" refuses "$W/pins.env"
expect "pins file: trailing command not run" test ! -e "$W/pwned"
pins_file "RELAY_BASE_IMAGE='$IMAGE'" "APT_PINS='\$(touch $W/pwned)'" "DEBIAN_SNAPSHOT='$SNAP'"
expect "pins file: substitution refused" refuses "$W/pins.env"
expect "pins file: substitution not run" test ! -e "$W/pwned"
pins_file "RELAY_BASE_IMAGE='$IMAGE'" "APT_PINS='$APT'" "DEBIAN_SNAPSHOT='$SNAP'" "PATH='/tmp'"
expect "pins file: unknown name refused" refuses "$W/pins.env"
pins_file "RELAY_BASE_IMAGE='$IMAGE'" "APT_PINS='$APT'" "APT_PINS='$APT'" "DEBIAN_SNAPSHOT='$SNAP'"
expect "pins file: duplicate refused" refuses "$W/pins.env"
pins_file "RELAY_BASE_IMAGE='$IMAGE'" "APT_PINS='$APT'"
expect "pins file: missing name refused" refuses "$W/pins.env"
pins_file "RELAY_BASE_IMAGE=$IMAGE" "APT_PINS='$APT'" "DEBIAN_SNAPSHOT='$SNAP'"
expect "pins file: unquoted value refused" refuses "$W/pins.env"
pins_file "RELAY_BASE_IMAGE='-x:1@sha256:$DIGEST'" "APT_PINS='$APT'" "DEBIAN_SNAPSHOT='$SNAP'"
expect "pins file: leading dash refused" refuses "$W/pins.env"

# 5. The workflow, read as data.
if [[ -z "$PY" ]]; then
    echo "skipped: workflow checks need python3 with PyYAML"
else
    if HOME="$REAL_HOME" "$PY" - "$SRC/.github/workflows/relay-build.yml" <<'PYEOF'
import re, sys, yaml
text = open(sys.argv[1]).read()
wf = yaml.safe_load(text)
jobs = wf["jobs"]
errors = []
if sorted(jobs) != ["build-a", "build-b", "compare"]:
    errors.append("jobs are not build-a, build-b, compare: %s" % sorted(jobs))
if set(jobs.get("compare", {}).get("needs", [])) != {"build-a", "build-b"}:
    errors.append("compare does not need both builds")
for name, job in jobs.items():
    for step in job.get("steps", []):
        run = step.get("run", "")
        if "${{" in run:
            errors.append("%s: expression inside a run block: %s" % (name, step.get("name")))
        if "FETCH_HEAD" in run or "pins.env\"" in run and "show" in run:
            errors.append("%s: pins taken from another branch" % name)
for name in ("build-a", "build-b"):
    steps = jobs[name]["steps"]
    first = steps[0].get("run", "")
    if "^[0-9a-f]{40}$" not in first:
        errors.append("%s: first step does not check the 40-hex ref" % name)
    if "uses" in steps[0]:
        errors.append("%s: checkout comes before the ref check" % name)
    co = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
    if len(co) != 1 or co[0].get("with", {}).get("fetch-depth") != 0:
        errors.append("%s: checkout without fetch-depth 0" % name)
    blob = "\n".join(s.get("run", "") for s in steps)
    if "merge-base --is-ancestor" not in blob:
        errors.append("%s: no ancestor check" % name)
    if "relay_pins_read" not in blob or re.search(r"(^|\s)(\.|source)\s+\S*relay-build-pins\.env", blob):
        errors.append("%s: pins not read as data" % name)
if "attest-build-provenance" in text:
    errors.append("attestation step present")
if "timeout-minutes: 60" not in text:
    errors.append("timeout-minutes 60 missing")
for e in errors:
    print("workflow: " + e, file=sys.stderr)
sys.exit(1 if errors else 0)
PYEOF
    then ok; else note_fail "workflow shape"; fi
fi

echo "build-relay-release.test.sh: $pass ok, $failed failed"
[[ "$failed" -eq 0 ]]
