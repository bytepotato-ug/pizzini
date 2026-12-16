#!/usr/bin/env bash
# Self-test of scripts/release-gate.sh.
#
# Everything happens in a temporary directory: throwaway Ed25519 and
# SLH-DSA-SHA2-128s keys, a throwaway ten-line transparency log, a throwaway
# ssh signing key with its allowed_signers file, a throwaway anchor and a fresh
# git repository per case that holds copies of the scripts under test. The
# real keys, log, anchor and signing configuration are never touched.
#
# Cases: no tag, unsigned tag, lightweight tag, tag signed by a key that is not
# allowed, tag not on HEAD, two tags, dirty tree (tracked and untracked), wrong
# fingerprint, log cut back, revoked hash, unknown hash, other binary name,
# anchor inside the repository, anchor writable by others, anchor missing, app
# pins that differ, and the two happy paths.
#
# Usage: scripts/release-gate.test.sh
# Needs OpenSSL 3.5 or later, git and ssh-keygen. Runs under bash 3.2 and GNU bash.

set -euo pipefail
export LC_ALL=C

SRC="$(cd "$(dirname "$0")/.." && pwd)"
for tool in git ssh-keygen openssl realpath; do
    command -v "$tool" >/dev/null 2>&1 || { echo "error: $tool not found" >&2; exit 2; }
done

W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
export HOME="$W/home"
mkdir -p "$HOME"
# Nothing of the real configuration may leak in (signing, hooks, aliases).
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
unset PIZZINI_ANCHOR

pass=0
failed=0
ok() { pass=$((pass + 1)); }
note_fail() { echo "FAIL: $1" >&2; failed=$((failed + 1)); }

text_sha() { printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}'; }
fp() { openssl pkey -pubin -in "$1" -outform DER | openssl dgst -sha256 | awk '{print $NF}'; }
raw() { openssl pkey -pubin -in "$1" -outform DER | tail -c 32 | openssl base64 -A; }

# --- throwaway operator keys and log -----------------------------------------------
mkdir "$W/keys"
openssl genpkey -algorithm ED25519 -out "$W/keys/ed.pem" 2>/dev/null
openssl genpkey -algorithm SLH-DSA-SHA2-128s -out "$W/keys/slh.pem" 2>/dev/null
openssl pkey -in "$W/keys/ed.pem" -pubout -out "$W/keys/ed.pub.pem"
openssl pkey -in "$W/keys/slh.pem" -pubout -out "$W/keys/slh.pub.pem"

forge() { # <entry> <signed_at>
    printf '%s\n%s' "$1" "$2" > "$W/forge.msg"
    openssl pkeyutl -sign -rawin -inkey "$W/keys/ed.pem" -in "$W/forge.msg" -out "$W/forge.ed"
    openssl pkeyutl -sign -rawin -inkey "$W/keys/slh.pem" -in "$W/forge.msg" -out "$W/forge.slh" \
        -pkeyopt context-string:pizzini-transparency-log-v1
    printf '{"entry":%s,"signed_at":"%s","sig_b64":"%s","sig_slh_dsa_b64":"%s"}' \
        "$1" "$2" "$(openssl base64 -A -in "$W/forge.ed")" "$(openssl base64 -A -in "$W/forge.slh")"
}

printf 'relay binary that is in the log\n' > "$W/bin.good"
printf 'relay binary that was revoked\n' > "$W/bin.revoked"
printf 'relay binary nobody signed\n' > "$W/bin.unknown"
GOOD_SHA="$(openssl dgst -sha256 "$W/bin.good" | awk '{print $NF}')"
REVOKED_SHA="$(openssl dgst -sha256 "$W/bin.revoked" | awk '{print $NF}')"
: > "$W/log.ndjson"
for i in 1 2 3 4 5 6 7 8 9 10; do
    case "$i" in
        1) h="$GOOD_SHA" ;;
        2) h="$REVOKED_SHA" ;;
        *) h="$(text_sha "legacy-$i")" ;;
    esac
    forge "{\"binary_sha256\":\"$h\",\"binary_size\":$((1000 + i)),\"git_sha\":\"$(text_sha "g$i" | cut -c1-40)\"}" \
        "$(printf '2026-05-%02dT09:00:00Z' "$i")" >> "$W/log.ndjson"
    printf '\n' >> "$W/log.ndjson"
done
PREV="$(text_sha "$(tail -n 1 "$W/log.ndjson")")"
forge "{\"kind\":\"revoke\",\"prev\":\"$PREV\",\"reason\":\"test revocation\",\"revokes\":[\"$REVOKED_SHA\"],\"seq\":11,\"signer\":\"primary\"}" \
    "2026-05-11T09:00:00Z" >> "$W/log.ndjson"
printf '\n' >> "$W/log.ndjson"
HEAD_HASH="$(text_sha "$(tail -n 1 "$W/log.ndjson")")"

# --- throwaway ssh signing keys ----------------------------------------------------
ssh-keygen -q -t ed25519 -N '' -C test -f "$W/sign_ok"
ssh-keygen -q -t ed25519 -N '' -C test -f "$W/sign_other"
printf 'test@example.invalid namespaces="git" %s\n' "$(cut -d' ' -f1,2 "$W/sign_ok.pub")" > "$W/allowed_signers"
chmod 600 "$W/allowed_signers"

write_anchor() { # <file> [ed fingerprint] [head seq]
    {
        echo "ED_PUB_DER_SHA256=${2:-$(fp "$W/keys/ed.pub.pem")}"
        echo "SLH_PUB_DER_SHA256=$(fp "$W/keys/slh.pub.pem")"
        echo "ALLOWED_SIGNERS=$W/allowed_signers"
        echo "LOG_HEAD_SEQ=${3:-11}"
        echo "LOG_HEAD_LINE_SHA256=$HEAD_HASH"
    } > "$1"
    chmod 600 "$1"
}
write_anchor "$W/anchor.env"

# --- one fresh repository per case -------------------------------------------------
REPO=""
NREPO=0
G() { git -C "$REPO" "$@"; }
# newrepo [swift ed constant]: a committed checkout with the scripts and keys.
newrepo() {
    NREPO=$((NREPO + 1))
    REPO="$W/repo$NREPO"
    mkdir -p "$REPO/scripts" "$REPO/pizzini/pizzini"
    cp "$SRC/scripts/release-gate.sh" "$SRC/scripts/verify-transparency-log.sh" \
       "$SRC/scripts/check-operator-pins.sh" "$REPO/scripts/"
    cp "$W/keys/ed.pub.pem" "$REPO/operator-key.pub.pem"
    cp "$W/keys/slh.pub.pem" "$REPO/operator-key-slh-dsa.pub.pem"
    cp "$W/log.ndjson" "$REPO/transparency-log.ndjson"
    {
        echo "enum TransparencyLog {"
        echo "    nonisolated static let operatorVerifyKeyBase64: String = \"${1:-$(raw "$W/keys/ed.pub.pem")}\""
        echo "    nonisolated static let operatorPQVerifyKeyBase64: String = \"$(raw "$W/keys/slh.pub.pem")\""
        echo "}"
    } > "$REPO/pizzini/pizzini/TransparencyLog.swift"
    git init -q -b main "$REPO"
    G config user.email test@example.invalid
    G config user.name test
    G config commit.gpgsign false
    G add -A
    G commit -q -m "release candidate"
}
# tag_signed <name> [key]
tag_signed() {
    G -c gpg.format=ssh -c user.signingkey="${2:-$W/sign_ok}" tag -s -m "release" "$1"
}
# gate <args...>: sets RC, OUT and ERR.
gate() {
    set +e
    PIZZINI_ANCHOR="${ANCHOR_FILE:-$W/anchor.env}" "$REPO/scripts/release-gate.sh" "$@" > "$W/out.txt" 2> "$W/err.txt"
    RC=$?
    set -e
    OUT="$(cat "$W/out.txt")"
    ERR="$(cat "$W/err.txt")"
}
# refused <name> <exit> <pattern>
refused() {
    if [[ $RC -ne $2 ]]; then
        note_fail "$1: exit $RC, wanted $2: $ERR"
    elif ! grep -q -- "$3" <<< "$ERR"; then
        note_fail "$1: message lacks '$3': $ERR"
    else
        ok
    fi
}
passed() { # <name> <pattern in stdout>
    if [[ $RC -ne 0 ]]; then
        note_fail "$1: expected success, exit $RC: $ERR"
    elif ! grep -q -- "$2" <<< "$OUT"; then
        note_fail "$1: output lacks '$2': $OUT"
    else
        ok
    fi
}

# 1. all in order, relay
newrepo
tag_signed release-2026-12-16
gate relay "$W/bin.good"
passed "happy relay" "gate passed: tag release-2026-12-16"
gate relay "$W/bin.good" --name pizzini-relay
passed "happy relay, explicit name" "$GOOD_SHA"

# 2. all in order, app (v1.2.3 form)
newrepo
tag_signed v1.2.3
gate app
passed "happy app" "app pins agree"

# 3. no tag
newrepo
gate relay "$W/bin.good"
refused "no tag" 1 "no release tag"

# 4. an unrelated tag name does not count
newrepo
tag_signed nightly-1
gate relay "$W/bin.good"
refused "other tag name" 1 "no release tag"

# 5. unsigned annotated tag
newrepo
G tag -a -m unsigned release-1
gate relay "$W/bin.good"
refused "unsigned tag" 1 "no valid signature"

# 6. lightweight tag
newrepo
G tag release-1
gate relay "$W/bin.good"
refused "lightweight tag" 1 "lightweight"

# 7. signed by a key that is not allowed
newrepo
tag_signed release-1 "$W/sign_other"
gate relay "$W/bin.good"
refused "tag from an unlisted key" 1 "no valid signature"

# 8. tag not on HEAD
newrepo
tag_signed release-1
G commit -q --allow-empty -m "after the tag"
gate relay "$W/bin.good"
refused "tag not on HEAD" 1 "no release tag"

# 9. two tags
newrepo
tag_signed release-1
tag_signed v2.0
gate relay "$W/bin.good"
refused "two tags" 1 "more than one release tag"

# 10. a signed tag renamed to another ref
newrepo
tag_signed release-1
G update-ref refs/tags/release-copy "$(G rev-parse refs/tags/release-1)"
G tag -d release-1 >/dev/null
gate relay "$W/bin.good"
refused "renamed tag" 1 "renamed tag"

# 11. dirty tree: tracked file changed, then an untracked file
newrepo
tag_signed release-1
echo changed >> "$REPO/operator-key.pub.pem"
gate relay "$W/bin.good"
refused "dirty tree, tracked" 1 "not clean"
newrepo
tag_signed release-1
echo stray > "$REPO/stray.txt"
gate relay "$W/bin.good"
refused "dirty tree, untracked" 1 "not clean"

# 12. wrong fingerprint in the anchor
newrepo
tag_signed release-1
write_anchor "$W/anchor.bad" "$(text_sha nope)"
ANCHOR_FILE="$W/anchor.bad" gate relay "$W/bin.good"
refused "wrong fingerprint" 1 "fingerprint"

# 13. keys swapped in a tagged commit (the attack the gate is for)
newrepo
openssl genpkey -algorithm ED25519 -out "$W/keys/evil.pem" 2>/dev/null
openssl pkey -in "$W/keys/evil.pem" -pubout -out "$REPO/operator-key.pub.pem"
G commit -q -am "swap the key"
tag_signed release-1
gate relay "$W/bin.good"
refused "swapped key file" 1 "fingerprint"

# 14. log cut back behind the pinned head
newrepo
head -n 10 "$W/log.ndjson" > "$REPO/transparency-log.ndjson"
G commit -q -am "cut the log"
tag_signed release-1
gate relay "$W/bin.good"
refused "log cut back" 1 "pinned head"

# 15. revoked and unknown hashes, other binary name
newrepo
tag_signed release-1
gate relay "$W/bin.revoked"
refused "revoked hash" 4 "revoked"
gate relay "$W/bin.unknown"
refused "unknown hash" 5 "not an active"
gate relay "$W/bin.good" --name pizzini-review-contact
refused "hash of another binary name" 5 "pizzini-review-contact"

# 16. anchor problems
newrepo
tag_signed release-1
ANCHOR_FILE="$W/does-not-exist.env" gate relay "$W/bin.good"
refused "anchor missing" 1 "anchor file"
cp "$W/anchor.env" "$REPO/anchor.env"
G add -A
G commit -q -m "anchor inside"
tag_signed release-2
ANCHOR_FILE="$REPO/anchor.env" gate relay "$W/bin.good"
refused "anchor inside the repository" 1 "inside the repository"
cp "$W/anchor.env" "$W/anchor.open"
chmod 666 "$W/anchor.open"
ANCHOR_FILE="$W/anchor.open" gate relay "$W/bin.good"
refused "anchor writable by others" 1 "writable by group or others"
ln -s "$REPO/anchor.env" "$W/anchor.link"
ANCHOR_FILE="$W/anchor.link" gate relay "$W/bin.good"
refused "anchor reached through a link into the repository" 1 "inside the repository"

# 17. allowed signers writable by others
newrepo
tag_signed release-1
cp "$W/allowed_signers" "$W/allowed_signers.open"
chmod 666 "$W/allowed_signers.open"
sed "s|^ALLOWED_SIGNERS=.*|ALLOWED_SIGNERS=$W/allowed_signers.open|" "$W/anchor.env" > "$W/anchor.signers"
chmod 600 "$W/anchor.signers"
ANCHOR_FILE="$W/anchor.signers" gate relay "$W/bin.good"
refused "allowed signers writable by others" 1 "writable by group or others"

# 18. app mode: a constant that differs from the key file
newrepo "$(openssl base64 -A <<< "not the real key")"
tag_signed release-1
gate app
refused "app pin differs" 1 "do not match"

# 19. malformed calls
newrepo
gate
refused "no mode" 2 "usage"
gate relay
refused "relay without file" 2 "usage"
gate relay "$W/bin.good" --name other
refused "unknown name" 2 "usage"
gate relay "$W/does-not-exist"
refused "missing binary" 2 "cannot read"

if [[ $failed -gt 0 ]]; then
    echo "release-gate.test.sh: $failed of $((pass + failed)) checks failed" >&2
    exit 1
fi
echo "release-gate.test.sh: $pass checks ok"
