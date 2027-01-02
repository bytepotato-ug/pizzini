#!/usr/bin/env bash
# Self-test of check-operator-pins.sh on a throwaway copy of the files it
# reads: the real keys and constants must agree, and every deliberate drift
# (changed constant, swapped PEM, missing constant, stray constant, wrong
# anchor) must fail with the right exit code. Needs OpenSSL 3.5 or later.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/scripts/check-operator-pins.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

passed=0
failed=0
ok() {
    passed=$((passed + 1))
}
nok() {
    failed=$((failed + 1))
    echo "FAIL: $1" >&2
}

# Fresh copy of the inputs under $WORK/t with the script at t/scripts.
fresh() {
    rm -rf "$WORK/t"
    mkdir -p "$WORK/t/scripts" "$WORK/t/pizzini/pizzini"
    cp "$SCRIPT" "$WORK/t/scripts/"
    cp "$ROOT/operator-key.pub.pem" "$ROOT/operator-key-slh-dsa.pub.pem" "$WORK/t/"
    cp "$ROOT/pizzini/pizzini/TransparencyLog.swift" "$WORK/t/pizzini/pizzini/"
}
# run_case <name> <expected exit> [text the output must contain]
run_case() {
    local name="$1" want="$2" needle="${3:-}" got=0 out
    out="$("$WORK/t/scripts/check-operator-pins.sh" 2>&1)" || got=$?
    if [[ "$got" != "$want" ]]; then
        nok "$name: exit $got, wanted $want"
        printf '%s\n' "$out" >&2
    elif [[ -n "$needle" && "$out" != *"$needle"* ]]; then
        nok "$name: output lacks '$needle'"
        printf '%s\n' "$out" >&2
    else
        ok
    fi
}
raw() {
    openssl pkey -pubin -in "$1" -outform DER | tail -c 32 | openssl base64 -A
}
swap_swift() {
    # swap_swift <constant name> <new value>
    local f="$WORK/t/pizzini/pizzini/TransparencyLog.swift"
    sed "s|\(static let $1: String = \)\"[^\"]*\"|\1\"$2\"|" "$f" > "$f.new.$$"
    mv "$f.new.$$" "$f"
}
add_swift_const() {
    local f="$WORK/t/pizzini/pizzini/TransparencyLog.swift"
    printf '    nonisolated static let %s: String = "%s"\n' "$1" "$2" >> "$f"
}
make_recovery() {
    openssl genpkey -algorithm ED25519 -out "$WORK/rec-ed.pem" 2>/dev/null
    openssl pkey -in "$WORK/rec-ed.pem" -pubout -out "$WORK/t/operator-key-recovery.pub.pem"
    openssl genpkey -algorithm SLH-DSA-SHA2-128s -out "$WORK/rec-slh.pem" 2>/dev/null
    openssl pkey -in "$WORK/rec-slh.pem" -pubout -out "$WORK/t/operator-key-recovery-slh-dsa.pub.pem"
    REC_ED_RAW="$(raw "$WORK/t/operator-key-recovery.pub.pem")"
    REC_SLH_RAW="$(raw "$WORK/t/operator-key-recovery-slh-dsa.pub.pem")"
}
write_kotlin() {
    # write_kotlin <ed> <slh> [recovery ed] [recovery slh]
    mkdir -p "$WORK/t/android/app/src/main/kotlin/app/pizzini/android/trust"
    {
        echo "package app.pizzini.android.trust"
        echo "object TrustAnchors {"
        echo "    // const val OPERATOR_ED25519_B64 = \"$(printf 'A%.0s' {1..43})=\""
        echo "    const val OPERATOR_ED25519_B64 = \"$1\""
        echo "    const val OPERATOR_SLH_DSA_B64 = \"$2\""
        if [[ -n "${3:-}" ]]; then
            echo "    const val RECOVERY_ED25519_B64 = \"$3\""
            echo "    const val RECOVERY_SLH_DSA_B64 = \"$4\""
        fi
        echo "}"
    } > "$WORK/t/android/app/src/main/kotlin/app/pizzini/android/trust/TrustAnchors.kt"
}
anchor_file() {
    # anchor_file <ed der sha> <slh der sha> -> $WORK/anchor
    {
        echo "ED_PUB_DER_SHA256=$1"
        echo "SLH_PUB_DER_SHA256=$2"
        echo "LOG_HEAD_SEQ=9"
    } > "$WORK/anchor"
}
der_sha() {
    openssl pkey -pubin -in "$1" -outform DER | openssl dgst -sha256 | awk '{print $NF}'
}

ED_RAW="$(raw "$ROOT/operator-key.pub.pem")"
SLH_RAW="$(raw "$ROOT/operator-key-slh-dsa.pub.pem")"
OTHER_ED="$(openssl genpkey -algorithm ED25519 2>/dev/null | openssl pkey -pubout -outform DER | tail -c 32 | openssl base64 -A)"

# 1. The repository as it is.
fresh
run_case "repository state" 0 "operator pins: consistent"

# 2. Drift of one Swift constant, both primary keys.
fresh
swap_swift operatorVerifyKeyBase64 "$OTHER_ED"
run_case "Ed25519 Swift constant drifts" 1 "operatorVerifyKeyBase64 differs"
fresh
swap_swift operatorPQVerifyKeyBase64 "$OTHER_ED"
run_case "SLH-DSA Swift constant drifts" 1 "operatorPQVerifyKeyBase64 differs"

# 3. PEM swapped while the constants stay.
fresh
openssl genpkey -algorithm ED25519 2>/dev/null | openssl pkey -pubout -out "$WORK/t/operator-key.pub.pem"
run_case "Ed25519 PEM swapped" 1 "differs from operator-key.pub.pem"
fresh
openssl genpkey -algorithm SLH-DSA-SHA2-128s 2>/dev/null | openssl pkey -pubout -out "$WORK/t/operator-key-slh-dsa.pub.pem"
run_case "SLH-DSA PEM swapped" 1 "differs from operator-key-slh-dsa.pub.pem"

# 4. Garbage PEM, wrong key type in the PEM, missing PEM, missing constant.
fresh
echo "not a key" > "$WORK/t/operator-key.pub.pem"
run_case "PEM is garbage" 1 "not a public key of the expected form"
fresh
cp "$ROOT/operator-key.pub.pem" "$WORK/t/operator-key-slh-dsa.pub.pem"
run_case "Ed25519 key in the SLH-DSA file" 1 "expected form"
fresh
rm "$WORK/t/operator-key.pub.pem"
run_case "primary PEM missing" 1 "is missing"
fresh
grep -v "static let operatorPQVerifyKeyBase64" "$WORK/t/pizzini/pizzini/TransparencyLog.swift" > "$WORK/swift.new"
mv "$WORK/swift.new" "$WORK/t/pizzini/pizzini/TransparencyLog.swift"
run_case "Swift constant missing" 1 "not found"

# 5. A constant inside a comment does not count.
fresh
f="$WORK/t/pizzini/pizzini/TransparencyLog.swift"
{
    echo "// static let operatorVerifyKeyBase64: String = \"$OTHER_ED\""
    sed "s|\(static let operatorVerifyKeyBase64: String = \)\"[^\"]*\"|\1\"$OTHER_ED\"|" "$f"
} > "$f.new.$$"
mv "$f.new.$$" "$f"
run_case "comment line does not hide a drifted constant" 1 "differs"

# 6. Recovery pair: skipped without PEM files, checked with them.
fresh
run_case "recovery skipped without PEM files" 0 "not present: recovery Ed25519 key"
fresh
add_swift_const operatorRecoveryVerifyKeyBase64 "$OTHER_ED"
run_case "recovery constant without PEM file" 1 "there is no PEM file"
fresh
make_recovery
run_case "recovery PEM without Swift constants" 1 "not found"
fresh
make_recovery
add_swift_const operatorRecoveryVerifyKeyBase64 "$REC_ED_RAW"
add_swift_const operatorRecoveryPQVerifyKeyBase64 "$REC_SLH_RAW"
run_case "recovery pair agrees" 0 "recovery SLH-DSA key: Swift operatorRecoveryPQVerifyKeyBase64 matches"
fresh
make_recovery
add_swift_const operatorRecoveryVerifyKeyBase64 "$REC_ED_RAW"
add_swift_const operatorRecoveryPQVerifyKeyBase64 "$OTHER_ED"
run_case "recovery SLH-DSA constant drifts" 1 "operatorRecoveryPQVerifyKeyBase64 differs"

# 7. Android file: skipped when absent, compared when present.
fresh
write_kotlin "$ED_RAW" "$SLH_RAW"
run_case "Kotlin constants agree" 0 "Kotlin OPERATOR_ED25519_B64 matches"
fresh
write_kotlin "$OTHER_ED" "$SLH_RAW"
run_case "Kotlin Ed25519 constant drifts" 1 "Kotlin constant OPERATOR_ED25519_B64 differs"
fresh
write_kotlin "$ED_RAW" "$OTHER_ED"
run_case "Kotlin SLH-DSA constant drifts" 1 "Kotlin constant OPERATOR_SLH_DSA_B64 differs"
fresh
mkdir -p "$WORK/t/android/app/src/main/kotlin/app/pizzini/android/trust"
printf 'object TrustAnchors {\n    const val ONLY_ED = "%s"\n}\n' "$ED_RAW" \
    > "$WORK/t/android/app/src/main/kotlin/app/pizzini/android/trust/TrustAnchors.kt"
run_case "Kotlin lacks the SLH-DSA constant" 1 "no Kotlin constant of this class"
fresh
make_recovery
add_swift_const operatorRecoveryVerifyKeyBase64 "$REC_ED_RAW"
add_swift_const operatorRecoveryPQVerifyKeyBase64 "$REC_SLH_RAW"
write_kotlin "$ED_RAW" "$SLH_RAW" "$REC_ED_RAW" "$REC_SLH_RAW"
run_case "Kotlin with recovery pair agrees" 0 "Kotlin RECOVERY_SLH_DSA_B64 matches"

# A key whose base64 contains "//" is a constant, not a comment.
fresh
make_recovery
{
    printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'
    printf '\xff%.0s' {1..32}
} | openssl pkey -pubin -inform DER -pubout -out "$WORK/t/operator-key-recovery.pub.pem"
REC_ED_RAW="$(raw "$WORK/t/operator-key-recovery.pub.pem")"
[[ "$REC_ED_RAW" == *//* ]] || nok "the key for the slash case has no slashes"
add_swift_const operatorRecoveryVerifyKeyBase64 "$REC_ED_RAW"
add_swift_const operatorRecoveryPQVerifyKeyBase64 "$REC_SLH_RAW"
write_kotlin "$ED_RAW" "$SLH_RAW" "$REC_ED_RAW" "$REC_SLH_RAW"
run_case "Kotlin key with // in its base64 agrees" 0 "Kotlin RECOVERY_ED25519_B64 matches"
fresh
make_recovery
add_swift_const operatorRecoveryVerifyKeyBase64 "$REC_ED_RAW"
add_swift_const operatorRecoveryPQVerifyKeyBase64 "$REC_SLH_RAW"
write_kotlin "$ED_RAW" "$SLH_RAW" "$OTHER_ED" "$REC_SLH_RAW"
run_case "Kotlin recovery constant drifts" 1 "Kotlin constant RECOVERY_ED25519_B64 differs"
fresh
write_kotlin "$ED_RAW" "$SLH_RAW" "$REC_ED_RAW" "$REC_SLH_RAW"
run_case "Kotlin recovery constant without PEM file" 1 "there is no PEM file"

# 8. Anchor: matches, differs, lies inside the tree.
fresh
anchor_file "$(der_sha "$ROOT/operator-key.pub.pem")" "$(der_sha "$ROOT/operator-key-slh-dsa.pub.pem")"
got=0
out="$(PIZZINI_ANCHOR="$WORK/anchor" "$WORK/t/scripts/check-operator-pins.sh" 2>&1)" || got=$?
if [[ $got -eq 0 && "$out" == *"ok: primary Ed25519 key: matches the anchor"* ]]; then ok; else nok "anchor agrees (exit $got)"; fi
anchor_file "$(printf 'a%.0s' {1..64})" "$(der_sha "$ROOT/operator-key-slh-dsa.pub.pem")"
got=0
out="$(PIZZINI_ANCHOR="$WORK/anchor" "$WORK/t/scripts/check-operator-pins.sh" 2>&1)" || got=$?
if [[ $got -eq 3 && "$out" == *"differs from the anchor"* ]]; then ok; else nok "anchor differs (exit $got)"; fi
anchor_file "$(der_sha "$ROOT/operator-key.pub.pem")" "$(der_sha "$ROOT/operator-key-slh-dsa.pub.pem")"
cp "$WORK/anchor" "$WORK/t/anchor-inside"
got=0
PIZZINI_ANCHOR="$WORK/t/anchor-inside" "$WORK/t/scripts/check-operator-pins.sh" >/dev/null 2>&1 || got=$?
if [[ $got -eq 2 ]]; then ok; else nok "anchor inside the tree (exit $got)"; fi
# A constant drift next to a matching anchor is still exit 1.
swap_swift operatorVerifyKeyBase64 "$OTHER_ED"
got=0
PIZZINI_ANCHOR="$WORK/anchor" "$WORK/t/scripts/check-operator-pins.sh" >/dev/null 2>&1 || got=$?
if [[ $got -eq 1 ]]; then ok; else nok "drift with matching anchor (exit $got)"; fi

if [[ $failed -gt 0 ]]; then
    echo "check-operator-pins test: $failed failed, $passed passed" >&2
    exit 1
fi
echo "ok: check-operator-pins test, $passed checks"
