#!/usr/bin/env bash
# Check that the operator keys pinned in the apps are the keys in the PEM files.
#
# Usage:
#   scripts/check-operator-pins.sh
#
# The four operator public keys (primary and recovery, Ed25519 and SLH-DSA)
# exist three times: as PEM files in the repository root, as base64 constants
# in pizzini/pizzini/TransparencyLog.swift and as constants in
# android/app/src/main/kotlin/**/trust/TrustAnchors.kt. A constant that drifts
# from its PEM file would go unnoticed until the first signed line that needs
# it, so this script recomputes the raw 32 bytes from every PEM file
# (the last 32 bytes of the DER form) and compares them with each constant.
#
# Swift constants are looked up by name (operatorVerifyKeyBase64,
# operatorPQVerifyKeyBase64, operatorRecoveryVerifyKeyBase64,
# operatorRecoveryPQVerifyKeyBase64). Kotlin constants are classified by their
# name: a name containing "recovery" is a recovery key, one containing "pq" or
# "slh" is the SLH-DSA key, every other one is the Ed25519 key. A constant
# of a class whose value differs from the PEM file fails, and so does a class
# with no constant at all.
#
# Parts that do not exist yet are skipped with a clear line: recovery keys
# until their PEM files are in the repository, Android until TrustAnchors.kt
# exists. A constant without its PEM file fails.
#
# PIZZINI_ANCHOR (a file outside the repository, only on the operator's Mac)
# additionally compares the SHA-256 of every DER key with the anchor's
# ED_PUB_DER_SHA256, SLH_PUB_DER_SHA256, REC_ED_PUB_DER_SHA256 and
# REC_SLH_PUB_DER_SHA256 lines. Without it the check guards against drift and
# slips, not against someone who changes constants and PEM files together.
#
# Exit: 0 all pins agree, 1 a pin differs or is missing, 2 tool or file
# problem, 3 the anchor disagrees.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SWIFT="$ROOT/pizzini/pizzini/TransparencyLog.swift"

fails=0
bad() {
    echo "FAILED: $*" >&2
    fails=$((fails + 1))
}
tool_fail() {
    echo "error: $*" >&2
    exit 2
}

command -v openssl >/dev/null 2>&1 || tool_fail "openssl not found"
openssl list -signature-algorithms 2>/dev/null | grep -q 'SLH-DSA-SHA2-128s' \
    || tool_fail "this openssl ($(openssl version)) has no SLH-DSA; need OpenSSL 3.5 or later"
[[ -f "$SWIFT" ]] || tool_fail "missing $SWIFT"

# raw_key <pem> <expected DER length>: base64 of the last 32 bytes, or nothing.
raw_key() {
    local len
    len="$(openssl pkey -pubin -in "$1" -outform DER 2>/dev/null | wc -c | tr -d ' ')"
    [[ "$len" == "$2" ]] || return 1
    openssl pkey -pubin -in "$1" -outform DER 2>/dev/null | tail -c 32 | openssl base64 -A
}
der_sha256() {
    openssl pkey -pubin -in "$1" -outform DER 2>/dev/null | openssl dgst -sha256 | awk '{print $NF}'
}

# swift_const <name>: the string value of a static let, ignoring comment lines.
swift_const() {
    grep -E "^[[:space:]]*(nonisolated )?static let $1[[:space:]]*:[[:space:]]*String[[:space:]]*=" "$SWIFT" \
        | sed -n 's/^[^"]*"\([^"]*\)".*$/\1/p' | head -n 1 || true
}

# The Kotlin file, if any. More than one is ambiguous.
KT_FILES="$(find "$ROOT/android" -name TrustAnchors.kt -path '*/trust/*' -not -path '*/build/*' 2>/dev/null | sort || true)"
KT=""
if [[ -n "$KT_FILES" ]]; then
    if [[ "$(printf '%s\n' "$KT_FILES" | wc -l | tr -d ' ')" != "1" ]]; then
        tool_fail "more than one TrustAnchors.kt found"
    fi
    KT="$KT_FILES"
fi

# kotlin_class <class> prints "name=value" for every 32 byte key constant of a
# class (ed, pq, recovery-ed, recovery-pq); "unknown" never matches a class.
kotlin_consts() {
    local line name value lower class
    while IFS= read -r line; do
        # Only a line that starts with // is a comment: base64 may contain //.
        [[ "$line" =~ ^[[:space:]]*// ]] && continue
        name="$(printf '%s\n' "$line" | sed -n 's/^.*val[[:space:]][[:space:]]*\([A-Za-z0-9_]*\).*=.*$/\1/p')"
        value="$(printf '%s\n' "$line" | sed -n 's/^[^"]*"\([A-Za-z0-9+\/]\{43\}=\)".*$/\1/p')"
        [[ -n "$name" && -n "$value" ]] || continue
        lower="$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]')"
        case "$lower" in
            *recovery*pq*|*recovery*slh*) class="recovery-pq" ;;
            *recovery*) class="recovery-ed" ;;
            *pq*|*slh*) class="pq" ;;
            *) class="ed" ;;
        esac
        printf '%s %s %s\n' "$class" "$name" "$value"
    done < "$KT"
}
KT_CONSTS=""
if [[ -n "$KT" ]]; then
    KT_CONSTS="$(kotlin_consts)"
fi

# Optional anchor.
A_ED="" A_SLH="" A_REC_ED="" A_REC_SLH=""
if [[ -n "${PIZZINI_ANCHOR:-}" ]]; then
    [[ -f "$PIZZINI_ANCHOR" && -r "$PIZZINI_ANCHOR" ]] || tool_fail "cannot read the anchor file"
    anchor_dir="$(cd "$(dirname "$PIZZINI_ANCHOR")" && pwd -P)"
    root_phys="$(cd "$ROOT" && pwd -P)"
    case "$anchor_dir/" in
        "$root_phys"/*) tool_fail "the anchor lies inside the repository" ;;
    esac
    while IFS= read -r aline || [[ -n "$aline" ]]; do
        case "$aline" in
            ED_PUB_DER_SHA256=*) A_ED="${aline#*=}" ;;
            SLH_PUB_DER_SHA256=*) A_SLH="${aline#*=}" ;;
            REC_ED_PUB_DER_SHA256=*) A_REC_ED="${aline#*=}" ;;
            REC_SLH_PUB_DER_SHA256=*) A_REC_SLH="${aline#*=}" ;;
        esac
    done < "$PIZZINI_ANCHOR"
fi
anchor_fails=0

# check_key <label> <pem> <DER length> <swift constant> <kotlin class> <anchor pin> <required 0|1>
check_key() {
    local label="$1" pem="$2" dlen="$3" sname="$4" kclass="$5" apin="$6" required="$7"
    local raw sval kline kname kval found

    if [[ ! -f "$pem" ]]; then
        if [[ $required -eq 1 ]]; then
            bad "$label: the PEM file ${pem#"$ROOT"/} is missing"
            return
        fi
        echo "not present: $label (no PEM file), pin check skipped"
        sval="$(swift_const "$sname")"
        if [[ -n "$sval" ]]; then
            bad "$label: Swift constant $sname is set but there is no PEM file"
        fi
        if [[ -n "$KT_CONSTS" ]] && printf '%s\n' "$KT_CONSTS" | grep -q "^$kclass "; then
            bad "$label: a Kotlin constant is set but there is no PEM file"
        fi
        if [[ -n "$apin" ]]; then
            bad "$label: the anchor pins a key but there is no PEM file"
            anchor_fails=$((anchor_fails + 1))
        fi
        return
    fi

    if ! raw="$(raw_key "$pem" "$dlen")" || [[ -z "$raw" ]]; then
        bad "$label: ${pem#"$ROOT"/} is not a public key of the expected form"
        return
    fi

    sval="$(swift_const "$sname")"
    if [[ -z "$sval" ]]; then
        bad "$label: Swift constant $sname not found"
    elif [[ "$sval" != "$raw" ]]; then
        bad "$label: Swift constant $sname differs from ${pem#"$ROOT"/}"
    else
        echo "ok: $label: Swift $sname matches ${pem#"$ROOT"/}"
    fi

    if [[ -z "$KT" ]]; then
        echo "not present: TrustAnchors.kt, Android pin for $label skipped"
    else
        found=0
        while IFS=' ' read -r kline kname kval; do
            [[ "$kline" == "$kclass" ]] || continue
            found=1
            if [[ "$kval" != "$raw" ]]; then
                bad "$label: Kotlin constant $kname differs from ${pem#"$ROOT"/}"
            else
                echo "ok: $label: Kotlin $kname matches ${pem#"$ROOT"/}"
            fi
        done <<< "$KT_CONSTS"
        if [[ $found -eq 0 ]]; then
            bad "$label: no Kotlin constant of this class in TrustAnchors.kt"
        fi
    fi

    if [[ -n "${PIZZINI_ANCHOR:-}" ]]; then
        if [[ -z "$apin" ]]; then
            if [[ $required -eq 1 ]]; then
                bad "$label: the anchor has no pin for it"
                anchor_fails=$((anchor_fails + 1))
            else
                bad "$label: the key file exists but the anchor does not pin it"
                anchor_fails=$((anchor_fails + 1))
            fi
        elif [[ "$(der_sha256 "$pem")" != "$apin" ]]; then
            bad "$label: ${pem#"$ROOT"/} differs from the anchor"
            anchor_fails=$((anchor_fails + 1))
        else
            echo "ok: $label: matches the anchor"
        fi
    fi
}

check_key "primary Ed25519 key" "$ROOT/operator-key.pub.pem" 44 \
    operatorVerifyKeyBase64 ed "$A_ED" 1
check_key "primary SLH-DSA key" "$ROOT/operator-key-slh-dsa.pub.pem" 50 \
    operatorPQVerifyKeyBase64 pq "$A_SLH" 1
check_key "recovery Ed25519 key" "$ROOT/operator-key-recovery.pub.pem" 44 \
    operatorRecoveryVerifyKeyBase64 recovery-ed "$A_REC_ED" 0
check_key "recovery SLH-DSA key" "$ROOT/operator-key-recovery-slh-dsa.pub.pem" 50 \
    operatorRecoveryPQVerifyKeyBase64 recovery-pq "$A_REC_SLH" 0

if [[ $fails -gt 0 ]]; then
    echo "operator pins: $fails problem(s)" >&2
    if [[ $anchor_fails -gt 0 && $anchor_fails -eq $fails ]]; then
        exit 3
    fi
    exit 1
fi
echo "operator pins: consistent"
