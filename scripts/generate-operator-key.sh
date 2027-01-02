#!/usr/bin/env bash
# Generate one key pair of the operator's transparency-log signing keys.
#
# Usage:
#   scripts/generate-operator-key.sh --role primary|recovery [--pass-fd N] [DIR]
#
# A pair is an Ed25519 key and an SLH-DSA-SHA2-128s key; every log line is
# signed with both. The operator holds two pairs:
#
#   primary    day-to-day signer of build lines (scripts/sign-transparency-entry.sh)
#   recovery   signs only retire and revoke lines, and the builds that follow a
#              retire; it is the root of the chain when the primary pair is lost
#
# Files written into DIR (mode 0600 for private keys, 0644 for public ones):
#
#   primary                              recovery
#   operator-key.pem                     operator-key-recovery.pem
#   operator-key.pub.pem                 operator-key-recovery.pub.pem
#   operator-key-slh-dsa.pem             operator-key-recovery-slh-dsa.pem
#   operator-key-slh-dsa.pub.pem         operator-key-recovery-slh-dsa.pub.pem
#
# The private keys are encrypted with AES-256 from the moment they exist: the
# plaintext key never touches the disk. The passphrase is read twice from the
# terminal, or once from file descriptor N with --pass-fd N (for scripted
# runs; N must not be 1, 2 or 3). It never appears in an argument list or the environment. Both keys of
# one pair share the passphrase. OPERATOR_KEY_ENCRYPT=0 writes unencrypted
# keys instead; that is an explicit opt-out for throwaway keys only and prints
# a warning.
#
# Custody rules (these keys are the trust root of the whole log):
#   - Generate on a machine you control, offline if you can. The recovery pair
#     must never be on a networked machine, except during this generation.
#   - Store the recovery pair on a different medium than the primary pair,
#     and write its passphrase down separately from the medium.
#   - Never commit a private key and never copy one to a machine that runs
#     automatic sync, runners or other services. Only the *.pub.pem files are
#     published; the apps pin the raw keys printed below.
#   - To destroy a retired key, overwrite and remove it (`rm -P` on macOS,
#     `shred -u` on Linux) rather than a plain `rm`.
#
# The script refuses to write into a directory that is not empty, so an
# existing key can never be overwritten.
#
# Needs OpenSSL 3.5 or later (SLH-DSA).

set -euo pipefail
umask 077

usage() {
    echo "usage: ${0##*/} --role primary|recovery [--pass-fd N] [DIR]" >&2
    exit 2
}
die() {
    echo "error: $*" >&2
    exit 1
}

ROLE=""
PASS_FD=""
OUT_DIR=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --role) [[ $# -ge 2 ]] || usage; ROLE="$2"; shift 2 ;;
        --pass-fd) [[ $# -ge 2 ]] || usage; PASS_FD="$2"; shift 2 ;;
        -*) usage ;;
        *) [[ -z "$OUT_DIR" ]] || usage; OUT_DIR="$1"; shift ;;
    esac
done

case "$ROLE" in
    primary)
        ED_NAME="operator-key"
        SLH_NAME="operator-key-slh-dsa"
        DEFAULT_DIR="$(pwd)/operator-keys"
        ;;
    recovery)
        ED_NAME="operator-key-recovery"
        SLH_NAME="operator-key-recovery-slh-dsa"
        DEFAULT_DIR="$(pwd)/operator-keys-recovery"
        ;;
    *) usage ;;
esac
if [[ -n "$PASS_FD" && ! "$PASS_FD" =~ ^[0-9]+$ ]]; then
    usage
fi
# 1 and 2 are the output streams, 3 is used internally to hand the passphrase
# to OpenSSL.
case "$PASS_FD" in
    1|2|3) die "--pass-fd must not be 1, 2 or 3 (used by the script itself)" ;;
esac
OUT_DIR="${OUT_DIR:-$DEFAULT_DIR}"

ENCRYPT=1
case "${OPERATOR_KEY_ENCRYPT:-1}" in
    1) ;;
    0) ENCRYPT=0 ;;
    *) die "OPERATOR_KEY_ENCRYPT must be 1 (default) or 0" ;;
esac

command -v openssl >/dev/null 2>&1 || die "openssl not found"
if ! openssl list -signature-algorithms 2>/dev/null | grep -q 'SLH-DSA-SHA2-128s'; then
    die "this openssl ($(openssl version)) has no SLH-DSA; need OpenSSL 3.5 or later"
fi

if [[ -e "$OUT_DIR" && ! -d "$OUT_DIR" ]]; then
    die "$OUT_DIR exists and is not a directory"
fi
if [[ -d "$OUT_DIR" ]] && [[ -n "$(ls -A "$OUT_DIR" 2>/dev/null)" ]]; then
    echo "error: $OUT_DIR exists and is not empty. Refusing to overwrite an existing operator key." >&2
    echo "       Move/remove the directory before generating a fresh keypair." >&2
    exit 1
fi

# The passphrase is chosen before anything is written, so a mistyped
# confirmation leaves no files behind.
PASS=""
if [[ $ENCRYPT -eq 1 ]]; then
    if [[ -n "$PASS_FD" ]]; then
        IFS= read -r -u "$PASS_FD" PASS || [[ -n "$PASS" ]] || die "no passphrase on file descriptor $PASS_FD"
    else
        [[ -r /dev/tty ]] || die "no terminal for the passphrase prompt; use --pass-fd N"
        printf 'Passphrase for the %s keys: ' "$ROLE" >&2
        IFS= read -r -s PASS </dev/tty || die "no passphrase given"
        echo >&2
        printf 'Repeat the passphrase: ' >&2
        IFS= read -r -s PASS2 </dev/tty || die "no passphrase given"
        echo >&2
        [[ "$PASS" == "$PASS2" ]] || die "the passphrases differ"
        PASS2=""
    fi
    [[ ${#PASS} -ge 12 ]] || die "the passphrase must have at least 12 characters"
else
    echo "WARNING: OPERATOR_KEY_ENCRYPT=0, the private keys are written WITHOUT a passphrase." >&2
    echo "         Use this only for throwaway keys, never for the real operator keys." >&2
fi

mkdir -p "$OUT_DIR"
cd "$OUT_DIR"
OUT_DIR="$(pwd -P)"

# The directory was empty, so everything in it below was created by this run;
# a failure part-way must not leave a half-written pair behind.
FILES=("$ED_NAME.pem" "$ED_NAME.pub.pem" "$SLH_NAME.pem" "$SLH_NAME.pub.pem")
cleanup() {
    local rc=$?
    if [[ $rc -ne 0 ]]; then
        rm -f "${FILES[@]}"
        echo "error: key generation failed; no key files were kept." >&2
    fi
    PASS=""
}
trap cleanup EXIT

# `genpkey -aes256` writes an encrypted PKCS#8 straight away. The passphrase
# is handed to OpenSSL on descriptor 3 from a builtin printf, never through
# argv. Standard input is closed for OpenSSL: when it is a socket (IDEs and
# agent tools do that) OpenSSL tries the console for the passphrase and fails.
# Without encryption (explicit opt-out) there is no passphrase argument.
gen_key() {
    local algorithm="$1" out="$2"
    if [[ $ENCRYPT -eq 1 ]]; then
        openssl genpkey -algorithm "$algorithm" -aes256 -pass fd:3 -out "$out" 3< <(printf '%s\n' "$PASS") </dev/null
    else
        openssl genpkey -algorithm "$algorithm" -out "$out" </dev/null
    fi
    chmod 0600 "$out"
}
# Deriving the public key proves the passphrase decrypts what was written.
derive_pub() {
    local key="$1" out="$2"
    if [[ $ENCRYPT -eq 1 ]]; then
        openssl pkey -in "$key" -passin fd:3 -pubout -out "$out" 3< <(printf '%s\n' "$PASS") </dev/null
    else
        openssl pkey -in "$key" -pubout -out "$out" </dev/null
    fi
    chmod 0644 "$out"
}

gen_key ED25519 "$ED_NAME.pem"
derive_pub "$ED_NAME.pem" "$ED_NAME.pub.pem"
gen_key SLH-DSA-SHA2-128s "$SLH_NAME.pem"
derive_pub "$SLH_NAME.pem" "$SLH_NAME.pub.pem"

if [[ $ENCRYPT -eq 1 ]]; then
    for f in "$ED_NAME.pem" "$SLH_NAME.pem"; do
        grep -q 'BEGIN ENCRYPTED PRIVATE KEY' "$f" || die "$f was not written encrypted"
    done
fi

# Both public keys are 32 raw bytes inside a SubjectPublicKeyInfo; the apps
# pin the raw form, the anchor file pins the SHA-256 of the DER form.
raw_b64() { openssl pkey -pubin -in "$1" -outform DER | tail -c 32 | openssl base64 -A; }
raw_hex() { openssl pkey -pubin -in "$1" -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'; }
der_sha256() { openssl pkey -pubin -in "$1" -outform DER | openssl dgst -sha256 | awk '{print $NF}'; }

if [[ "$ROLE" == "recovery" ]]; then
    ANCHOR_PREFIX="REC_"
else
    ANCHOR_PREFIX=""
fi

echo
echo "==> Operator $ROLE keys generated in $OUT_DIR"
if [[ $ENCRYPT -eq 1 ]]; then
    echo "    private (AES-256 encrypted, mode 0600, NEVER commit):"
else
    echo "    private (UNENCRYPTED, mode 0600, NEVER commit):"
fi
echo "      $ED_NAME.pem"
echo "      $SLH_NAME.pem"
echo "    public (publish):"
echo "      $ED_NAME.pub.pem"
echo "      $SLH_NAME.pub.pem"
echo
echo "Ed25519 public key, raw 32 bytes, base64 (the form the apps pin): $(raw_b64 "$ED_NAME.pub.pem")"
echo "Ed25519 public key, raw 32 bytes, hex:                           $(raw_hex "$ED_NAME.pub.pem")"
echo "SLH-DSA-SHA2-128s public key, raw 32 bytes, base64:              $(raw_b64 "$SLH_NAME.pub.pem")"
echo "SLH-DSA-SHA2-128s public key, raw 32 bytes, hex:                 $(raw_hex "$SLH_NAME.pub.pem")"
echo
echo "Anchor pins (SHA-256 of the DER form, for the anchor file kept outside the repository):"
echo "  ${ANCHOR_PREFIX}ED_PUB_DER_SHA256=$(der_sha256 "$ED_NAME.pub.pem")"
echo "  ${ANCHOR_PREFIX}SLH_PUB_DER_SHA256=$(der_sha256 "$SLH_NAME.pub.pem")"
echo
if [[ "$ROLE" == "recovery" ]]; then
    echo "Recovery pair: move it to its own offline medium now, apart from the primary pair,"
    echo "and keep its passphrase apart from the medium. Do not use it on a networked machine."
else
    echo "Primary pair: keep it off machines that sync, run services or CI runners."
fi
