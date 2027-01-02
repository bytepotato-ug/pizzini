#!/usr/bin/env bash
# Self-test of scripts/generate-operator-key.sh.
#
# Everything happens in a temporary directory with throwaway keys and a
# throwaway passphrase handed over on a file descriptor. No real operator key
# is created or read.
#
# Cases: both roles with their file names and modes, private keys encrypted
# from the start (right passphrase opens them, a wrong one does not), the
# printed raw keys and anchor pins match the public files, the passphrase never
# appears in any OpenSSL argument list or in the output, the generated pairs
# sign and verify, refusal of a non-empty directory, of a missing or unknown
# role, of the old positional interface, of a short or empty passphrase, the
# explicit plaintext opt-out with its warning, and clean-up after a failure
# half-way.
#
# Usage: [GEN_SHELL=/bin/bash] scripts/generate-operator-key.test.sh
# Needs OpenSSL 3.5 or later. Runs under bash 3.2 and GNU bash.

set -euo pipefail
export LC_ALL=C
# OpenSSL tries the console for passphrases when standard input is a socket
# (IDEs, agent tools); the cases below that need that setting create it
# themselves.
exec </dev/null

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GEN="$ROOT/scripts/generate-operator-key.sh"
# The shell that runs the script under test; GEN_SHELL=/bin/bash checks bash 3.2.
GEN_SHELL="${GEN_SHELL:-bash}"

command -v openssl >/dev/null 2>&1 || { echo "error: openssl not found" >&2; exit 2; }
REAL_OPENSSL="$(command -v openssl)"
openssl list -signature-algorithms 2>/dev/null | grep -q 'SLH-DSA-SHA2-128s' \
    || { echo "error: this openssl has no SLH-DSA" >&2; exit 2; }

W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT

PASS="throwaway-test-passphrase-1"
FAILS=0
fail() { echo "FAIL: $*" >&2; FAILS=$((FAILS + 1)); }
ok() { echo "ok: $*"; }

# An openssl wrapper that records every argument list and can be told to fail
# the SLH-DSA key generation.
mkdir -p "$W/bin"
cat >"$W/bin/openssl" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"$W/argv.log"
if [[ -n "\${FAIL_SLH:-}" && "\$1" == "genpkey" && "\$*" == *SLH-DSA* ]]; then
    exit 1
fi
exec "$REAL_OPENSSL" "\$@"
EOF
chmod +x "$W/bin/openssl"

# run_gen <outfile> <passphrase> <args...>: passphrase on descriptor 4
run_gen() {
    local out="$1" pass="$2"
    shift 2
    set +e
    PATH="$W/bin:$PATH" "$GEN_SHELL" "$GEN" "$@" 4<<<"$pass" >"$out" 2>"$out.err"
    RC=$?
    set -e
}

mode_of() { stat -f '%Lp' "$1" 2>/dev/null || stat -c '%a' "$1"; }
b64_of() { "$REAL_OPENSSL" pkey -pubin -in "$1" -outform DER | tail -c 32 | "$REAL_OPENSSL" base64 -A; }
sha_of() { "$REAL_OPENSSL" pkey -pubin -in "$1" -outform DER | "$REAL_OPENSSL" dgst -sha256 | awk '{print $NF}'; }

check_pair() {
    local role="$1" dir="$2" ed="$3" slh="$4" prefix="$5"
    local f
    for f in "$ed.pem" "$slh.pem"; do
        [[ -f "$dir/$f" ]] || { fail "$role: $f missing"; return; }
        [[ "$(mode_of "$dir/$f")" == "600" ]] || fail "$role: $f is not mode 0600"
        grep -q 'BEGIN ENCRYPTED PRIVATE KEY' "$dir/$f" || fail "$role: $f is not encrypted"
    done
    for f in "$ed.pub.pem" "$slh.pub.pem"; do
        [[ -f "$dir/$f" ]] || { fail "$role: $f missing"; return; }
        grep -q 'BEGIN PUBLIC KEY' "$dir/$f" || fail "$role: $f is not a public key PEM"
    done
    [[ "$(find "$dir" -type f | wc -l | tr -d ' ')" == "4" ]] || fail "$role: unexpected extra files"

    # the private keys open with the passphrase and only with it
    "$REAL_OPENSSL" pkey -in "$dir/$ed.pem" -passin "pass:$PASS" -noout 2>/dev/null \
        || fail "$role: the Ed25519 key does not open with the passphrase"
    "$REAL_OPENSSL" pkey -in "$dir/$slh.pem" -passin "pass:$PASS" -noout 2>/dev/null \
        || fail "$role: the SLH-DSA key does not open with the passphrase"
    if "$REAL_OPENSSL" pkey -in "$dir/$ed.pem" -passin "pass:wrong-wrong-wrong" -noout 2>/dev/null; then
        fail "$role: the Ed25519 key opened with a wrong passphrase"
    fi
    if "$REAL_OPENSSL" pkey -in "$dir/$slh.pem" -passin "pass:wrong-wrong-wrong" -noout 2>/dev/null; then
        fail "$role: the SLH-DSA key opened with a wrong passphrase"
    fi

    # the printed values are the public files' values
    local out="$W/$role.out"
    grep -q "$(b64_of "$dir/$ed.pub.pem")" "$out" || fail "$role: raw Ed25519 base64 not printed"
    grep -q "$(b64_of "$dir/$slh.pub.pem")" "$out" || fail "$role: raw SLH-DSA base64 not printed"
    grep -q "${prefix}ED_PUB_DER_SHA256=$(sha_of "$dir/$ed.pub.pem")\$" "$out" || fail "$role: Ed25519 pin not printed"
    grep -q "${prefix}SLH_PUB_DER_SHA256=$(sha_of "$dir/$slh.pub.pem")\$" "$out" || fail "$role: SLH-DSA pin not printed"
    [[ "$(b64_of "$dir/$ed.pub.pem" | openssl base64 -A -d | wc -c | tr -d ' ')" == "32" ]] || fail "$role: raw Ed25519 key is not 32 bytes"
    [[ "$(b64_of "$dir/$slh.pub.pem" | openssl base64 -A -d | wc -c | tr -d ' ')" == "32" ]] || fail "$role: raw SLH-DSA key is not 32 bytes"

    # the pair signs and verifies
    printf 'payload' >"$W/msg"
    if ! { "$REAL_OPENSSL" pkeyutl -sign -rawin -inkey "$dir/$ed.pem" -passin "pass:$PASS" -in "$W/msg" -out "$W/ed.sig" 2>/dev/null \
        && "$REAL_OPENSSL" pkeyutl -verify -rawin -pubin -inkey "$dir/$ed.pub.pem" -in "$W/msg" -sigfile "$W/ed.sig" >/dev/null 2>&1; }; then
        fail "$role: the Ed25519 pair does not sign and verify"
    fi
    if ! { "$REAL_OPENSSL" pkeyutl -sign -rawin -inkey "$dir/$slh.pem" -passin "pass:$PASS" -in "$W/msg" -out "$W/slh.sig" 2>/dev/null \
        && "$REAL_OPENSSL" pkeyutl -verify -rawin -pubin -inkey "$dir/$slh.pub.pem" -in "$W/msg" -sigfile "$W/slh.sig" >/dev/null 2>&1; }; then
        fail "$role: the SLH-DSA pair does not sign and verify"
    fi
}

# 1. primary and recovery, default encryption, passphrase on a descriptor
: >"$W/argv.log"
run_gen "$W/primary.out" "$PASS" --role primary --pass-fd 4 "$W/p"
[[ $RC -eq 0 ]] || { fail "primary: exit $RC: $(cat "$W/primary.out.err")"; }
check_pair primary "$W/p" operator-key operator-key-slh-dsa ""
run_gen "$W/recovery.out" "$PASS" --role recovery --pass-fd 4 "$W/r"
[[ $RC -eq 0 ]] || { fail "recovery: exit $RC: $(cat "$W/recovery.out.err")"; }
check_pair recovery "$W/r" operator-key-recovery operator-key-recovery-slh-dsa "REC_"
[[ ! -e "$W/r/operator-key.pem" ]] || fail "recovery: wrote primary file names"
ok "primary and recovery pairs: names, modes, encrypted, pins, sign and verify"

# 2. the passphrase appears nowhere: not in any argument list, not in output
if grep -q "$PASS" "$W/argv.log" "$W/primary.out" "$W/primary.out.err" "$W/recovery.out" "$W/recovery.out.err"; then
    fail "the passphrase leaked into an argument list or the output"
else
    ok "the passphrase is in no argument list and in no output"
fi
grep -q -e '-pass fd:3' "$W/argv.log" || fail "the passphrase was not passed with -pass fd:3"

# 3. a non-empty directory is refused and left untouched
mkdir "$W/full"
echo keep >"$W/full/.hidden"
run_gen "$W/full.out" "$PASS" --role primary --pass-fd 4 "$W/full"
if [[ $RC -ne 0 && "$(ls -A "$W/full")" == ".hidden" && "$(cat "$W/full/.hidden")" == "keep" ]] \
    && grep -q 'not empty' "$W/full.out.err"; then
    ok "a non-empty directory is refused and untouched"
else
    fail "a non-empty directory was not refused cleanly (rc=$RC)"
fi
run_gen "$W/again.out" "$PASS" --role primary --pass-fd 4 "$W/p"
if [[ $RC -ne 0 ]] && grep -q 'BEGIN ENCRYPTED' "$W/p/operator-key.pem"; then
    ok "an existing key is never overwritten"
else
    fail "an existing key directory was not refused (rc=$RC)"
fi

# 4. role and interface
run_gen "$W/norole.out" "$PASS" "$W/x1"
if [[ $RC -eq 2 && ! -e "$W/x1" ]]; then
    ok "no role: usage error, nothing written"
else
    fail "no role accepted (rc=$RC)"
fi
run_gen "$W/badrole.out" "$PASS" --role root --pass-fd 4 "$W/x2"
if [[ $RC -eq 2 && ! -e "$W/x2" ]]; then
    ok "unknown role refused"
else
    fail "unknown role accepted (rc=$RC)"
fi
run_gen "$W/badopt.out" "$PASS" --role primary --bogus "$W/x3"
if [[ $RC -eq 2 && ! -e "$W/x3" ]]; then
    ok "unknown option refused"
else
    fail "unknown option accepted (rc=$RC)"
fi

# 5. weak passphrase: nothing is written
run_gen "$W/short.out" "short" --role primary --pass-fd 4 "$W/x4"
if [[ $RC -ne 0 && ! -e "$W/x4" ]]; then
    ok "a short passphrase is refused before anything is written"
else
    fail "short passphrase accepted (rc=$RC)"
fi
run_gen "$W/empty.out" "" --role primary --pass-fd 4 "$W/x5"
if [[ $RC -ne 0 && ! -e "$W/x5" ]]; then
    ok "an empty passphrase is refused"
else
    fail "empty passphrase accepted (rc=$RC)"
fi

# 6. explicit plaintext opt-out: warning, files unencrypted, no passphrase read
set +e
OPERATOR_KEY_ENCRYPT=0 "$GEN_SHELL" "$GEN" --role primary "$W/plain" >"$W/plain.out" 2>"$W/plain.err" </dev/null
RC=$?
set -e
if [[ $RC -eq 0 ]] && grep -q 'WITHOUT a passphrase' "$W/plain.err" \
    && grep -q 'BEGIN PRIVATE KEY' "$W/plain/operator-key.pem" \
    && grep -q 'BEGIN PRIVATE KEY' "$W/plain/operator-key-slh-dsa.pem" \
    && [[ "$(mode_of "$W/plain/operator-key.pem")" == "600" ]] \
    && grep -q 'UNENCRYPTED' "$W/plain.out"; then
    ok "OPERATOR_KEY_ENCRYPT=0 is an explicit opt-out with a warning"
else
    fail "the plaintext opt-out misbehaves (rc=$RC)"
fi
set +e
OPERATOR_KEY_ENCRYPT=maybe "$GEN_SHELL" "$GEN" --role primary "$W/x6" >/dev/null 2>&1 </dev/null
RC=$?
set -e
if [[ $RC -ne 0 && ! -e "$W/x6" ]]; then
    ok "an unknown OPERATOR_KEY_ENCRYPT value is refused"
else
    fail "OPERATOR_KEY_ENCRYPT=maybe accepted"
fi

# 7. a failure half-way leaves no half-written pair
set +e
FAIL_SLH=1 PATH="$W/bin:$PATH" "$GEN_SHELL" "$GEN" --role primary --pass-fd 4 "$W/half" 4<<<"$PASS" >"$W/half.out" 2>"$W/half.err"
RC=$?
set -e
if [[ $RC -ne 0 && -z "$(ls -A "$W/half" 2>/dev/null)" ]]; then
    ok "a failure half-way keeps no key file"
else
    fail "a failure half-way left files behind (rc=$RC)"
fi

# 8. standard input that is a socket (IDEs and agent tools) must not matter:
# OpenSSL would otherwise try the console and fail to read the key
if command -v python3 >/dev/null 2>&1; then
    set +e
    python3 -I - "$GEN_SHELL" "$GEN" "$W/sock" "$PASS" >"$W/sock.out" 2>"$W/sock.err" <<'PY'
import os, socket, subprocess, sys
shell, gen, out, pw = sys.argv[1:5]
a, b = socket.socketpair()
r, w = os.pipe()
os.write(w, (pw + "\n").encode())
os.close(w)
rc = subprocess.run([shell, gen, "--role", "primary", "--pass-fd", str(r), out],
                    stdin=b, pass_fds=(r,)).returncode
sys.exit(rc)
PY
    RC=$?
    set -e
    if [[ $RC -eq 0 && -s "$W/sock/operator-key-slh-dsa.pem" ]]; then
        ok "key generation works with a socket as standard input"
    else
        fail "key generation failed with a socket as standard input (rc=$RC)"
    fi
fi

# 9. descriptors the script uses itself are refused as passphrase source
for fd in 1 2 3; do
    run_gen "$W/fd$fd.out" "$PASS" --role primary --pass-fd "$fd" "$W/fd$fd"
    if [[ $RC -ne 0 && ! -e "$W/fd$fd" ]]; then
        ok "--pass-fd $fd is refused"
    else
        fail "--pass-fd $fd accepted (rc=$RC)"
    fi
done

if [[ $FAILS -ne 0 ]]; then
    echo "$FAILS check(s) failed" >&2
    exit 1
fi
echo "all generate-operator-key checks passed"
