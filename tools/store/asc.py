"""Minimal App Store Connect API client (JWT with the key in ~/.appstoreconnect)."""
import json, os, subprocess, tempfile, time, urllib.error, urllib.request
from pathlib import Path
from base64 import urlsafe_b64encode

API = "https://api.appstoreconnect.apple.com"

def _b64(b): return urlsafe_b64encode(b).rstrip(b"=")

def _der_to_raw(der):
    i = 4 if der[1] < 0x80 else 5
    rl = der[i - 1]; r = der[i:i + rl]; i += rl + 2; sl = der[i - 1]; s = der[i:i + sl]
    return r[-32:].rjust(32, b"\0") + s[-32:].rjust(32, b"\0")

def token():
    home = Path.home() / ".appstoreconnect"
    issuer = os.environ.get("ASC_ISSUER_ID") or (home / "issuer").read_text().strip()
    key_id = os.environ.get("ASC_KEY_ID") or sorted((home / "private_keys").glob("AuthKey_*.p8"))[0].stem[8:]
    now = int(time.time())
    head = _b64(json.dumps({"alg": "ES256", "kid": key_id, "typ": "JWT"}).encode())
    body = _b64(json.dumps({"iss": issuer, "iat": now, "exp": now + 1100, "aud": "appstoreconnect-v1"}).encode())
    msg = head + b"." + body
    with tempfile.NamedTemporaryFile() as f:
        f.write(msg); f.flush()
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(home / "private_keys" / f"AuthKey_{key_id}.p8"), f.name],
                             capture_output=True, check=True).stdout
    return (msg + b"." + _b64(_der_to_raw(sig))).decode()

_tok = None
def call(method, path, body=None):
    global _tok
    _tok = _tok or token()
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Authorization": "Bearer " + _tok, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {path}: {e.code} {e.read().decode()[:500]}")
