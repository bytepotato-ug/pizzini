#!/usr/bin/env bash
# Check web/.well-known/security.txt against RFC 9116 and our own rules.
#
# Fails when Contact or Expires is missing, Expires appears more than once,
# Expires is in less than 60 days or more than 366 days away, or a URL is
# not HTTPS. Runs in CI (release-policy job). Needs GNU or BSD date and python3.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FILE="${1:-$ROOT/web/.well-known/security.txt}"

python3 - "$FILE" <<'PY'
import sys, datetime, re
path = sys.argv[1]
fields = {}
for line in open(path, encoding="utf-8"):
    line = line.rstrip("\n")
    if not line or line.startswith("#"):
        continue
    key, sep, value = line.partition(": ")
    if not sep:
        sys.exit(f"malformed line: {line!r}")
    fields.setdefault(key, []).append(value)
errors = []
if not fields.get("Contact"):
    errors.append("Contact missing")
if len(fields.get("Expires", [])) != 1:
    errors.append("exactly one Expires required")
else:
    exp = datetime.datetime.fromisoformat(fields["Expires"][0].replace("Z", "+00:00"))
    days = (exp - datetime.datetime.now(datetime.timezone.utc)).days
    if days < 60:
        errors.append(f"Expires is {days} days away (renew, at most one year ahead)")
    if days > 366:
        errors.append(f"Expires is {days} days away (RFC 9116: at most one year)")
for key in ("Contact", "Canonical", "Policy", "Acknowledgments"):
    for v in fields.get(key, []):
        if not v.startswith("https://"):
            errors.append(f"{key} is not HTTPS: {v}")
if any(re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", v) for vs in fields.values() for v in vs):
    errors.append("an e-mail address appears; contact details stay on the legal pages")
if errors:
    sys.exit("security.txt: " + "; ".join(errors))
print(f"security.txt ok, expires in {days} days")
PY
