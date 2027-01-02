#!/usr/bin/env bash
# Checks the exceptions of the dependency audit (.cargo/audit.toml).
# cargo-audit has no expiry for an ignored advisory, so this script supplies
# one: every ignored identifier needs a reason and a line
# `# expires: YYYY-MM-DD` that lies in the future and at most 120 days ahead,
# so each exception is re-read at least a few times a year. It also fails when
#   * the config does not turn warnings into failures,
#   * a workflow ignores an advisory with a command-line flag (that would
#     bypass the list and its dates),
#   * the root Cargo.lock contains basic-toml (the shared entry for it is only
#     meant for the lockfile of the binding generator).
# Exit 0 ok, 1 a check failed, 2 a file is missing.
# Overrides for the self-test: AUDIT_ROOT (repository root), AUDIT_TODAY.
set -euo pipefail

root=${AUDIT_ROOT:-$(cd "$(dirname "$0")/.." && pwd -P)}
today=${AUDIT_TODAY:-$(date -u +%Y-%m-%d)}
max_days=120
cfg=$root/.cargo/audit.toml

[[ -f $cfg ]] || { echo "missing $cfg" >&2; exit 2; }
[[ -f $root/Cargo.lock ]] || { echo "missing $root/Cargo.lock" >&2; exit 2; }

fail=0
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }

# Days since 1970-01-01 for a civil date (no GNU or BSD date needed).
day_number() {
  local y=${1%%-*} rest=${1#*-} m d
  m=$((10#${rest%%-*}))
  d=$((10#${rest#*-}))
  y=$((10#$y))
  if ((m <= 2)); then y=$((y - 1)); fi
  local era=$((y / 400))
  local yoe=$((y - era * 400))
  local mp=$(((m + 9) % 12))
  local doy=$(((153 * mp + 2) / 5 + d - 1))
  local doe=$((yoe * 365 + yoe / 4 - yoe / 100 + doy))
  echo $((era * 146097 + doe - 719468))
}

date_re='^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$'
if [[ ! $today =~ $date_re ]]; then
  echo "bad AUDIT_TODAY: $today" >&2
  exit 2
fi
today_n=$(day_number "$today")

in_list=0
expires=""
reason_lines=0
count=0
seen=" "
while IFS= read -r line || [[ -n $line ]]; do
  trimmed=${line#"${line%%[![:space:]]*}"}
  if ((in_list == 0)); then
    [[ $trimmed =~ ^ignore[[:space:]]*=[[:space:]]*\[ ]] && in_list=1
    continue
  fi
  if [[ $trimmed == "]" ]]; then
    in_list=0
    continue
  fi
  if [[ -z $trimmed ]]; then
    expires=""
    reason_lines=0
    continue
  fi
  if [[ $trimmed =~ ^#[[:space:]]*expires:[[:space:]]*([0-9-]+)[[:space:]]*$ ]]; then
    expires=${BASH_REMATCH[1]}
    continue
  fi
  if [[ $trimmed == \#* ]]; then
    reason_lines=$((reason_lines + 1))
    continue
  fi
  if [[ $trimmed =~ ^\"(RUSTSEC-[0-9]{4}-[0-9]{4})\",?$ ]]; then
    id=${BASH_REMATCH[1]}
    count=$((count + 1))
    if [[ $seen == *" $id "* ]]; then
      bad "$id is listed twice"
    fi
    seen="$seen$id "
    if ((reason_lines == 0)); then
      bad "$id has no reason (comment lines above it)"
    fi
    if [[ -z $expires ]]; then
      bad "$id has no '# expires: YYYY-MM-DD' line"
    elif [[ ! $expires =~ $date_re ]]; then
      bad "$id has an invalid expiry date: $expires"
    else
      exp_n=$(day_number "$expires")
      if ((exp_n < today_n)); then
        bad "$id expired on $expires: re-read the advisory, then extend with a new reason or remove the entry"
      elif ((exp_n - today_n > max_days)); then
        bad "$id expires on $expires, more than $max_days days ahead"
      fi
    fi
    expires=""
    reason_lines=0
    continue
  fi
  bad "unrecognised line in the ignore list: $trimmed"
done < "$cfg"

if ((in_list != 0)); then
  bad "the ignore list is not closed"
fi
if ((count == 0)); then
  bad "no ignored advisory found (parse error or an empty list that should be removed)"
fi

if ! grep -Eq '^deny[[:space:]]*=[[:space:]]*\[[[:space:]]*"warnings"[[:space:]]*\]' "$cfg"; then
  bad "$cfg must set deny = [\"warnings\"] in [output]"
fi

if [[ -d $root/.github/workflows ]]; then
  flagged=$(grep -rnE -e '--ignore[[:space:]=]+RUSTSEC' "$root/.github/workflows" || true)
  if [[ -n $flagged ]]; then
    bad "a workflow ignores an advisory on the command line:"
    printf '%s\n' "$flagged" >&2
  fi
fi

if grep -q '^name = "basic-toml"$' "$root/Cargo.lock"; then
  bad "Cargo.lock contains basic-toml, the shared ignore for it would hide it"
fi

if ((fail == 0)); then
  printf 'ok: %d ignored advisories, all with a reason and a valid expiry (today %s)\n' "$count" "$today"
fi
exit "$fail"
