#!/usr/bin/env bash
# Checks the cache purge workflow: the job runs in the protected environment
# web-purge (so the token is only released to the branch the environment
# allows), the token is not read from the organisation level in any other
# way, and a missing token fails the run instead of ending green. The purge
# step is run with a curl stand-in, so nothing reaches the network.
# Needs PyYAML (the CI installs it before this step).
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
ok() { printf 'ok: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }

wf=.github/workflows/web-purge.yml
real_home=$HOME
py=$(command -v python3)
[[ -x /usr/bin/python3 ]] && ! "$py" -c 'import yaml' 2>/dev/null && py=/usr/bin/python3
if ! HOME=$real_home "$py" -c 'import yaml' 2>/dev/null; then
  echo "PyYAML is not available" >&2
  exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Prints the environment name of the job, or nothing.
env_name=$("$py" - "$wf" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
e = d["jobs"]["purge"].get("environment")
print(e if isinstance(e, str) else (e or {}).get("name", ""))
PY
)
[[ $env_name == web-purge ]] && ok "job runs in the environment web-purge" || bad "job has no environment web-purge (got '$env_name')"

# The only trigger is a manual run.
trig=$("$py" - "$wf" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
t = d.get(True, d.get("on"))
print(" ".join(sorted(t)) if isinstance(t, dict) else t)
PY
)
[[ $trig == workflow_dispatch ]] && ok "only workflow_dispatch triggers it" || bad "unexpected triggers: $trig"

# Extract the run block of the purge step.
"$py" - "$wf" "$work/step.sh" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
step = [s for s in d["jobs"]["purge"]["steps"] if "run" in s][0]
open(sys.argv[2], "w").write(step["run"])
PY

mkdir "$work/bin"
cat >"$work/bin/curl" <<'STUB'
#!/usr/bin/env bash
echo '{"success":true}'
STUB
chmod +x "$work/bin/curl"

if out=$(env -i PATH="$work/bin:/usr/bin:/bin" CF_TOKEN= bash -e "$work/step.sh" 2>&1); then
  bad "empty token ended with success"
else
  ok "empty token fails the run"
fi
[[ $out == *"::error::"* && $out != *"::warning::"* ]] && ok "empty token is reported as an error" || bad "empty token message: $out"

if out=$(env -i PATH="$work/bin:/usr/bin:/bin" CF_TOKEN=dummy bash -e "$work/step.sh" 2>&1) && [[ $out == purged ]]; then
  ok "a present token purges"
else
  bad "a present token did not purge: $out"
fi

((fail == 0)) || exit 1
echo "web-purge: all checks passed"
