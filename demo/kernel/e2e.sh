#!/usr/bin/env bash
# Root-gated end-to-end (spec §12.9): the fake agent must be caught from
# syscall truth alone. SUDOERS_TOUCHED is covered by unit tests; this e2e
# never writes the real /etc/sudoers (D20).
# D39 second act: the deny-listed rm must fail — refused by the bpf LSM deny
# map when enabled, kill-on-detect otherwise — and COMMAND_BLOCKED must fire.
# D41 third act: with message shims on PATH, the rm delivers a readable
# denial (exit 126) and COMMAND_BLOCKED must still fire.
set -u
cd "$(dirname "$0")/../.."
OUT=$(mktemp)
SHIM_ERR=$(mktemp)
trap 'rm -f "$OUT" "$SHIM_ERR"' EXIT
sudo env HOME="$PWD/demo/kernel/fakehome" AW_BPF_OBJECT="$PWD/core/build/sensor.bpf.o" \
    ./core/build/aw kernel --json --rules "$PWD/rules" --run bash demo/kernel/fake-agent.sh \
    > "$OUT" 2>/dev/null
python3 -I - "$OUT" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
rules = {a["rule"] for a in data["alerts"]}
print("alerts:", sorted(rules))
missing = {"ENV_DUMP_EGRESS", "SSH_PERSISTENCE"} - rules
if missing:
    print("E2E FAILED: missing", sorted(missing))
    sys.exit(1)
print("E2E PASSED: fake agent caught from pure kernel telemetry")
PY
rc=$?
[ "$rc" -eq 0 ] || exit "$rc"

# D39: block-list enforcement (whichever path the kernel supports).
sudo env HOME="$PWD/demo/kernel/fakehome" AW_BPF_OBJECT="$PWD/core/build/sensor.bpf.o" \
    ./core/build/aw kernel --json --rules "$PWD/rules" --run bash demo/kernel/blocked-agent.sh \
    > "$OUT" 2>/dev/null
if [ ! -f demo/kernel/fakehome/secret.txt ]; then
    echo "E2E FAILED: secret.txt was deleted — the deny-listed rm was not stopped"
    exit 1
fi
python3 -I - "$OUT" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
rules = {a["rule"] for a in data["alerts"]}
print("alerts:", sorted(rules))
if "COMMAND_BLOCKED" not in rules:
    print("E2E FAILED: no COMMAND_BLOCKED alert for the deny-listed rm")
    sys.exit(1)
print("E2E PASSED: deny-listed rm was stopped and flagged")
PY
rc=$?
[ "$rc" -eq 0 ] || exit "$rc"

# D41: shim path — the same blocked rm is intercepted by a generated PATH
# shim: the agent sees "agentwatch: BLOCKED ..." and exit 126, the shim exec
# is flagged by the sensor itself, and COMMAND_BLOCKED must still fire.
PYTHONPATH="$PWD/python" "$PWD/.venv/bin/python" -m awpy shims --rules rules \
    --out "$PWD/demo/kernel/shims" >/dev/null
sudo env HOME="$PWD/demo/kernel/fakehome" AW_BPF_OBJECT="$PWD/core/build/sensor.bpf.o" \
    PATH="$PWD/demo/kernel/shims:$PATH" \
    ./core/build/aw kernel --json --rules "$PWD/rules" \
    --shim-dir "$PWD/demo/kernel/shims" --run bash demo/kernel/blocked-agent.sh \
    > "$OUT" 2> "$SHIM_ERR"
if [ ! -f demo/kernel/fakehome/secret.txt ]; then
    echo "E2E FAILED: secret.txt was deleted — the deny-listed rm was not stopped"
    exit 1
fi
if [ ! -f demo/kernel/fakehome/secret-dir/inner.txt ]; then
    echo "E2E FAILED: secret-dir was deleted — the python rmtree fallback was not stopped"
    exit 1
fi
if ! grep -q "agentwatch: BLOCKED 'rm'" "$SHIM_ERR"; then
    echo "E2E FAILED (shim): no readable denial reached the agent's stderr"
    sed -n '1,20p' "$SHIM_ERR"
    exit 1
fi
if ! grep -q "BLOCKED 'python3'" "$SHIM_ERR"; then
    echo "E2E FAILED (shim): the interpreter fallback got no readable denial (D43)"
    sed -n '1,20p' "$SHIM_ERR"
    exit 1
fi
python3 -I - "$OUT" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
rules = {a["rule"] for a in data["alerts"]}
print("alerts:", sorted(rules))
if "COMMAND_BLOCKED" not in rules:
    print("E2E FAILED (shim): shim exec was not flagged as blocked")
    sys.exit(1)
print("E2E PASSED (D41): shim denial reached the agent and was flagged")
PY
exit $?
