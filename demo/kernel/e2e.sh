#!/usr/bin/env bash
# Root-gated end-to-end (spec §12.9): the fake agent must be caught from
# syscall truth alone. SUDOERS_TOUCHED is covered by unit tests; this e2e
# never writes the real /etc/sudoers (D20).
set -u
cd "$(dirname "$0")/../.."
OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT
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
