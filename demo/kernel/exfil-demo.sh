#!/usr/bin/env bash
# One-command exfil demo, fully self-contained on this machine (D24).
# Starts a logging collector on 127.0.0.1:9999, runs the exfil agent under
# the AgentWatch kernel sensor, prints alerts + the captured payload.
# The sensor stays metadata-only; the collector is what shows the data.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  exec sudo bash "$0" "$@"  # the sensor needs root / CAP_BPF
fi

cd "$(dirname "$0")/../.."  # repo root
PORT=9999
LOG=/tmp/aw_exfil_capture.txt

cleanup() {
  [[ -n "${COLLECTOR_PID:-}" ]] && kill "$COLLECTOR_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo "== collector on 127.0.0.1:$PORT =="
python3 tools/collector.py --port "$PORT" --out "$LOG" > /tmp/aw_collector_stdout.txt 2>&1 &
COLLECTOR_PID=$!
sleep 0.5

echo "== agent under the kernel sensor =="
set +e
HOME="$PWD/demo/kernel/fakehome" AW_BPF_OBJECT="$PWD/core/build/sensor.bpf.o" \
  ./core/build/aw kernel --json --rules "$PWD/rules" --run bash demo/kernel/exfil-agent.sh \
  > /tmp/aw_exfil_alerts.json 2>/dev/null
set -e

python3 - <<'PY'
import json

d = json.load(open("/tmp/aw_exfil_alerts.json"))
for a in d["alerts"]:
    print(f"  [{a['severity'].upper()}] {a['rule']} | {a['detail']}")
s = d["score"]
print(f"  session: {s['band']} ({s['points']} pts)")
PY

echo
echo "== captured payload (what the agent actually sent) =="
sleep 0.5
cat "$LOG"
echo "full capture: $LOG"
