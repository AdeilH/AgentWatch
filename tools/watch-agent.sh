#!/usr/bin/env bash
# Interactive attach (D26): list every process with open network sockets, pick
# one or several, optionally label them (D31), set watch port(s), and attach
# the AgentWatch kernel sensor to those process trees.
#
#   make watch            (or: sudo bash tools/watch-agent.sh)
#
# With AGENTWATCH_ES_URL / AGENTWATCH_CH_URL set, a telemetry JSONL is written
# and the awpy shipper (D32) tails it to Elasticsearch / ClickHouse until the
# session ends (the vars are forwarded through the sudo re-exec).
#
# Blank choice aborts; blank watch ports default to 9999; blank names keep the
# kernel process name.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  # D34: sink config reaches the root shell via a 0600 env file, not argv —
  # VAR=val through sudo would sit world-readable in sudo's cmdline for the
  # whole session (D36: the password must survive the re-exec). Lines are
  # `export`ed and %q-quoted so sourced vars reach the shipper subprocess.
  env_file=$(mktemp /tmp/aw-watch-env.XXXXXX)
  {
    printf 'export %s=%q\n' AGENTWATCH_ES_URL "${AGENTWATCH_ES_URL:-}"
    printf 'export %s=%q\n' AGENTWATCH_CH_URL "${AGENTWATCH_CH_URL:-}"
    printf 'export %s=%q\n' AGENTWATCH_CH_USER "${AGENTWATCH_CH_USER:-}"
    printf 'export %s=%q\n' AGENTWATCH_CH_PASSWORD "${AGENTWATCH_CH_PASSWORD:-}"
    printf 'export %s=%q\n' AGENTWATCH_ES_USER "${AGENTWATCH_ES_USER:-}"
    printf 'export %s=%q\n' AGENTWATCH_ES_PASSWORD "${AGENTWATCH_ES_PASSWORD:-}"
    # D42/D43: the shim-dir prompt may use ~ — expand it against the INVOKING
    # user's home, not root's ($HOME is /root after the sudo re-exec).
    printf 'export %s=%q\n' AW_USER_HOME "${HOME:-}"
  } > "$env_file"
  chmod 600 "$env_file"
  exec sudo bash "$0" "$env_file" "$@" # sensor needs root / CAP_BPF
fi

cd "$(dirname "$0")/.." # repo root

# Consume (and delete) the env file passed by the non-root wrapper, if any.
if [ "${1:-}" != "" ] && [[ $1 == /tmp/aw-watch-env.* ]] && [ -f "$1" ]; then
  source "$1"
  rm -f "$1"
  shift
fi

declare -A NAME PORTS
while IFS= read -r line; do
  local_addr=$(echo "$line" | awk '{print $5}')
  port=${local_addr##*:}
  [[ $port =~ ^[0-9]+$ ]] || continue
  if [[ $line =~ users:\(\(\"([^\"]+)\",pid=([0-9]+) ]]; then
    pid=${BASH_REMATCH[2]}
    [[ $pid == $$ ]] && continue
    NAME[$pid]=${BASH_REMATCH[1]}
    [[ ",${PORTS[$pid]:-}," == *",$port,"* ]] || PORTS[$pid]="${PORTS[$pid]:-}$port,"
  fi
done < <(ss -a -tupn 2>/dev/null | grep users:)

if [ "${#NAME[@]}" -eq 0 ]; then
  echo "no processes with open network sockets found"
  exit 0
fi

echo "processes using network ports:"
mapfile -t pids < <(printf '%s\n' "${!NAME[@]}" | sort -n)
i=1
declare -A BY_INDEX
for pid in "${pids[@]}"; do
  printf "  %2d) pid=%-7s %-18s ports: %s\n" "$i" "$pid" "${NAME[$pid]}" \
      "${PORTS[$pid]%,}"
  BY_INDEX[$i]=$pid
  i=$((i + 1))
done

printf "attach to which? [number(s)/pid(s), comma-separated, blank=abort] "
read -r choice
[ -n "$choice" ] || { echo "aborted"; exit 0; }
declare -a PIDS
IFS=',' read -ra CHOICES <<< "$choice"
for c in "${CHOICES[@]}"; do
  c=$(echo "$c" | tr -d ' ')
  [ -n "$c" ] || continue
  if [[ $c =~ ^[0-9]+$ && -n "${BY_INDEX[$c]:-}" ]]; then
    PIDS+=("${BY_INDEX[$c]}")
  elif [[ $c =~ ^[0-9]+$ ]]; then # raw pids: the prompt promises them, even unlisted
    PIDS+=("$c")
  elif [ -n "${NAME[$c]:-}" ]; then
    PIDS+=("$c")
  else
    echo "no such entry: $c"
    exit 2
  fi
done

printf "watch port(s), space separated [9999]: "
read -r ports
ports=${ports:-9999}

args=()

# D39: per-run additions to rules/blocked-commands (comma-separated ok).
printf "block commands (comma-separated, blank = rules/blocked-commands only): "
read -r blocked
if [ -n "$blocked" ]; then
  args+=("--block-cmd" "$blocked")
fi

# D41: message shims — generated scripts that give the agent a readable
# denial (exit 126) instead of bare EPERM/137. The dir string must ALSO be on
# the watched agent's PATH (for --pid attach that means you launched the
# agent with it); it is passed to --shim-dir byte-for-byte (lexical keys).
printf "shim dir (blank = none; plain path, e.g. /home/you/.agentwatch/bin): "
read -r shim_dir
if [ -n "$shim_dir" ]; then
  if [[ $shim_dir == *[$' \t']* ]]; then
    echo "error: shim dir must be ONE plain path (no flags, no spaces) —" \
         "verbose mode is already on; use e.g. /home/you/.agentwatch/bin"
    exit 2
  fi
  case "$shim_dir" in
    \~*) shim_dir="${AW_USER_HOME:-$HOME}${shim_dir#\~}";; # ~ = the invoking user, not root
  esac
  if [ -n "$blocked" ]; then
    PYTHONPATH="$PWD/python" "$PWD/.venv/bin/python" -m awpy shims \
      --rules rules --block-cmd "$blocked" --out "$shim_dir"
  else
    PYTHONPATH="$PWD/python" "$PWD/.venv/bin/python" -m awpy shims \
      --rules rules --out "$shim_dir"
  fi
  args+=("--shim-dir" "$shim_dir")
fi

for pid in "${PIDS[@]}"; do # D31: optional per-pid label, default = process name
  printf "name for pid %s [%s]: " "$pid" "${NAME[$pid]:-agent}"
  read -r label
  if [ -n "$label" ]; then
    args+=("--pid" "$pid:$label")
  else
    args+=("--pid" "$pid")
  fi
done
for p in $ports; do
  args+=("--watch-port" "$p")
done
args+=("--verbose")

shipper_pid=""
if [ -n "${AGENTWATCH_ES_URL:-}" ] || [ -n "${AGENTWATCH_CH_URL:-}" ]; then
  telemetry="aw-$(date +%Y%m%d-%H%M%S).telemetry.jsonl"
  echo "telemetry: $telemetry -> ES=${AGENTWATCH_ES_URL:-off} CH=${AGENTWATCH_CH_URL:-off}"
  PYTHONPATH="$PWD/python" "$PWD/.venv/bin/python" -m awpy ship --telemetry "$telemetry" &
  shipper_pid=$!
  args+=("--telemetry" "$telemetry")
fi
cleanup() {
  if [ -n "$shipper_pid" ]; then
    kill "$shipper_pid" 2>/dev/null || true
    wait "$shipper_pid" 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "attaching: aw kernel ${args[*]}"
set +e
./core/build/aw kernel "${args[@]}" --rules rules
rc=$?
set -e
exit "$rc"
