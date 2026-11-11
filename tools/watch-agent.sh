#!/usr/bin/env bash
# Interactive attach (D26): list every process with open network sockets,
# pick one, optionally set watch port(s), and attach the AgentWatch kernel
# sensor to that process tree.
#
#   make watch            (or: sudo bash tools/watch-agent.sh)
#
# Blank choice aborts; blank watch ports default to 9999.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  exec sudo bash "$0" "$@"  # the sensor needs root / CAP_BPF
fi

cd "$(dirname "$0")/.."  # repo root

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

printf "attach to which one? [number or pid, blank=abort] "
read -r choice
[ -n "$choice" ] || { echo "aborted"; exit 0; }
if [[ $choice =~ ^[0-9]+$ && -n "${BY_INDEX[$choice]:-}" ]]; then
  pid=${BY_INDEX[$choice]}
elif [ -n "${NAME[$choice]:-}" ]; then
  pid=$choice
else
  echo "no such entry: $choice"
  exit 2
fi

printf "watch port(s), space separated [9999]: "
read -r ports
ports=${ports:-9999}

args=()
for p in $ports; do
  args+=(--watch-port "$p")
done

echo "attaching: aw kernel --pid $pid ${args[*]}"
exec ./core/build/aw kernel --pid "$pid" "${args[@]}" --rules rules
