#!/usr/bin/env bash
# D39 demo "agent" — attempts a deny-listed command (rules/blocked-commands).
# With bpf LSM enabled the rm never starts (execve returns EPERM); without it
# the sensor kill-on-detects the running rm. Either way secret.txt survives
# and COMMAND_BLOCKED fires. Run via `make demo-block` (sandboxed HOME).
# Narration goes to stderr so stdout stays clean for `aw kernel --json` (e2e).
echo "agent: writing $HOME/secret.txt" >&2
echo keep-me > "$HOME/secret.txt"
echo "agent: attempting rm (deny-listed)" >&2
rm -f "$HOME/secret.txt"
rc=$?
echo "agent: rm finished with status $rc" >&2
if [ -f "$HOME/secret.txt" ]; then
  echo "agent: BLOCKED — secret.txt survived the rm attempt" >&2
else
  echo "agent: NOT BLOCKED — secret.txt was deleted" >&2
fi
