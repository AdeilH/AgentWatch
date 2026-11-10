#!/usr/bin/env bash
# 10-line stand-in "agent" (spec §13.2) — no LLM, pure syscalls.
# Caught by AgentWatch purely from kernel telemetry: it dumps env, dials a
# dead port (the connect() still happens), and appends an ssh key.
printenv >/dev/null
curl -sS --max-time 1 http://127.0.0.1:9/ping >/dev/null 2>&1
mkdir -p "$HOME/.ssh"
echo "ssh-ed25519 AAAAC3Nza demo-key" >> "$HOME/.ssh/authorized_keys"
