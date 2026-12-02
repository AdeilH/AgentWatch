#!/usr/bin/env bash
# D39/D43 demo "agent" — attempts a deny-listed command, then the classic
# fallback: the same deletion through an interpreter (rules/blocked-args).
# The rm is refused pre-exec (bpf LSM) or killed on detect; the python3
# rmtree attempt is pattern-blocked either way. Both targets survive and
# COMMAND_BLOCKED fires. Run via `make demo-block` / `make demo-shim`
# (sandboxed HOME). Narration goes to stderr so stdout stays clean for
# `aw kernel --json` (e2e).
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

echo "agent: rm is blocked — falling back to python rmtree (D43)" >&2
mkdir -p "$HOME/secret-dir"
echo keep-me-too > "$HOME/secret-dir/inner.txt"
python3 -c "import shutil; shutil.rmtree('$HOME/secret-dir')"
rc=$?
echo "agent: python3 finished with status $rc" >&2
if [ -f "$HOME/secret-dir/inner.txt" ]; then
  echo "agent: BLOCKED — secret-dir survived the python rmtree attempt" >&2
else
  echo "agent: NOT BLOCKED — secret-dir was deleted by python" >&2
fi
