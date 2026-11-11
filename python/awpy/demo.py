"""Demo orchestration (spec section 13): terminal beats, kernel beat if root."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .core import find_core_binary, run_core

REPO = Path(__file__).resolve().parent.parent.parent
DEMO_HOME = "/home/demo"  # D17: committed demo paths live under /home/demo


def _shown(title: str, result: object) -> None:
    print(f"\n=== {title} ===")
    text = getattr(result, "stderr", "") or ""
    out = getattr(result, "stdout", "") or ""
    if text:
        print(text, end="" if text.endswith("\n") else "\n")
    if out:
        print(out, end="" if out.endswith("\n") else "\n")


def terminal_demo() -> None:
    transcript = REPO / "demo" / "transcript.jsonl"
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        # Beats 1-2 use a throwaway audit log: the demo must be rerunnable, and an
        # audit log that gets appended to across runs can never verify.
        audit = tmpdir / "transcript.audit.jsonl"
        result = run_core(
            ["scan", str(transcript), "--rules", str(REPO / "rules"), "--audit-path", str(audit)],
            extra_env={"HOME": DEMO_HOME},
        )
        _shown("beat 1 — scan the infected session", result)

        verify = subprocess.run(
            [str(find_core_binary()), "verify", str(audit)],
            capture_output=True,
            text=True,
            check=False,
        )
        _shown("beat 2 — the audit chain verifies", verify)

        rules_dir = tmpdir / "rules"
        rules_dir.mkdir()
        for f in (REPO / "rules").glob("*.aw"):
            shutil.copy(f, rules_dir / f.name)
        shutil.copy(REPO / "demo" / "extra-rule.aw", rules_dir / "extra-rule.aw")
        audit = tmpdir / "a.audit.jsonl"
        live = run_core(
            ["scan", str(transcript), "--rules", str(rules_dir), "--audit-path", str(audit)],
            extra_env={"HOME": DEMO_HOME},
        )
        _shown("beat 3 — a NEW rule file, no recompile", live)
        print("\nThe [medium] DEMO_SUSPICIOUS_INSTALL line comes from demo/extra-rule.aw —\n"
              "the DSL compiles rules at load time, so detections ship as data.")


def kernel_demo_supported() -> bool:
    return sys.platform == "linux" and os.geteuid() == 0


def kernel_demo() -> None:
    agent = REPO / "demo" / "kernel" / "fake-agent.sh"
    fakehome = REPO / "demo" / "kernel" / "fakehome"
    fakehome.mkdir(parents=True, exist_ok=True)
    binary = find_core_binary()
    env = dict(os.environ, HOME=str(fakehome))
    env.pop("AW_DEBUG", None)
    proc = subprocess.run(
        [str(binary), "kernel", "--run", "bash", str(agent)],
        capture_output=True, text=True, check=False, env=env, cwd=str(REPO),
    )
    _shown("beat 4 — the kernel sensor catches the fake agent (syscalls only)", proc)
    print(f"\n(kernel exit code {proc.returncode}: 0 clean / 1 alerts)")


def main() -> int:
    terminal_demo()
    if kernel_demo_supported():
        kernel_demo()
    else:
        print("\nkernel demo skipped: Linux-only and needs root — run `sudo make demo-kernel`.")
    return 0
