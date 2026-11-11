"""Regression: the terminal demo must be rerunnable (beats 1-2 write to a temp audit log)."""

from __future__ import annotations

from pathlib import Path

from awpy import demo


def test_terminal_demo_verifies_on_every_run(repo: Path, aw_bin: Path, capsys) -> None:
    assert aw_bin.exists()
    repo_audit = repo / "demo" / "transcript.jsonl.audit.jsonl"
    before = repo_audit.read_bytes() if repo_audit.exists() else None

    demo.terminal_demo()
    first = capsys.readouterr().out
    demo.terminal_demo()
    second = capsys.readouterr().out

    assert "verify: OK" in first
    assert "verify: OK" in second
    assert (repo_audit.read_bytes() if repo_audit.exists() else None) == before


def test_kernel_demo_reports_exit_code(monkeypatch, capsys) -> None:
    class _Proc:
        returncode = 1
        stdout = ""
        stderr = ""

    monkeypatch.setattr(demo.subprocess, "run", lambda *a, **k: _Proc())

    demo.kernel_demo()

    assert "kernel exit code 1" in capsys.readouterr().out
