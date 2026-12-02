"""D41/D43: the shim generator — parsing parity with enforce.cpp, script output."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

from awpy import shims


def _write_blocked(rules: Path, content: str) -> Path:
    rules.mkdir(parents=True, exist_ok=True)
    (rules / "blocked-commands").write_text(content, encoding="utf-8")
    return rules


def _write_args(rules: Path, content: str) -> Path:
    rules.mkdir(parents=True, exist_ok=True)
    (rules / "blocked-args").write_text(content, encoding="utf-8")
    return rules


def test_load_blocked_commands_mirrors_enforce_cpp(tmp_path: Path) -> None:
    _write_blocked(
        tmp_path,
        "# header comment\n\n  rm  \ndd # trailing comment\n\tmkfs\n   \nshutdown\n",
    )
    assert shims.load_blocked_commands(tmp_path) == ["rm", "dd", "mkfs", "shutdown"]
    assert shims.load_blocked_commands(tmp_path / "nonexistent") == []


def test_merge_names_dedupes_and_skips_unwritable(tmp_path: Path) -> None:
    ok, skipped = shims.merge_names(
        ["rm", "dd", "mkfs.ext4"], ["dd,nc", "/bin/rm", "a b", "x" * 64]
    )
    assert ok == ["dd", "mkfs.ext4", "nc", "rm"]
    assert set(skipped) == {"/bin/rm", "a b", "x" * 64}


def test_main_writes_executable_shims_with_exit_126(tmp_path: Path) -> None:
    _write_blocked(tmp_path / "rules", "rm\nmkfs.ext4\n")
    out = tmp_path / "shims"
    rc = shims.main(tmp_path / "rules", ["wget"], out)
    assert rc == 0
    for name in ("rm", "mkfs.ext4", "wget"):
        shim = out / name
        assert shim.is_file()
        assert stat.S_IMODE(shim.stat().st_mode) & stat.S_IXUSR  # executable
        body = shim.read_text(encoding="utf-8")
        assert body.startswith("#!/bin/sh")
        assert f"BLOCKED '{name}'" in body
        assert "exit 126" in body
        assert str(tmp_path / "rules" / "blocked-commands") in body  # policy path


def test_main_is_idempotent(tmp_path: Path) -> None:
    out = tmp_path / "shims"
    assert shims.main(tmp_path, ["rm"], out) == 0
    first = (out / "rm").read_text(encoding="utf-8")
    assert shims.main(tmp_path, ["rm"], out) == 0  # rerun overwrites cleanly
    assert (out / "rm").read_text(encoding="utf-8") == first
    assert os.access(out / "rm", os.X_OK)


def test_generated_shims_block_when_run(tmp_path: Path) -> None:
    _write_blocked(tmp_path, "faketool\n")
    out = tmp_path / "shims"
    shims.main(tmp_path, [], out)
    proc = subprocess.run([str(out / "faketool"), "--anything"], capture_output=True, text=True)
    assert proc.returncode == 126
    assert "agentwatch: BLOCKED 'faketool'" in proc.stderr
    assert proc.stdout == ""


def test_load_blocked_args_mirrors_enforce_cpp(tmp_path: Path) -> None:
    _write_args(
        tmp_path,
        "# header\n\npython3: rmtree, os.remove , os.unlink\nperl : unlink(  # trailing\n"
        "no-colon\n/bin/bad: pat\nempty:\n",
    )
    pats = shims.load_blocked_args(tmp_path)
    assert pats == {"python3": ["rmtree", "os.remove", "os.unlink"], "perl": ["unlink("]}
    assert shims.load_blocked_args(tmp_path / "nonexistent") == {}


def test_pattern_shim_blocks_destructive_and_forwards_benign(tmp_path: Path) -> None:
    _write_args(tmp_path, "python3: rmtree, os.remove\n")
    out = tmp_path / "shims"
    assert shims.main(tmp_path, [], out) == 0
    shim = out / "python3"
    assert shim.is_file()
    body = shim.read_text(encoding="utf-8")
    assert "for pat in 'rmtree' 'os.remove'" in body  # single-quoted, shell-safe
    assert str(tmp_path / "blocked-args") in body
    assert "exec /" in body  # real binary resolved off the shim PATH

    benign = subprocess.run([str(shim), "-c", "print('forwarded')"], capture_output=True, text=True)
    assert benign.returncode == 0
    assert benign.stdout.strip() == "forwarded"

    blocked = subprocess.run(
        [str(shim), "-c", "import shutil; shutil.rmtree('/tmp/nothing')"],
        capture_output=True,
        text=True,
    )
    assert blocked.returncode == 126
    assert "BLOCKED 'python3'" in blocked.stderr
    assert "argument pattern 'rmtree'" in blocked.stderr


def test_pattern_shim_denied_name_yields_only_deny_shim(tmp_path: Path) -> None:
    # rm is basename-denied AND has patterns: the basename layer wins.
    _write_blocked(tmp_path, "rm\n")
    _write_args(tmp_path, "rm: -rf\n")
    out = tmp_path / "shims"
    assert shims.main(tmp_path, [], out) == 0
    body = (out / "rm").read_text(encoding="utf-8")
    assert "for pat in" not in body  # plain deny shim, no pattern loop
    assert "exit 126" in body


def test_pattern_shim_quote_patterns_are_skipped(tmp_path: Path) -> None:
    _write_args(tmp_path, "python3: rmtree, bad'pat\n")
    out = tmp_path / "shims"
    assert shims.main(tmp_path, [], out) == 0
    body = (out / "python3").read_text(encoding="utf-8")
    assert "bad'pat" not in body
    assert "'rmtree'" in body  # the safe pattern still enforced


def test_out_with_whitespace_is_rejected(tmp_path: Path, capsys) -> None:
    _write_blocked(tmp_path, "rm\n")
    rc = shims.main(tmp_path, [], tmp_path / "bad dir")
    assert rc == 2
    assert "without whitespace" in capsys.readouterr().err
    assert not (tmp_path / "bad dir").exists()
