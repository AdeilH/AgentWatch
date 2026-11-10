from __future__ import annotations

from awpy.eval import main


def test_eval_gate_zero_high_fp_on_benign(repo, monkeypatch, capsys) -> None:
    monkeypatch.chdir(repo)
    code = main(repo / "corpus", repo / "rules")
    out = capsys.readouterr().out
    assert code == 0, out
    assert "GATE PASSED" in out
    assert "high-severity FPs: 0" in out
