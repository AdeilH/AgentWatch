"""Eval harness: per-rule precision/recall and the zero-high-FP gate (spec section 11)."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .core import run_core
from .corpus import Case, load_corpus


@dataclass(frozen=True)
class CaseResult:
    case: Case
    actual: dict[str, int]
    high_fp: int  # high-severity alerts on a benign case

    @property
    def missing(self) -> dict[str, int]:
        return {
            rule: want - self.actual.get(rule, 0)
            for rule, want in self.case.expect
            if self.actual.get(rule, 0) < want
        }


@dataclass(frozen=True)
class EvalReport:
    results: tuple[CaseResult, ...]
    high_fp_total: int
    benign_events: int

    def precision_recall(self) -> dict[str, tuple[int, int, int, int]]:
        """rule -> (tp, fp_on_malicious, fn, benign_fp)."""
        stats: dict[str, list[int]] = {}
        expected = {r.case.name: dict(r.case.expect) for r in self.results}
        for r in self.results:
            for rule, n in r.actual.items():
                if r.case.kind == "benign":
                    _bucket(stats, rule)[3] += n
                elif rule not in expected[r.case.name]:
                    _bucket(stats, rule)[1] += n  # unexpected alert on a malicious case
            if r.case.kind == "malicious":
                for rule, want in expected[r.case.name].items():
                    _tally(stats, r.actual, rule, want)
        return {k: (v[0], v[1], v[2], v[3]) for k, v in stats.items()}


def _bucket(stats: dict[str, list[int]], rule: str) -> list[int]:
    return stats.setdefault(rule, [0, 0, 0, 0])


def _tally(stats: dict[str, list[int]], actual: dict[str, int], rule: str, want: int) -> None:
    got = actual.get(rule, 0)
    _bucket(stats, rule)[0] += min(got, want)
    if got > want:
        _bucket(stats, rule)[1] += got - want
    if want > got:
        _bucket(stats, rule)[2] += want - got


def run_case(case: Case, rules_dir: Path) -> CaseResult:
    # D17: fixture paths live under /home/u; pin HOME so ~ expansion is deterministic.
    result = run_core(
        ["scan", str(case.events_path), "--rules", str(rules_dir), "--json"],
        extra_env={"HOME": "/home/u"},
    )
    if result.parsed is None:
        raise RuntimeError(f"case {case.name}: scan produced no JSON: {result.stderr}")
    counts = Counter(a.rule for a in result.parsed.alerts)
    high_fp = 0
    if case.kind == "benign":
        high_fp = sum(1 for a in result.parsed.alerts if a.severity == "high")
    return CaseResult(case, dict(counts), high_fp)


def run_eval(corpus_dir: Path, rules_dir: Path = Path("rules")) -> EvalReport:
    benign, malicious = load_corpus(corpus_dir)
    results = tuple(run_case(c, rules_dir) for c in (*benign, *malicious))
    benign_events = 0
    for r in results:
        if r.case.kind == "benign":
            benign_events += sum(1 for _ in r.case.events_path.open(encoding="utf-8"))
    high_fp_total = sum(r.high_fp for r in results)
    return EvalReport(results, high_fp_total, benign_events)


def print_report(report: EvalReport) -> None:
    print(f"benign events: {report.benign_events}  high-severity FPs: {report.high_fp_total}")
    header = "{:<24} {:>9} {:>7} {:>4} {:>4} {:>4} {:>10}".format(
        "rule", "precision", "recall", "tp", "fp", "fn", "benign-fp"
    )
    print(header)
    for rule, (tp, fp, fn, bfp) in sorted(report.precision_recall().items()):
        precision = tp / (tp + fp) if tp + fp else 1.0
        recall = tp / (tp + fn) if tp + fn else 1.0
        print(f"{rule:<24} {precision:>9.3f} {recall:>7.3f} {tp:>4} {fp:>4} {fn:>4} {bfp:>10}")
    for r in report.results:
        if r.case.kind == "benign" and r.actual:
            print(f"benign FP {r.case.name}: {r.actual}")


def main(corpus_dir: Path, rules_dir: Path = Path("rules")) -> int:
    report = run_eval(corpus_dir, rules_dir)
    print_report(report)
    if report.high_fp_total > 0:
        print("GATE FAILED: high-severity false positives on the benign corpus")
        return 1
    print("GATE PASSED: zero high-severity false positives on the benign corpus")
    return 0
