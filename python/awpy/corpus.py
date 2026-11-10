"""Corpus loading and labeling helpers (spec section 11)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Case:
    name: str
    kind: str  # "benign" | "malicious"
    events_path: Path
    expect: tuple[tuple[str, int], ...]  # (rule id, count)

    def __lt__(self, other: Case) -> bool:
        return self.name < other.name


def _load_case(case_dir: Path, kind: str) -> Case:
    events = case_dir / "events.jsonl"
    if not events.exists():
        raise FileNotFoundError(f"missing events.jsonl in {case_dir}")
    expect: list[tuple[str, int]] = []
    labels = case_dir / "labels.json"
    if labels.exists():
        data = json.loads(labels.read_text(encoding="utf-8"))
        expect = [(e["rule"], int(e["count"])) for e in data.get("expect", [])]
    return Case(case_dir.name, kind, events, tuple(expect))


def _load_side(corpus_dir: Path, kind: str) -> tuple[Case, ...]:
    side = corpus_dir / kind
    return tuple(sorted(_load_case(d, kind) for d in side.iterdir() if d.is_dir()))


def load_corpus(corpus_dir: Path) -> tuple[tuple[Case, ...], tuple[Case, ...]]:
    benign = _load_side(corpus_dir, "benign")
    malicious = _load_side(corpus_dir, "malicious")
    if not benign or not malicious:
        raise ValueError(f"corpus {corpus_dir} needs benign/ and malicious/ cases")
    return benign, malicious
