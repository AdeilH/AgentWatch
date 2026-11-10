"""Subprocess wrapper around the built `aw` core (spec section 11)."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Alert:
    rule: str
    severity: str
    tool: str
    summary: str
    why: str
    event_ts: int
    session: str
    detail: str


@dataclass(frozen=True)
class Score:
    band: str
    points: int
    session: str
    high: int
    low: int
    medium: int


@dataclass(frozen=True)
class ScanOutput:
    alerts: tuple[Alert, ...]
    score: Score


@dataclass(frozen=True)
class CoreResult:
    exit_code: int
    stdout: str
    stderr: str
    parsed: ScanOutput | None


def find_core_binary() -> Path:
    env = os.environ.get("AW_BIN")
    if env:
        return Path(env)
    candidate = Path(__file__).resolve().parent.parent.parent / "core" / "build" / "aw"
    if candidate.exists():
        return candidate
    raise FileNotFoundError("built aw binary not found; set AW_BIN or run `make build`")


def parse_scan_json(text: str) -> ScanOutput:
    data = json.loads(text)
    alerts = tuple(
        Alert(
            rule=a["rule"],
            severity=a["severity"],
            tool=a["tool"],
            summary=a["summary"],
            why=a["why"],
            event_ts=a["event_ts"],
            session=a["session"],
            detail=a["detail"],
        )
        for a in data["alerts"]
    )
    s = data["score"]
    score = Score(
        band=s["band"],
        points=s["points"],
        session=s["session"],
        high=s["counts"]["high"],
        low=s["counts"]["low"],
        medium=s["counts"]["medium"],
    )
    return ScanOutput(alerts, score)


def run_core(args: list[str], extra_env: dict[str, str] | None = None) -> CoreResult:
    """Run the core once; exit 1 means 'alerts found' and is not an error."""
    binary = find_core_binary()
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [str(binary), *args], capture_output=True, text=True, check=False, env=env
    )
    parsed = parse_scan_json(proc.stdout) if proc.stdout.strip() else None
    return CoreResult(proc.returncode, proc.stdout, proc.stderr, parsed)
