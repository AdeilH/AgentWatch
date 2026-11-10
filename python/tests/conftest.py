"""Shared helpers: single event-builder used by every test."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent.parent


def make_event(
    ts: int, session: str, tool: str, source: str = "transcript", **fields: object
) -> str:
    event = {"ts": ts, "session": session, "source": source, "tool": tool, **fields}
    return json.dumps(event, sort_keys=True)


@pytest.fixture()
def repo() -> Path:
    return REPO


@pytest.fixture()
def aw_bin(repo: Path) -> Path:
    return repo / "core" / "build" / "aw"
