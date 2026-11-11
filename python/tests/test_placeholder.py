from __future__ import annotations

import awpy


def test_version_reads_shared_file() -> None:
    version_file = awpy.Path(__file__).resolve().parent.parent.parent / "VERSION"
    assert awpy.__version__ == version_file.read_text(encoding="utf-8").strip()
