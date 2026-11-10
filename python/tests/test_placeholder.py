from __future__ import annotations

import awpy


def test_version_reads_shared_file() -> None:
    assert awpy.__version__ == "0.1.0"
