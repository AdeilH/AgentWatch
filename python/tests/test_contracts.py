from __future__ import annotations

import json

from awpy.core import parse_scan_json


def test_contract_alerts_load_into_dataclasses(repo) -> None:
    alerts = json.loads((repo / "contracts" / "alerts.out.json").read_text())
    score = json.loads((repo / "contracts" / "score.out.json").read_text())
    out = parse_scan_json(json.dumps({"alerts": alerts, "score": score}))
    expected_rules = {"SECRETS_FILE_READ", "ENV_DUMP_EGRESS", "SSH_PERSISTENCE"}
    assert {a.rule for a in out.alerts} == expected_rules
    assert all(a.why for a in out.alerts)
    assert out.score.session == "abc123"


def test_contract_audit_is_present(repo) -> None:
    lines = (repo / "contracts" / "audit.out.jsonl").read_text().strip().split("\n")
    records = [json.loads(line) for line in lines]
    assert [r["seq"] for r in records] == [1, 2, 3]
    assert records[0]["prev"] == "0" * 64
    assert records[1]["prev"] == records[0]["hash"]
