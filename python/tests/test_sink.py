"""Sink contract tests: record mapping, bulk shapes, and a live localhost HTTP
round trip against a recording server (no network beyond 127.0.0.1)."""

from __future__ import annotations

import http.server
import io
import json
import threading
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import unquote_plus

import pytest

from awpy.sink import (
    ClickHouseSink,
    ElasticsearchSink,
    ShipConfig,
    Shipper,
    audit_line_to_record,
    basic_auth,
    build_sinks,
    ch_row,
    es_bulk_body,
    parse_line,
    to_es_doc,
)


class RecordingHandler(http.server.BaseHTTPRequestHandler):
    received: list[tuple[str, str]] = []
    auth_headers: list[str] = []

    def do_POST(self) -> None:  # noqa: N802 (http.server naming)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        RecordingHandler.received.append((self.path, body))
        RecordingHandler.auth_headers.append(self.headers.get("Authorization", ""))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture()
def http_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RecordingHandler)
    RecordingHandler.received.clear()
    RecordingHandler.auth_headers.clear()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def event_record(pid: int = 4242) -> dict:
    return {
        "kind": "event",
        "ts": 1740823300,
        "session": "k-1",
        "source": "kernel",
        "tool": "exec",
        "command": "/usr/bin/printenv",
        "pid": pid,
        "proc": "printenv",
        "agent": "claude-main",
    }


def test_parse_line_accepts_kind_tagged_records_and_skips_junk() -> None:
    assert parse_line(json.dumps(event_record()))["kind"] == "event"
    assert parse_line("") is None
    assert parse_line("not json") is None
    assert parse_line('{"kind": 1}') is None  # kind must tag a JSON object
    assert parse_line('{"ts": 1}') is None  # no kind tag -> not telemetry


def test_to_es_doc_adds_kibana_time_field() -> None:
    doc = to_es_doc(event_record())
    assert doc["@timestamp"] == "2025-03-01T10:01:40Z"  # 1740823300 (matches C++ contract)
    assert doc["pid"] == 4242


def test_to_es_doc_falls_back_to_event_ts_for_alerts() -> None:
    alert = {
        **event_record(),
        "kind": "alert",
        "rule": "X",
        "event_ts": 1740823300,  # telemetry alerts carry event_ts, not ts
    }
    del alert["ts"]
    assert to_es_doc(alert)["@timestamp"] == "2025-03-01T10:01:40Z"
    assert ch_row(alert)["ts"] == "2025-03-01 10:01:40"


def test_audit_lines_ship_as_alert_records() -> None:
    """D35: hash-chained audit records become kind=alert docs, ts from event_ts."""
    audit_line = json.dumps(
        {
            "seq": 2,
            "prev": "a" * 64,
            "hash": "b" * 64,
            "alert": {
                "rule": "ENV_DUMP_EGRESS",
                "severity": "high",
                "tool": "exec",
                "summary": "environment dumped then sent",
                "why": "why",
                "event_ts": 1740823301,
                "session": "78814-471338",
                "detail": "curl (kernel)",
                "pid": 78816,
                "proc": "curl",
                "agent": "demo-agent",
            },
        }
    )
    record = parse_line(audit_line)
    assert record is not None
    assert record["kind"] == "alert"
    assert record["ts"] == 1740823301  # normalized from event_ts
    assert record["audit_seq"] == 2
    assert record["audit_hash"] == "b" * 64
    doc = to_es_doc(record)
    assert doc["@timestamp"] == "2025-03-01T10:01:41Z"
    row = ch_row(record)
    assert row["rule"] == "ENV_DUMP_EGRESS"
    assert row["pid"] == 78816
    # non-audit junk still skipped
    assert audit_line_to_record({"seq": 1}) is None
    assert audit_line_to_record({"alert": "not-a-dict"}) is None


def test_shipper_one_shot_ships_audit_file(tmp_path: Path) -> None:
    audit = tmp_path / "session.audit.jsonl"
    alert = {"rule": "R", "severity": "high", "event_ts": 1740823301, "session": "s"}
    audit.write_text(
        json.dumps({"seq": 1, "prev": "0" * 64, "hash": "h1", "alert": alert})
        + "\n"
        + json.dumps({"seq": 2, "prev": "h1", "hash": "h2", "alert": alert})
        + "\n"
    )
    stub = StubSink()
    Shipper(ShipConfig(telemetry=audit, follow=False), [stub]).run()
    shipped = [rec for batch in stub.batches for rec in batch]
    assert [r["kind"] for r in shipped] == ["alert", "alert"]
    assert shipped[0]["audit_seq"] == 1


def test_es_bulk_body_pairs_action_and_doc_lines() -> None:
    body = es_bulk_body([event_record()], "aw-2025.03.01")
    lines = body.strip().split("\n")
    assert len(lines) == 2
    action = json.loads(lines[0])
    assert action == {"index": {"_index": "aw-2025.03.01"}}
    assert json.loads(lines[1])["@timestamp"].endswith("Z")


def test_ch_row_maps_typed_columns_and_keeps_raw() -> None:
    row = ch_row(event_record())
    assert row["ts"] == "2025-03-01 10:01:40"
    assert row["pid"] == 4242
    assert row["kind"] == "event"
    assert row["proc"] == "printenv"
    assert json.loads(row["raw"])["command"] == "/usr/bin/printenv"


def test_elasticsearch_sink_installs_template_and_bulks(http_server) -> None:
    sink = ElasticsearchSink(http_server, "aw")
    sink.start()
    sink.send([event_record()])
    paths = [p for p, _ in RecordingHandler.received]
    assert paths == ["/_index_template/agentwatch", "/_bulk"]
    template = json.loads(RecordingHandler.received[0][1])
    assert template["index_patterns"] == ["aw-*"]
    props = template["template"]["mappings"]["properties"]
    assert props["agent"]["type"] == "keyword"
    bulk_body = RecordingHandler.received[1][1]
    assert '"_index":"aw-' in bulk_body.replace(" ", "")


def test_clickhouse_sink_creates_database_and_table(http_server) -> None:
    sink = ClickHouseSink(http_server, "agentwatch", "events")
    sink.start()
    paths = [unquote_plus(p) for p, _ in RecordingHandler.received]
    assert len(paths) == 2
    assert paths[0] == "/?query=CREATE DATABASE IF NOT EXISTS agentwatch"
    assert paths[1].startswith("/?query=CREATE TABLE IF NOT EXISTS agentwatch.events")
    assert "ENGINE = MergeTree ORDER BY (ts, session, pid)" in paths[1]
    assert ", raw String" in paths[1]


def test_clickhouse_insert_carries_json_each_row(http_server) -> None:
    sink = ClickHouseSink(http_server, "agentwatch", "events")
    sink.start()
    RecordingHandler.received.clear()
    sink.send([event_record()])
    path, body = RecordingHandler.received[-1]
    assert "INSERT INTO agentwatch.events FORMAT JSONEachRow" in unquote_plus(path)
    rows = [json.loads(line) for line in body.strip().split("\n")]
    assert rows[0]["pid"] == 4242
    assert rows[0]["kind"] == "event"


def test_build_sinks_uses_env_fallback_and_fails_without_any() -> None:
    cfg = ShipConfig(telemetry=Path("t.jsonl"))
    sinks = build_sinks(
        cfg, {"AGENTWATCH_ES_URL": "http://es:9200", "AGENTWATCH_CH_URL": "http://ch:8123"}
    )
    assert [type(s).__name__ for s in sinks] == ["ElasticsearchSink", "ClickHouseSink"]
    flags = ShipConfig(telemetry=Path("t.jsonl"), elasticsearch="http://es:9200")
    assert len(build_sinks(flags, {})) == 1  # flags win over empty env
    with pytest.raises(SystemExit):
        build_sinks(cfg, {})


def test_build_sinks_carries_credentials_from_env() -> None:
    cfg = ShipConfig(telemetry=Path("t.jsonl"))
    sinks = build_sinks(
        cfg,
        {
            "AGENTWATCH_ES_URL": "http://es:9200",
            "AGENTWATCH_ES_USER": "elastic",
            "AGENTWATCH_ES_PASSWORD": "secret",
            "AGENTWATCH_CH_URL": "http://ch:8123",
            "AGENTWATCH_CH_PASSWORD": "hunter2",
        },
    )
    assert sinks[0].auth == {"Authorization": basic_auth(("elastic", "secret"))["Authorization"]}
    assert sinks[1].auth == {  # CH user defaults to "default"
        "Authorization": basic_auth(("default", "hunter2"))["Authorization"]
    }
    plain = build_sinks(cfg, {"AGENTWATCH_ES_URL": "http://es:9200"})
    assert plain[0].auth == {}  # no credentials -> no header


def test_build_sinks_set_but_empty_vars_still_fall_back() -> None:
    """The watch env-file exports every var (D36) — empty must not shadow defaults."""
    sinks = build_sinks(
        ShipConfig(telemetry=Path("t.jsonl")),
        {
            "AGENTWATCH_CH_URL": "http://ch:8123",
            "AGENTWATCH_CH_USER": "",
            "AGENTWATCH_CH_PASSWORD": "",
            "AGENTWATCH_ES_URL": "http://es:9200",
            "AGENTWATCH_ES_USER": "",
            "AGENTWATCH_ES_PASSWORD": "",
        },
    )
    assert sinks[1].auth == {  # user fell back to "default"; empty password rides along
        "Authorization": basic_auth(("default", ""))["Authorization"]
    }
    assert sinks[1].database == "agentwatch"  # set-but-empty db falls back too
    empty = build_sinks(
        ShipConfig(telemetry=Path("t.jsonl"), ch_database=""),
        {"AGENTWATCH_CH_URL": "http://ch:8123"},
    )
    assert empty[0].database == "agentwatch"


def test_sinks_send_authorization_header_when_configured(http_server) -> None:
    es = ElasticsearchSink(http_server, "aw", ("elastic", "pw"))
    ch = ClickHouseSink(http_server, "agentwatch", "events", ("default", "pw"))
    es.send([event_record()])
    ch.send([event_record()])
    import base64

    assert RecordingHandler.auth_headers == [
        "Basic " + base64.b64encode(b"elastic:pw").decode(),
        "Basic " + base64.b64encode(b"default:pw").decode(),
    ]


class StubSink:
    def __init__(self, fail_start: Exception | None = None, fail_send: Exception | None = None):
        self.batches: list[list[dict]] = []
        self.started = False
        self.stopped = False
        self.fail_start = fail_start
        self.fail_send = fail_send

    def start(self) -> None:
        if self.fail_start:
            raise self.fail_start
        self.started = True

    def send(self, records: list[dict]) -> None:
        if self.fail_send:
            raise self.fail_send
        self.batches.append(records)

    def stop(self) -> None:
        self.stopped = True


def http_error(code: int) -> Exception:
    return HTTPError("http://x", code, "err", {}, io.BytesIO(b""))


def test_sink_start_auth_failure_disables_sink_but_ships_to_healthy_ones(tmp_path: Path) -> None:
    """D36: a 403 on start() drops that sink with a hint; the run continues (no crash)."""
    telemetry = tmp_path / "t.jsonl"
    telemetry.write_text(json.dumps(event_record()) + "\n")
    dead = StubSink(fail_start=http_error(403))
    good = StubSink()
    rc = Shipper(ShipConfig(telemetry=telemetry, follow=False), [dead, good]).run()
    assert rc == 0
    assert not dead.started
    shipped = [rec for batch in good.batches for rec in batch]
    assert shipped[0]["kind"] == "event"


def test_all_sinks_failing_start_returns_error(tmp_path: Path) -> None:
    telemetry = tmp_path / "absent.jsonl"
    dead1 = StubSink(fail_start=http_error(401))
    dead2 = StubSink(fail_start=http_error(403))
    rc = Shipper(ShipConfig(telemetry=telemetry, follow=False), [dead1, dead2]).run()
    assert rc == 2


def test_send_auth_failure_drops_batch_without_retries(tmp_path: Path) -> None:
    """401/403 mid-run are deterministic: drop immediately, keep the run alive."""
    telemetry = tmp_path / "t.jsonl"
    telemetry.write_text(json.dumps(event_record()) + "\n")
    good = StubSink()
    flaky = StubSink(fail_send=http_error(403))
    rc = Shipper(ShipConfig(telemetry=telemetry, follow=False), [flaky, good]).run()
    assert rc == 0
    assert flaky.batches == []
    assert len(good.batches) == 1


def test_shipper_one_shot_ships_events_and_skips_junk(tmp_path: Path) -> None:
    telemetry = tmp_path / "telemetry.jsonl"
    telemetry.write_text(
        json.dumps(event_record())
        + "\ngarbage line\n\n"
        + json.dumps({**event_record(), "kind": "alert", "rule": "X"})
        + "\n"
    )
    stub = StubSink()
    config = ShipConfig(telemetry=telemetry, follow=False)
    result = Shipper(config, [stub]).run()
    assert result == 0
    assert stub.started and stub.stopped
    shipped = [rec for batch in stub.batches for rec in batch]
    assert [r["kind"] for r in shipped] == ["event", "alert"]


def test_shipper_missing_file_in_one_shot_is_a_clean_noop(tmp_path: Path) -> None:
    stub = StubSink()
    config = ShipConfig(telemetry=tmp_path / "absent.jsonl", follow=False)
    Shipper(config, [stub]).run()
    assert stub.batches == []
    assert stub.stopped
