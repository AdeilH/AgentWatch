"""Pluggable telemetry sinks (D32): tail the `aw kernel --telemetry` JSONL and
ship every event, alert and session summary to Elasticsearch and/or ClickHouse.
Hash-chained audit files (`*.audit.jsonl`, incl. `aw scan` output) are accepted
too and auto-detected per line (D35) — backfilling Kibana from past sessions.

stdlib-only (urllib.request), matching the awpy zero-runtime-deps contract.
Plugging a new backend means implementing the three-method Sink protocol and
adding one branch to build_sinks(); everything else (tail, batching, retries)
is shared. Delivery is at-least-once per sink: a failed batch is retried, so a
crash between two sinks can re-send to the healthy one.

Kibana: the ES sink installs the `agentwatch` index template (aw-*) at start,
so `aw-*` shows typed fields (agent, proc, pid, rule, severity, command...).
ClickHouse parity ships today; a CH frontend is deliberately deferred.
"""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from sys import stderr
from typing import IO, Protocol

POLL_SECS = 0.2
FLUSH_SECS = 1.0
RETRY_DELAYS = (0.25, 0.5, 1.0, 2.0)

ES_TEMPLATE = {
    "index_patterns": ["aw-*"],
    "template": {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "ts": {"type": "long"},
                "kind": {"type": "keyword"},
                "agent": {"type": "keyword"},
                "proc": {"type": "keyword"},
                "pid": {"type": "long"},
                "session": {"type": "keyword"},
                "source": {"type": "keyword"},
                "tool": {"type": "keyword"},
                "severity": {"type": "keyword"},
                "rule": {"type": "keyword"},
                "command": {
                    "type": "text",
                    "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
                },
                "path": {"type": "keyword"},
                "url": {"type": "keyword"},
                "detail": {"type": "text"},
                "summary": {"type": "text"},
                "why": {"type": "text"},
                "body_size": {"type": "long"},
            }
        }
    },
}

CH_DDL = (
    "CREATE TABLE IF NOT EXISTS {db}.{table} ("
    "ts DateTime, kind LowCardinality(String), agent String, proc String, pid UInt32, "
    "session String, source LowCardinality(String), tool LowCardinality(String), "
    "severity LowCardinality(String), rule String, command String, path String, url String, "
    "detail String, raw String"
    ") ENGINE = MergeTree ORDER BY (ts, session, pid)"
)


def iso_utc(ts: int) -> str:
    return (
        datetime.fromtimestamp(int(ts), tz=UTC)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def parse_line(line: str) -> dict | None:
    """One input JSONL line -> record; None for blanks or junk (skipped).

    Accepts telemetry records (kind-tagged) and, for backfill, hash-chained
    audit records (D35: {"seq","prev","hash","alert":{...}} — the only
    artifact an `aw scan` session leaves behind).
    """
    line = line.strip()
    if not line:
        return None
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(record, dict):
        return None
    if isinstance(record.get("kind"), str):
        return record
    return audit_line_to_record(record)


def audit_line_to_record(record: dict) -> dict | None:
    """Audit-chain line -> kind=alert record; chain fields ride as audit_*."""
    alert = record.get("alert")
    if not isinstance(alert, dict):
        return None
    out = dict(alert)
    out["kind"] = "alert"
    out.setdefault("ts", alert.get("event_ts") or 0)  # alerts pre-D32 carry event_ts only
    for key in ("seq", "prev", "hash"):
        if key in record:
            out[f"audit_{key}"] = record[key]
    return out


def record_ts(record: dict) -> int:
    """Canonical epoch for a record: ts, falling back to alert event_ts."""
    return int(record.get("ts") or record.get("event_ts") or 0)


def http_post(url: str, body: str, headers: dict[str, str], timeout: float = 5.0) -> str:
    req = urllib.request.Request(url, data=body.encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8")


def basic_auth(credentials: tuple[str, str] | None) -> dict[str, str]:
    """Authorization header for a (user, password) pair; empty when unset (D34)."""
    if not credentials or not credentials[0]:
        return {}
    token = base64.b64encode(f"{credentials[0]}:{credentials[1]}".encode()).decode("ascii")
    return {"Authorization": f"Basic {token}"}


def is_auth_error(exc: Exception) -> bool:
    """401/403 are deterministic — never worth retrying (D36)."""
    return isinstance(exc, urllib.error.HTTPError) and exc.code in (401, 403)


AUTH_HINT = (
    "credentials rejected — export AGENTWATCH_CH_PASSWORD (and AGENTWATCH_CH_USER if not "
    "'default') / AGENTWATCH_ES_USER + AGENTWATCH_ES_PASSWORD to match the stack"
)


class Sink(Protocol):
    """A telemetry destination. start() once, send() per batch, stop() at exit."""

    def start(self) -> None: ...

    def send(self, records: list[dict]) -> None: ...

    def stop(self) -> None: ...


def to_es_doc(record: dict) -> dict:
    """ES doc = record + @timestamp (Kibana's default time field)."""
    doc = dict(record)
    doc["@timestamp"] = iso_utc(record_ts(record))
    return doc


def es_bulk_body(records: list[dict], index: str) -> str:
    parts = []
    for record in records:
        parts.append(json.dumps({"index": {"_index": index}}))
        parts.append(json.dumps(to_es_doc(record)))
    return "\n".join(parts) + "\n"


def ch_row(record: dict) -> dict:
    """Typed columns for queries + the full record as raw JSON (CH parity)."""
    return {
        "ts": iso_utc(record_ts(record)).replace("T", " ").replace("Z", ""),
        "kind": str(record.get("kind", "")),
        "agent": str(record.get("agent", "")),
        "proc": str(record.get("proc", "")),
        "pid": int(record.get("pid") or 0),
        "session": str(record.get("session", "")),
        "source": str(record.get("source", "")),
        "tool": str(record.get("tool", "")),
        "severity": str(record.get("severity", "")),
        "rule": str(record.get("rule", "")),
        "command": str(record.get("command", "")),
        "path": str(record.get("path", "")),
        "url": str(record.get("url", "")),
        "detail": str(record.get("detail", "")),
        "raw": json.dumps(record, sort_keys=True),
    }


class ElasticsearchSink:
    """Bulk-indexes into {index}-YYYY.MM.DD; installs the mapping template once."""

    def __init__(
        self, url: str, index: str = "aw", credentials: tuple[str, str] | None = None
    ) -> None:
        self.url = url.rstrip("/")
        self.index = index
        self.auth = basic_auth(credentials)

    def start(self) -> None:
        http_post(
            f"{self.url}/_index_template/agentwatch",
            json.dumps(ES_TEMPLATE),
            {"Content-Type": "application/json", **self.auth},
        )

    def send(self, records: list[dict]) -> None:
        day = datetime.now(UTC).strftime("%Y.%m.%d")
        body = es_bulk_body(records, f"{self.index}-{day}")
        http_post(f"{self.url}/_bulk", body, {"Content-Type": "application/x-ndjson", **self.auth})

    def stop(self) -> None:
        return None


class ClickHouseSink:
    """JSONEachRow inserts into a wide MergeTree table (no CH frontend yet)."""

    def __init__(
        self,
        url: str,
        database: str = "agentwatch",
        table: str = "events",
        credentials: tuple[str, str] | None = None,
    ) -> None:
        self.url = url.rstrip("/")
        self.database = database
        self.table = table
        self.auth = basic_auth(credentials)

    def _query(self, query: str, body: str = "") -> str:
        url = f"{self.url}/?query={urllib.parse.quote(query)}"
        return http_post(url, body, {"Content-Type": "text/plain", **self.auth})

    def start(self) -> None:
        self._query(f"CREATE DATABASE IF NOT EXISTS {self.database}")
        self._query(CH_DDL.format(db=self.database, table=self.table))

    def send(self, records: list[dict]) -> None:
        rows = "\n".join(json.dumps(ch_row(record)) for record in records)
        query = f"INSERT INTO {self.database}.{self.table} FORMAT JSONEachRow"
        self._query(query, rows)

    def stop(self) -> None:
        return None


@dataclass
class ShipConfig:
    telemetry: Path
    elasticsearch: str | None = None
    es_index: str = "aw"
    clickhouse: str | None = None
    ch_database: str = "agentwatch"
    ch_table: str = "events"
    batch_size: int = 50
    follow: bool = True
    # D34: credentials come from env (AGENTWATCH_ES_USER/_PASSWORD,
    # AGENTWATCH_CH_USER/_PASSWORD) — never CLI flags, which leak via /proc.
    es_user: str = ""
    es_password: str = ""
    ch_user: str = ""
    ch_password: str = ""


def build_sinks(config: ShipConfig, environ: Mapping[str, str] | None = None) -> list[Sink]:
    """Flags win over env (AGENTWATCH_ES_URL / AGENTWATCH_CH_URL / ..._INDEX / ..._CH_DB)."""
    env = os.environ if environ is None else environ
    sinks: list[Sink] = []
    es_url = config.elasticsearch or env.get("AGENTWATCH_ES_URL")
    if es_url:
        es_index = config.es_index or env.get("AGENTWATCH_ES_INDEX", "aw")
        es_creds = (
            config.es_user or env.get("AGENTWATCH_ES_USER", ""),
            config.es_password or env.get("AGENTWATCH_ES_PASSWORD", ""),
        )
        sinks.append(ElasticsearchSink(es_url, es_index, es_creds if es_creds[0] else None))
    ch_url = config.clickhouse or env.get("AGENTWATCH_CH_URL")
    if ch_url:
        db = config.ch_database or env.get("AGENTWATCH_CH_DB", "agentwatch")
        # `or`-chains, not get(key, default): the env-file export sets every var
        # (possibly empty), and set-but-empty must still fall back to "default".
        ch_creds = (
            config.ch_user or env.get("AGENTWATCH_CH_USER") or "default",
            config.ch_password or env.get("AGENTWATCH_CH_PASSWORD") or "",
        )
        sinks.append(ClickHouseSink(ch_url, db, config.ch_table, ch_creds if ch_creds[0] else None))
    if not sinks:
        raise SystemExit(
            "ship: no sink configured — pass --elasticsearch/--clickhouse or set "
            "AGENTWATCH_ES_URL / AGENTWATCH_CH_URL"
        )
    return sinks


@dataclass
class Shipper:
    """Tails the telemetry file and fans every parsed record out to the sinks."""

    config: ShipConfig
    sinks: list[Sink]
    out: object = stderr
    shipped: int = 0
    skipped: int = 0
    batch: list[dict] = field(default_factory=list)

    def run(self) -> int:
        self.sinks = [sink for sink in self.sinks if self._start(sink)]
        if not self.sinks:
            print("ship: every sink failed to start — nothing shipped", file=self.out)
            return 2
        try:
            self._tail()
        except KeyboardInterrupt:
            print("ship: interrupted — flushing", file=self.out)
        finally:
            self._flush()
            for sink in self.sinks:
                sink.stop()
        print(
            f"ship: {self.shipped} shipped, {self.skipped} skipped lines "
            f"({', '.join(type(s).__name__ for s in self.sinks)})",
            file=self.out,
        )
        return 0

    def _start(self, sink: Sink) -> bool:
        """Start one sink; a failure disables it instead of killing the run (D32)."""
        name = type(sink).__name__
        for delay in RETRY_DELAYS:
            try:
                sink.start()
                return True
            except (urllib.error.URLError, OSError) as exc:
                if is_auth_error(exc):
                    print(f"ship: {name} {exc} — {AUTH_HINT}; sink disabled for this run",
                          file=self.out)
                    return False
                print(f"ship: {name} not ready ({exc}); retrying in {delay}s", file=self.out)
                time.sleep(delay)
        print(f"ship: {name} unreachable — disabled for this run", file=self.out)
        return False

    def _await_file(self) -> bool:
        """Wait for the telemetry file; False = give up (missing in one-shot mode)."""
        path = self.config.telemetry
        while not path.exists():
            if not self.config.follow:
                print(f"ship: telemetry file not found: {path}", file=self.out)
                return False
            time.sleep(POLL_SECS)
        return True

    def _tail(self) -> None:
        if not self._await_file():
            return
        path = self.config.telemetry
        idle_since: float | None = None
        with path.open("r", encoding="utf-8") as fh:
            while True:
                line = fh.readline()
                if line:
                    idle_since = None
                    self._absorb(line)
                    continue
                if not self.config.follow:  # one-shot: EOF ships the remainder
                    return
                if self._truncated(path, fh):
                    fh.seek(0)
                    continue
                now = time.monotonic()
                if self.batch and idle_since is None:
                    idle_since = now
                if self.batch and idle_since is not None and now - idle_since >= FLUSH_SECS:
                    self._flush()
                    idle_since = None
                time.sleep(POLL_SECS)

    @staticmethod
    def _truncated(path: Path, fh: IO[str]) -> bool:
        try:
            return path.stat().st_size < fh.tell()
        except FileNotFoundError:
            return False

    def _absorb(self, line: str) -> None:
        record = parse_line(line)
        if record is None:
            self.skipped += 1
            return
        self.batch.append(record)
        if len(self.batch) >= self.config.batch_size:
            self._flush()

    def _flush(self) -> None:
        if not self.batch:
            return
        pending = self.batch
        self.batch = []
        for sink in self.sinks:  # per-sink retry: one down sink never duplicates another
            self._send_with_retry(sink, pending)
        self.shipped += len(pending)

    def _send_with_retry(self, sink: Sink, records: list[dict]) -> None:
        name = type(sink).__name__
        for delay in RETRY_DELAYS:
            try:
                sink.send(records)
                return
            except (urllib.error.URLError, OSError) as exc:  # HTTPError subclasses URLError
                if is_auth_error(exc):
                    print(f"ship: {name} {exc} — {AUTH_HINT}; dropped {len(records)} records",
                          file=self.out)
                    return
                print(f"ship: {name} failed ({exc}); retrying in {delay}s", file=self.out)
                time.sleep(delay)
        print(f"ship: {name} unreachable — dropped {len(records)} records", file=self.out)


def main(config: ShipConfig) -> int:
    return Shipper(config, build_sinks(config)).run()
