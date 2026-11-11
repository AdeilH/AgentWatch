# AgentWatch observability stack

Elasticsearch + Kibana + ClickHouse for the telemetry that `aw kernel --telemetry`
emits (D32). Elasticsearch/Kibana are the first-class path; ClickHouse gets the
same records today, a frontend later.

```sh
docker compose -f docker/docker-compose.yml up -d
```

| service | url | purpose |
|---|---|---|
| Elasticsearch | http://localhost:9200 | document store the shipper bulk-indexes into |
| Kibana | http://localhost:5601 | dashboards over the events/alerts |
| ClickHouse | http://localhost:8123 | columnar store (SQL: `docker compose -f docker/docker-compose.yml exec clickhouse clickhouse-client`) |

**Local development only.** Security is disabled on Elasticsearch so the
shipper needs no credentials and Kibana opens straight into the UI — bind
firewalls accordingly; do not expose these ports beyond the machine.

## End-to-end

```sh
# 1. start the stack, wait for green
docker compose -f docker/docker-compose.yml up -d
curl -fs localhost:9200/_cluster/health | grep status

# 2. watch an agent with telemetry on (make watch does this automatically
#    when AGENTWATCH_ES_URL/AGENTWATCH_CH_URL are set)
sudo ./core/build/aw kernel --pid 1234:claude-main --verbose \
    --telemetry /tmp/aw.telemetry.jsonl --rules rules

# 3. ship it (follow mode; Ctrl-C when the watch session ends)
AGENTWATCH_ES_URL=http://localhost:9200 AGENTWATCH_CH_URL=http://localhost:8123 \
    ./.venv/bin/python -m awpy ship --telemetry /tmp/aw.telemetry.jsonl

# 4. Kibana: Stack Management -> Data Views -> create "aw-*" with @timestamp,
#    then Discover: every exec / connect / open, every alert, and the
#    end-of-session summary records, filterable by agent, proc and pid.
```

The shipper installs the `agentwatch` index template itself (`aw-*`, typed
fields for `agent`, `proc`, `pid`, `rule`, `severity`, `command`...), and on
first send creates the `agentwatch.events` ClickHouse table. Both steps are
idempotent, so re-running is safe. Hash-chained audit files
(`*.audit.jsonl`, including `aw scan` output) are accepted too and
auto-detected per line — backfill past sessions with the same command (D35).

## Environment variables

| variable | sink | default | meaning |
|---|---|---|---|
| `AGENTWATCH_ES_URL` | Elasticsearch | — | e.g. `http://localhost:9200` |
| `AGENTWATCH_ES_INDEX` | Elasticsearch | `aw` | index prefix (`aw-YYYY.MM.DD`) |
| `AGENTWATCH_ES_USER` / `AGENTWATCH_ES_PASSWORD` | Elasticsearch | — | basic auth (unset = anonymous, dev default) |
| `AGENTWATCH_CH_URL` | ClickHouse | — | e.g. `http://localhost:8123` |
| `AGENTWATCH_CH_DB` | ClickHouse | `agentwatch` | database (table: `events`) |
| `AGENTWATCH_CH_USER` / `AGENTWATCH_CH_PASSWORD` | ClickHouse | `default` / — | basic auth — must match `CLICKHOUSE_PASSWORD` of the container |

The compose stack sets `CLICKHOUSE_PASSWORD=agentwatch-dev` (overridable via
the `CLICKHOUSE_PASSWORD` env var) because the official image otherwise locks
user `default` to container-localhost — and connections through docker-proxy
arrive from the bridge gateway, not localhost, so the shipper gets 516
"Authentication failed" with no password set. Export
`AGENTWATCH_CH_PASSWORD=agentwatch-dev` (or your override) to match.

Credentials are read from the environment only — never CLI flags, which leak
through `/proc/<pid>/cmdline` (D34). If your stack was started with
`CLICKHOUSE_PASSWORD`, export `AGENTWATCH_CH_PASSWORD` to the same value and
the shipper authenticates.

`make watch` picks these up automatically: when either URL is set it spawns the
shipper alongside the sensor and stops it on exit. Every record carries
`kind` (`event` / `alert` / `summary`), so Kibana filters can separate the
three, and the `agent` field is the user-assigned label (`--pid pid:name` /
`--name`), while `proc` is the kernel-truth process name.
