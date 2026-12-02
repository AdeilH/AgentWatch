# AgentWatch — build and workflow entry points.
#
# All heavy lifting lives in core/CMakeLists.txt (C++ + BPF) and
# python/pyproject.toml (tooling); these targets are thin wrappers so the
# same commands work from a fresh clone. Default entry points:
#   make build   — configure + compile everything (run first)
#   make test    — the two test suites
#   make check   — validate the shipped ruleset
#   make demo    — the end-to-end story (see demo/DEMO.md)
#   make stack   — the observability stack (docker/README.md)
#   make ship    — tail a --telemetry file into Elasticsearch/ClickHouse

.PHONY: build fmt lint test check eval demo demo-kernel demo-block demo-shim shims exfil-demo watch e2e-kernel stack stack-down ship

# awpy resolves its imports relative to the repo, and pytest/ruff live in
# the project venv — put both on PATH for every Python target below.
PATH := $(CURDIR)/.venv/bin:$(PATH)

# Configure with the release preset (clang-18) and build the core binary
# plus, when libbpf is present, kernel/sensor.bpf.o.
build:
	cmake -S core -B core/build --preset release && cmake --build core/build

# Format gate (CI parity): fails if any source file is not clang-formatted.
fmt:
	cd core && find src tests -name '*.?pp' -exec clang-format-18 --dry-run -Werror {} +

# Lint: clang-tidy best-effort (|| true — advisory only) + strict ruff.
lint:
	cmake --build core/build --target tidy || true
	ruff check python

# Run both suites: C++ unit/contract tests via ctest, Python via pytest.
test:
	ctest --test-dir core/build --output-on-failure
	pytest python -q

# nginx -t style ruleset validation: parse + validate every rules/*.aw file.
check:
	./core/build/aw check rules

# Labeled-corpus evaluation: per-rule precision/recall + the quality gate
# (zero high-severity false positives on the benign corpus). Exit 1 on gate failure.
eval:
	PYTHONPATH=$(CURDIR)/python $(CURDIR)/.venv/bin/python -m awpy eval corpus

# Terminal red-team demo (any OS): scan, verify audit chain, live-rule beat.
demo:
	PYTHONPATH=$(CURDIR)/python $(CURDIR)/.venv/bin/python -m awpy demo

# Kernel demo (Linux, root): catch the fake agent from pure syscall truth.
# HOME is pointed at demo/kernel/fakehome so nothing real is touched (D5).
# Exit 1 means "alerts found" — the point of the demo — so treat it as success;
# only 2 (usage/IO/privileges) is a real failure.
demo-kernel:
	sudo env HOME=$(CURDIR)/demo/kernel/fakehome $(CURDIR)/core/build/aw kernel --run bash demo/kernel/fake-agent.sh || test $$? -eq 1

# Block demo (D39, Linux, root): the agent's rm attempt must fail — refused
# by the bpf LSM deny map when enabled, best-effort SIGKILL otherwise.
# The deny list comes from rules/blocked-commands (auto-loaded). Exit 1 means
# the COMMAND_BLOCKED alert fired — the point of the demo.
demo-block:
	sudo env HOME=$(CURDIR)/demo/kernel/fakehome $(CURDIR)/core/build/aw kernel --run bash demo/kernel/blocked-agent.sh || test $$? -eq 1

# Shim demo (D41, Linux, root): same blocked rm, but the deny list is
# intercepted by generated PATH shims — the agent sees a readable
# "agentwatch: BLOCKED ..." denial and exit 126 instead of bare EPERM/137,
# while COMMAND_BLOCKED still fires (the sensor flags the shim exec itself).
# The shim dir string must match between PATH and --shim-dir (lexical keys).
demo-shim:
	PYTHONPATH=$(CURDIR)/python $(CURDIR)/.venv/bin/python -m awpy shims --rules $(CURDIR)/rules --out $(CURDIR)/demo/kernel/shims
	sudo env HOME=$(CURDIR)/demo/kernel/fakehome PATH="$(CURDIR)/demo/kernel/shims:$$PATH" \
		$(CURDIR)/core/build/aw kernel --shim-dir $(CURDIR)/demo/kernel/shims \
		--run bash demo/kernel/blocked-agent.sh || test $$? -eq 1

# Message shims for a real agent (D41/D43): generates deny + arg-pattern
# shims into OUT (default ~/.agentwatch/bin) from the repo rules. Launch the
# agent with PATH=<OUT>:$PATH and attach with --shim-dir <OUT> — the same
# string in all three places.
OUT ?= $(HOME)/.agentwatch/bin
RULES ?= $(CURDIR)/rules
shims:
	PYTHONPATH=$(CURDIR)/python $(CURDIR)/.venv/bin/python -m awpy shims --rules $(RULES) --out $(OUT)

# Full exfil demo, one command, all on this machine (D24): collector +
# kernel sensor + agent; prints alerts and the captured payload.
exfil-demo:
	sudo bash demo/kernel/exfil-demo.sh

# Interactive attach (D26): list processes using network ports, pick one,
# set watch port(s) (default 9999), and the sensor attaches to that pid.
# NOT wrapped in sudo: the script self-elevates so sink env vars (D36)
# survive into the root shell via its env-file handoff.
# sink env is forwarded by the script through its sudo env-file (D37)
watch:
	AGENTWATCH_ES_URL=$(ES_URL) AGENTWATCH_CH_URL=$(CH_URL) \
	AGENTWATCH_CH_USER=$(CH_USER) AGENTWATCH_CH_PASSWORD=$(CH_PASSWORD) \
	AGENTWATCH_ES_USER=$(ES_USER) AGENTWATCH_ES_PASSWORD=$(ES_PASSWORD) \
	bash tools/watch-agent.sh

# Root-gated e2e assertion (§12.9): runs demo/kernel/e2e.sh only when
# AGENTWATCH_KERNEL_E2E=1; otherwise prints "skipped: no CAP_BPF" and exits 0.
e2e-kernel:
	@if [ "$$AGENTWATCH_KERNEL_E2E" = "1" ]; then bash demo/kernel/e2e.sh; else echo "skipped: no CAP_BPF (set AGENTWATCH_KERNEL_E2E=1)"; fi

# Observability stack (D33): Elasticsearch + Kibana + ClickHouse, dev mode.
# Kibana lands on http://localhost:5601 (data view over aw-*).
stack:
	docker compose -f docker/docker-compose.yml up -d

stack-down:
	docker compose -f docker/docker-compose.yml down

# Ship a --telemetry JSONL (or an *.audit.jsonl backfill, D35) to the sinks:
# make ship TELEMETRY=<file> [ES_URL=..] [CH_URL=..] [FOLLOW=0]
# Follows the file until interrupted (run alongside a watch session);
# FOLLOW=0 ships to EOF and exits — use it to backfill finished sessions.
# --- sink defaults (local dev; D30 stack runs ES:9200 / CH:8123 via make stack) ---
# Precedence: command line (ES_URL=..) > AGENTWATCH_* environment > defaults here.
# An explicitly empty command-line value (ES_URL=) disables that sink.
CLICKHOUSE_PASSWORD ?= agentwatch-dev   # must match docker-compose CLICKHOUSE_PASSWORD
ES_URL ?= $(AGENTWATCH_ES_URL)
CH_URL ?= $(AGENTWATCH_CH_URL)
CH_USER ?= $(AGENTWATCH_CH_USER)
CH_PASSWORD ?= $(AGENTWATCH_CH_PASSWORD)
ES_USER ?= $(AGENTWATCH_ES_USER)
ES_PASSWORD ?= $(AGENTWATCH_ES_PASSWORD)
ifneq ($(origin ES_URL),command line)
ifeq ($(strip $(ES_URL)),)
ES_URL := http://127.0.0.1:9200
endif
endif
ifneq ($(origin CH_URL),command line)
ifeq ($(strip $(CH_URL)),)
CH_URL := http://127.0.0.1:8123
endif
endif
ifneq ($(origin CH_USER),command line)
ifeq ($(strip $(CH_USER)),)
CH_USER := default
endif
endif
ifneq ($(origin CH_PASSWORD),command line)
ifeq ($(strip $(CH_PASSWORD)),)
CH_PASSWORD := $(CLICKHOUSE_PASSWORD)
endif
endif
TELEMETRY ?=
FOLLOW ?= 1
ship:
	@test -n "$(TELEMETRY)" || { echo "usage: make ship TELEMETRY=<file> [ES_URL=..] [CH_URL=..] [FOLLOW=0]"; exit 2; }
	@test -n "$(ES_URL)$(CH_URL)" || { echo "no sink: set ES_URL and/or CH_URL (e.g. ES_URL=http://localhost:9200)"; exit 2; }
	AGENTWATCH_ES_URL=$(ES_URL) AGENTWATCH_CH_URL=$(CH_URL) \
	AGENTWATCH_CH_USER=$(CH_USER) AGENTWATCH_CH_PASSWORD=$(CH_PASSWORD) \
	AGENTWATCH_ES_USER=$(ES_USER) AGENTWATCH_ES_PASSWORD=$(ES_PASSWORD) \
	PYTHONPATH=$(CURDIR)/python \
		$(CURDIR)/.venv/bin/python -m awpy ship --telemetry $(TELEMETRY) $(if $(filter 0,$(FOLLOW)),--no-follow,)
