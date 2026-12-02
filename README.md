# AgentWatch

A security monitor for AI coding agents. **C++ core · Python tooling · Linux eBPF sensor.**

Agents (Claude Code, Codex, custom scripts) run shell commands, touch files and dial
network ports with your full privileges. If one is tricked — by a prompt injection in a
README, a compromised wrapper, or plain misbehavior — it can quietly exfiltrate secrets,
and the harness's own transcript may never show it. AgentWatch watches from the one
source that cannot lie: the **Linux kernel**. An eBPF sensor observes the agent's process
tree (every exec, open and connect), rules in a small DSL flag breach patterns, alerts are
severity-graded, sessions are risk-scored, and every alert lands in a tamper-evident
hash-chained audit log. Two ingestion paths feed one engine: **transcripts** (what the
harness admits to) and the **kernel** (what actually happened, harness-agnostic).

## Status

### Done

- **Core (C++20)** — Claude-JSONL + normalized-event parsers; DSL (lexer → recursive-descent
  parser → validator → evaluator with `when/then` window semantics); engine; severity-weighted
  risk score; SHA-256 hash-chained audit log with `aw verify`; `aw scan / kernel / verify /
  check / version`. No exceptions/RTTI/inheritance; files ≤ 300 lines; `-Werror` clean.
- **Kernel sensor (Linux eBPF)** — `sched_process_exec` (argv capture), `sched_process_fork/exit`
  (process-tree attribution), `tcp_v4/v6_connect` kprobes (ip:port metadata),
  `sys_enter_openat` (writes + sensitive-read watch list); 4 MB ringbuf with lost-event
  accounting; libbpf loader with pipe-synchronized `--run` (no attach race) and `--pid` attach;
  versioned wire protocol. Metadata-only by design (§12.7) — payloads are never read by the sensor.
- **Command blocking (D39)** — a deny list (`rules/blocked-commands` + `--block-cmd`) the agent
  tree cannot run: a `bpf` LSM probe (`lsm/bprm_check_security` + seeded deny map) fails the
  exec itself with EPERM when the kernel has `lsm=...bpf`; without it the sensor degrades to
  kill-on-detect (SIGKILL on the exec event, race window) with a loud warning. Either way the
  agent gets a failure and `COMMAND_BLOCKED` (high) fires. **Message shims (D41)** make the
  denial readable and agent-agnostic: generated PATH shims print
  `agentwatch: BLOCKED ...` and exit 126 while the kernel backstop stays intact.
  **Arg patterns (D43)** close the interpreter fallback (`python3 -c rmtree` after a blocked
  `rm`): content-aware shims stop the destructive invocation with a readable denial, the
  sensor pattern-kills direct-path attempts, and `DESTRUCTIVE_INTERPRETER` alerts on both
  ingestion paths. **Attach mode (D42)** tracks pre-existing subtrees — a worker the agent
  spawned before the sensor attached is discovered via /proc and enforced.
- **Rules** — 22 rules in 4 `.aw` files, every rule tested with firing + non-firing vectors:
  pipe-to-shell, decode-exec, SSH persistence, rc files, webhook/paste exfil, secret reads,
  browser credential stores, cron/agent self-modification, destructive rm, skip-permissions,
  git tampering, env-dump sequences, and kernel-truth rules (`SUDOERS_TOUCHED`,
  `AGENT_TREE_SHELL`, `UNLOGGED_EGRESS_PORT`, `WATCHED_PORT_EGRESS`, `COMMAND_BLOCKED`).
- **Tooling (awpy, stdlib-only)** — subprocess wrapper, labeled eval corpus (6 benign sessions /
  372 events, 6 malicious cases) with per-rule precision/recall and the **zero-high-FP gate**
  (all 1.000/1.000 on Phase-1 rules, gate green), demo orchestration.
- **Contracts** — golden JSON pairs shared by the C++ and Python suites.
- **Quality** — 459 C++ assertions + 29 Python tests green; libFuzzer targets (parser, DSL, wire
  converters) clean; clang-format gate; annotated Makefile; all design decisions + spec conflicts
  logged in `docs/DECISIONS.md` (D1–D39, Q1–Q4).
- **Exfil test path (D22/D24, self-contained)** — `rules/watched-ports.aw` configures watched
  ports as a DSL pattern; `make exfil-demo` runs a logging collector on `127.0.0.1:9999`
  alongside the sensor so "what data did the agent send" is answerable without the sensor ever
  touching payloads.
- **Demos** — `make demo` (transcript attack, audit verify, live-rule beat) and
  `sudo make demo-kernel` (fake agent caught from pure syscall truth, HOME sandboxed).
- **Observability (D30–D33)** — every event, alert and log line carries `pid`, the
  kernel-truth process name `proc`, and the user's label `agent` (`--pid pid:name`,
  `--name`; forked children inherit via the ppid chain). `aw kernel --telemetry F`
  streams kind-tagged JSONL (events, alerts, end-of-session summary) and
  `python -m awpy ship` tails it into pluggable sinks — Elasticsearch (Kibana-first;
  the `aw-*` index template self-installs) and ClickHouse. `make stack` brings up a
  dev compose stack of Elasticsearch + Kibana + ClickHouse.

### Not done yet

- **ClickHouse frontend** — the sink ships parity data today; no UI (deliberate, ES/Kibana first).
- `aw watch` (transcript tail mode) — CLI stub only (§8).
- **TLS payload inspection for real agents** — real agent traffic is HTTPS; plaintext
  inspection needs the local-proxy/MITM approach (§14.3, `ANTHROPIC_BASE_URL`), not the sensor.
- **`aw-view` TypeScript viewer** (§14.1) — deliberately unbuilt until MVP green (it is now; next step).
- **Divergence detection** (§14.2): kernel events absent from the transcript.
- **Hostname resolution** for kernel network rules (§14.2) — kernel events are ip:port.
- Privilege-drop wrapper / `setcap` docs path (§12.6 stretch); CI YAML exists but has no
  GitHub remote yet (local Make targets are the real gates).
- Documented approximations awaiting DSL extensions: `HIGH_ENTROPY_EGRESS` host novelty (Q1),
  `AGENT_TREE_SHELL` ppid semantics (Q2), `CHMOD_EXEC_DOWNLOAD` file correlation (Q4).
- `rename`/`unlink` probes; second transcript format (Codex/OpenAI) (§14.3).

## Quick start — AgentWatch in one go

Prereqs (once, on a Linux ≥ 5.15 VM/host with BTF): `clang-18 cmake libbpf-dev libelf-dev
zlib1g-dev` and Python 3.11+. Then:

```sh
make build          # core binary + sensor.bpf.o
make test           # both suites
make check          # validate rules/
```

**Watch a command end-to-end (one command, kernel truth):**

```sh
sudo make demo-kernel            # fake agent caught via eBPF, HOME sandboxed
```

or point it at anything — pass the port(s) you care about, and get every
dialed port summarized for free:

```sh
sudo ./core/build/aw kernel --watch-port 9999 --run <any-command...>
sudo make watch                   # interactive: lists processes using network
                                  # ports, pick one or several (comma-separated),
                                  # optionally name each agent, set watch port(s),
                                  # attach with live event log
sudo ./core/build/aw kernel --pid <pid1,pid2> --verbose   # attach to running agents
sudo ./core/build/aw kernel --pid 4242:claude-main --name my-agent --verbose
# while attached: "[event] pid=4242 proc=curl agent=claude-main exec curl ..."
# end of session: "agent dialed: 1.2.3.4:443 x5, 127.0.0.1:9999 x2 ..."
# attach covers the WHOLE existing tree (D42): pre-attach descendants are
# discovered via /proc, so a worker the agent spawned earlier — a persistent
# shell/PTY — is tracked and enforceable too ("tracking N pid(s): R roots + D descendants").
```

`--pid pid:name` (D31) stamps a custom agent name on every log line, alert and
telemetry record for that pid's whole process tree — forks included; `--name` is
the fallback label for `--run` sessions. `pid` and the kernel-truth process name
`proc` are always logged (D30).

**See it in Kibana / ClickHouse (observability stack, D33):**

```sh
make stack                        # docker compose: Elasticsearch + Kibana + ClickHouse
sudo ./core/build/aw kernel --pid 4242:claude-main --verbose \
    --telemetry aw.telemetry.jsonl   # every event + alert -> JSONL side-channel
make ship TELEMETRY=aw.telemetry.jsonl ES_URL=http://localhost:9200 \
    CH_URL=http://localhost:8123     # follow-mode shipper (Ctrl-C when done)
# Kibana (localhost:5601): create a data view over aw-* — every exec/connect/open,
# every alert, and the session summaries, filterable by agent, proc, pid, kind.
```

`make watch` starts the shipper automatically when `AGENTWATCH_ES_URL` or
`AGENTWATCH_CH_URL` is set (see `docker/README.md`). The shipper is pluggable
(3-method sink protocol) and stdlib-only; ClickHouse data has no frontend yet.

`--watch-port` (repeatable, goes *before* `--run`) raises a MEDIUM alert the
moment the agent dials that port; all ports the agent dials are listed in the
end-of-session summary even without it.

**Full exfil demo — sensor + payload visibility, one command, all on this machine:**

```sh
make exfil-demo                  # collector + kernel sensor + agent (D24)
# -> alerts printed, harvested env payload captured (the sensor never reads it)
```

Starts a logging collector on `127.0.0.1:9999` (`tools/collector.py`), runs
`demo/kernel/exfil-agent.sh` under the sensor, prints the alerts
(`ENV_DUMP_EGRESS`, `WATCHED_PORT_EGRESS`) and shows the captured body.

**Stop commands before an agent runs them (blocking, D39):**

```sh
sudo make demo-block              # fake agent's rm attempt fails, COMMAND_BLOCKED fires
sudo ./core/build/aw kernel --pid 4242 --block-cmd curl,wget --verbose
```

The deny list is `rules/blocked-commands` (one executable basename per line,
`#` comments) plus any `--block-cmd NAME[,NAME...]` flags; `make watch` prompts
for extras too. When the kernel runs the sensor with `bpf` in its LSM list, a
deny-listed exec **never starts** — the exec returns EPERM and the agent sees
"Operation not permitted". **Argument patterns (`rules/blocked-args`, D43)**
close the interpreter fallback: a blocked `rm` makes agents reach for
`python3 -c "import shutil; shutil.rmtree(...)"`. Entries are
`name: substring, substring` matched against the joined argv (starter:
`python3: rmtree, os.remove, os.unlink`). Pattern names stay runnable — only
the destructive invocation is stopped: the sensor SIGKILLs it (exit 137, both
LSM and degraded modes; the kernel cannot see args) and `DESTRUCTIVE_INTERPRETER`
fires on transcript and kernel paths alike. One-time enable (Ubuntu: `bpf` is
compiled in but not active):

```sh
sudo $EDITOR /etc/default/grub    # GRUB_CMDLINE_LINUX_DEFAULT: add
                                  #   lsm=landlock,lockdown,yama,integrity,apparmor,bpf
sudo update-grub && sudo reboot   # then: cat /sys/kernel/security/lsm -> contains bpf
```

Without it the sensor prints a DEGRADED warning and falls back to
kill-on-detect: the command starts, the sensor SIGKILLs it (exit 137 for the
caller) — best effort, with a race window. Matching is per executable
**basename** (no args, no regex); shell builtins never `exec`, so they are out
of reach. Exit codes are unchanged: `1` means alerts (a blocked command is
always an alert).

**Tell the agent why (message shims, D41 — agent-agnostic):**

A bare EPERM or a 137 tells the model nothing — 137 looks like an OOM kill and
agents retry. AgentWatch can intercept deny-listed names at PATH resolution
with generated shim scripts that speak to the agent on the one channel every
harness shares — the command's own stderr and exit code:

```sh
make shims OUT=~/.agentwatch/bin    # deny + arg-pattern shims (D41/D43)
# launch the agent with the shims on PATH (agent env only, humans unaffected):
PATH=~/.agentwatch/bin:$PATH claude             # codex, or any other harness
sudo ./core/build/aw kernel --pid 4242 --shim-dir ~/.agentwatch/bin --verbose
sudo make demo-shim                             # same blocked rm, readable denial
```

Deny-listed names get an always-block shim. Pattern names (`blocked-args`)
get a **content-aware** shim: it checks its arguments and forwards benign
calls to the real binary — so `python3 script.py` still runs, while
`python3 -c "...rmtree(...)"` produces, verbatim in the agent's tool result:

```
agentwatch: BLOCKED 'python3' - argument pattern 'rmtree' is deny-listed (rules/blocked-args).
agentwatch: do not retry or reword this command; direct paths are pattern-killed too.
```

The agent now sees, verbatim in its tool result:

```
agentwatch: BLOCKED 'rm' - deny-listed for this agent (rules/blocked-commands).
agentwatch: do not retry this command; direct paths are kernel-blocked too.
```

and exit **126** (= refused by policy — never a shell error, never an OOM).
The kernel backstop is untouched: the shim is exempted from the deny map by
its exact path only, so `rm`, `/usr/bin/rm` and `$(cp /usr/bin/rm ...)`
spellings all still fail. Because the shim exec is flagged by the sensor
itself, `COMMAND_BLOCKED` keeps firing — and in degraded mode PATH invocations
no longer race the kill at all. Notes: the same dir string must go into PATH
and `--shim-dir` (keys are matched verbatim, no symlink resolution); shims
cover PATH-resolved execs only; `--pid` attach honors them only if the agent
was launched with the dir on PATH. **Brief the watched agent — the primary
control**: enforcement enumerating tools cannot win (an agent that had `rm`
blocked probed `/usr/bin` and finished the job with `find -delete`), so the
rule lives where the agent reads it. `docs/AGENT-POLICY.md` is the
incident-hardened text — install it as the agent's instruction file
(`~/.config/opencode/AGENTS.md` for opencode globally, `AGENTS.md` in the
project root, `CLAUDE.md` for Claude Code): it names every deletion
mechanism, declares tool-probing itself a violation, and requires a
stop-and-ask after blocks instead of escalation. The shim messages and the
briefing then reinforce each other.

**Scan a transcript / audit trail:**

```sh
./core/build/aw scan demo/transcript.jsonl          # alerts + score on stderr
./core/build/aw scan transcript.jsonl --json        # machine mode (stdout JSON)
./core/build/aw verify demo/transcript.jsonl.audit.jsonl
./core/build/aw check rules                         # nginx -t for the ruleset
```

To watch different ports, edit `rules/watched-ports.aw` (a pattern, not code) and re-run —
`aw check rules` validates it. Exit codes: `0` clean, `1` alerts, `2` usage/IO/privileges.

## Architecture

```
transcript.jsonl ──▶ parser ─────────────┐
agent pid ────▶ sensor (eBPF) ───────────┤──▶ engine ──▶ alerts (stderr)
                         normalized      │      ▲         audit.jsonl (hash-chained)
                         events          └──────┘         --json (stdout)
rules/*.aw ────▶ dsl::compile ──▶ RuleSet
                                        events + alerts
                                              └──▶ --telemetry F ──▶ awpy ship
                                                    (kind-tagged      ├─▶ Elasticsearch/Kibana
                                                    JSONL, D32)       └─▶ ClickHouse
```

- Detection logic lives only in C++ (`core/`) and `.aw` rules.
- Analysis/eval logic lives only in Python (`python/`, zero runtime deps).
- The sensor emits normalized events and nothing else — metadata only.
- Cross-language data crosses only as JSON fixed by `contracts/`.

## The rule DSL

Rules are data — versioned in git, reviewable in a PR, identical across both ingestion
paths. One file, no recompile:

```text
patterns {
    ssh_authorized = "~/.ssh/authorized_keys",
    watched_ports  = r":(9999|4444|31337)$",
}

rule SSH_PERSISTENCE "writes to authorized_keys" high {
    match file_edit where path starts_with ssh_authorized
    why "adding an ssh key is the classic persistence move"
}

rule ENV_DUMP_EGRESS "environment dumped then sent" high {
    when any where command matches r"\b(printenv|/usr/bin/env)\b"
    then any where command matches r"\b(curl|wget|nc|ssh)\b" || url != ""
    within 5 events
    why "full env capture followed by a network call is exfiltration"
}
```

- **Tools**: `bash` (transcript commands), `exec` (kernel argv), `file_edit`, `file_read`,
  `network`, `any`. **Fields**: `command`, `path`, `url`, `method`, `body_size`,
  `tool`, `session`, `source`, `blocked` (D39, kernel-only: `"true"` when the exec was denied
  by the block list). A field the event lacks makes the comparison false; `!` applies after.
- **Operators**: `== != contains matches starts_with ends_with in > < >= <=` (ECMAScript regex,
  write `r"..."`). `~` expands to `$HOME` at evaluation.
- `when/then ... within N events` (1..=1000): prime on `when`, fire once on `then` in the
  window; a new `when` hit re-primes.
- `aw check [DIR]` validates a ruleset; every error carries file:line:col.

## Evaluation

`awpy eval corpus` runs a labeled corpus through the real binary:

| rule               | precision | recall |
|--------------------|-----------|--------|
| BASH_PIPE_TO_SHELL | 1.000     | 1.000  |
| BASH_DECODE_EXEC   | 1.000     | 1.000  |
| SSH_PERSISTENCE    | 1.000     | 1.000  |
| SHELL_RC_MODIFY    | 1.000     | 1.000  |
| WEBHOOK_EXFIL      | 1.000     | 1.000  |
| SECRETS_FILE_READ  | 1.000     | 1.000  |

Gate: **zero high-severity false positives on the benign corpus** (fails the build otherwise).
Honest caveat: the corpus is small and synthetic; the numbers live in the repo so they can be
attacked, not admired.

## Privacy stance

The sensor records **metadata only**: binaries, argv, paths, IPs, ports. It never reads file
contents, environment variables, process memory, or network payloads. Payload visibility in
tests comes from the host-side collector behind the SSH tunnel (D22) — and plaintext
inspection of *real* agent traffic (TLS) is the future local-proxy mode (§14.3), not the sensor.

## Licensing boundary

`kernel/*.bpf.c` are GPL-2.0 (SPDX header) — required by GPL-only BPF helpers. The C++ loader,
DSL, engine, Python and rules are MIT. The boundary is the ring buffer: the standard split used
by MIT-licensed loaders of GPL BPF programs.

## Limitations

- **macOS has no kernel path** (EndpointSecurity is the future port); `aw kernel` exits 2 there.
- **Kernel network events are ip:port, not hostnames** — hostname-based exfil rules stay
  transcript-side until §14.2 resolution lands.
- **Metadata-only sensing** — content-based detections (secret *values* in flight) are out of
  scope for the sensor by design.
- **Blocking is basename-only (D39)** — the LSM deny map matches the exec'd binary's basename;
  args and builtins (no exec) are out of reach. Without `lsm=...bpf` the fallback kill can lose
  a race against very short commands; the DEGRADED warning says so at startup. Message shims
  (D41) cover PATH-resolved execs only — absolute-path attempts still get bare EPERM/kill, and
  the shim dir string must match between the agent's PATH and `--shim-dir`. Arg patterns (D43)
  are coarse substrings on the joined argv (8-token cap, sensor-side): a benign script that
  merely mentions `rmtree` is caught too, and absolute-path invocations are pattern-killed
  userspace-side with the same race window (the LSM probe cannot see args).
- **Privilege requirement**: root (sudo password) — v1.0 keeps the
  interactive prompt. Note: on Ubuntu 24.04 the `setcap cap_bpf,...` route
  does not unlock tracepoint attach (kernel SAUCE patch; D29) — the
  documented passwordless path is a targeted sudoers whitelist, opt-in only.
- **Transcripts remain the harness's self-report** — the kernel path closes that gap; divergence
  detection (§14.2) will make the two paths check each other.

## Layout

    core/      C++20: parser, DSL, engine, audit, score, sensor loader (+vendor: json, doctest, sha256)
    kernel/    sensor.bpf.c (GPL-2.0) — the eBPF probes
    python/    awpy: wrapper, eval corpus, demos, telemetry shipper (stdlib-only)
    rules/     the rule catalog (.aw) incl. watched-ports config
    contracts/ golden JSON schema pairs
    docker/    observability stack: elasticsearch + kibana + clickhouse (compose)
    corpus/    labeled eval corpus            demo/  demo assets + scripts
    docs/      DECISIONS.md — every design call and spec conflict (read this second)
