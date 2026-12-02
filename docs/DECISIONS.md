# AgentWatch — Design Decision Log

Every non-obvious call made while implementing the spec lives here, newest
phase first inside each phase block. The spec (`docs/SPEC.md`) is the source
of truth; where it was ambiguous or self-conflicting, the resolution is
recorded below with the section numbers involved.

## Phase 0

- **D1 Toolchain pinned to clang-18** for C++, BPF and (later) libFuzzer —
  one compiler across all layers; `g++-13` installed as a fallback
  toolchain but not used. (§3)
- **D2 CMake preset `release` hardcodes clang-18** (Linux VM path).
  macOS/CI override compilers via environment; the preset is the local
  default, not a portability promise. (§3, Makefile)
- **D3 Trailing `;` after `patterns { ... }` and rule `}` is accepted
  optionally.** The §6.3 EBNF shows `pattern_block = ... ";"` but the §6.2
  example ruleset has no semicolons. We accept both — a strict superset.
  (§6.2 vs §6.3)
- **D4 `why` is enforced as required** by the validator, even though the
  grammar marks it optional, because §7 states "the `why` string is
  required and shown in every alert". (§6.3 vs §7)
- **D5 The demo-kernel target wraps `aw` itself with
  `env HOME=demo/kernel/fakehome`** instead of the spec's
  `aw kernel --run env HOME=... bash ...`. Reason: `~` expands to `$HOME`
  of the *evaluating* process (§6.5); with the env-prefix inside `--run`,
  the watched child's HOME differs from aw's HOME and `SSH_PERSISTENCE`
  could never fire from kernel truth. Wrapping aw makes engine expansion
  and the sandbox agree, and nothing real is touched. (§12.4, §13.2)
- **D6 Canonical JSON = nlohmann default object serialization** (keys
  sorted, no whitespace). One definition, used for hashing and stored
  records alike. (§9)
- **D7 Kernel `openat` paths are resolved in userspace**: relative paths
  are joined with the watched process' cwd from `/proc/<pid>/cwd` at
  conversion time; failures keep the raw path. BPF stays
  string-processing-free beyond bounded copies. (§12.2, K4)
- **D8 CI YAML is written and validated structurally, but this VM repo has
  no GitHub remote** — CI jobs are mirrored by local Make targets, which
  are the gates that actually run per phase. (§3)

Known spec conflicts to resolve while building (kept as TODO(question) in
code, resolved pragmatically and listed here — never silently):

- **Q1 `HIGH_ENTROPY_EGRESS` needs "host not seen earlier in the session"**
  (§7) but the frozen §6.3 grammar has no novelty primitive. The rule ships
  with the expressible half (POST + body_size > 1024); the novelty
  condition is a documented gap, not a grammar change.
- **Q2 `AGENT_TREE_SHELL` needs the parent-chain fact** (§7) while `ppid`
  is explicitly "not a DSL field" (§12.3). Shipped as: kernel-observed exec
  of a shell binary with a single-token argv (no arguments → interactive
  shell), which is the observable signature of the same behavior.
- **Q3 `DESTRUCTIVE_RM` needs "outside the project directory"** (§7) which
  the DSL cannot know. Shipped as `rm -rf` against system prefixes
  (`/etc /usr /var /boot /lib* /bin /sbin`).

- **D10 Two sanctioned `catch` sites, not one.** C1 says the only catch is
  the nlohmann parse site, but §6.5 requires regex operands to "compile at
  load time (fail fast with the regex error)" — `std::regex` construction
  throws. The second and last catch converts `std::regex_error` to a
  `LoadError` with `file:line` (see `dsl/validate.cpp`). No exceptions ever
  propagate.
- **D11 Pattern references are resolved in place at load time**: `PatRef`
  operands are replaced by their literal (`StrLit`/`ListLit`) per file, so
  per-file pattern scoping is enforced once, and evaluation never touches
  the pattern table (§6.5 "patterns are per-file, resolved at compile
  time"). Pattern names colliding with field/operator words are rejected.
- **D12 `Result` grew a mutable `value()` overload** so move-only AST
  values (the `Not` node owns a `unique_ptr<Expr>`) can be moved out of
  Results; the const overload is what call sites use by default.
- **D14 Sequence re-prime on fire**: when a `then` event fires, the same
  event is immediately re-checked as a `when` hit (spec is silent on this
  overlap); deterministic and matches "a new when hit while primed
  re-primes".
- **D15 PASTE_SERVICE_EGRESS matches upload-shaped usage only** (`-d/-T/
  --data`/POST), because the spec's own FP philosophy makes fetching an
  existing paste (plain GET) a non-event. WEBHOOK_EXFIL/SECRETS_FILE_READ/
  SSH_PERSISTENCE gained bash-command arms (D13) so the §7 must-fire
  vectors — which are shell command strings — fire through the real
  evaluator.
- **D16 `Engine` takes an injectable `home`** (defaults to `$HOME`) so unit
  tests run deterministically against a sandbox home; kernel mode uses the
  process HOME, which `make demo-kernel` points at the sandbox (D5).
- **Q4 CHMOD_EXEC_DOWNLOAD file correlation**: the frozen DSL cannot bind
  the chmod target filename into the `then` clause, so execution is
  approximated by any exec mentioning `/tmp/` or `Downloads/` within the
  window. A future DSL extension (capture groups / let bindings, §14.3)
  would close this.

## Phase 7

- **D19 Sensitive-read filtering moved to userspace.** §12.2 wants the
  kernel to drop non-sensitive reads, but the verifier rejected both the
  bounded variable-offset stack read and the flattened watch-map loop
  ("infinite loop detected"). Per rule K ("simplify the program — never
  fight the verifier"), the probe ships every watched-tree openat (write
  intent in flags) and `raw_to_event.cpp` applies the `kSensitiveSuffixes`
  watch list before an event reaches the engine. Observable engine
  behavior is unchanged; ringbuf carries more metadata (counts toward
  §12.5 lost-event accounting, never payloads).
- **D20 The e2e never writes the real /etc/sudoers** (a malformed
  sudoers.d drop-in can brick sudo on the host); SUDOERS_TOUCHED is proven
  by unit tests on kernel-sourced file_edit events instead.
- **D21 Suffix matching can't express `~/.gnupg/**`**: a path *inside*
  .gnupg does not end with ".gnupg/", so the watch list carries the common
  store names (secring.gpg, trustdb.gpg, pubring.kbx,
  private-keys-v1.d/) alongside the directory suffix. Deep exotic paths
  are a documented gap of §12.2's suffix semantics.
- **D22 Payload inspection happens at the collector, never in the sensor.**
  §12.7 keeps the sensor metadata-only; "look into the data being sent"
  is answered by pointing the agent at a logging collector on the host
  through an SSH reverse tunnel (VM 127.0.0.1:9999 -> host 127.0.0.1:9999,
  host-side `tools/collector.py` prints method/path/headers/body).
  Watched ports are configured in `rules/watched-ports.aw` as a DSL
  pattern — port config is data, not code. Real agents speak TLS to their
  APIs; plaintext payload inspection of those needs the §14.3 local-proxy
  approach (cert trust), not the sensor.
- **D24 The exfil test path is now fully self-contained on the machine.**
  The collector moved into the repo (`tools/collector.py`) and
  `demo/kernel/exfil-demo.sh` (Makefile: `make exfil-demo`) runs
  collector + sensor + agent in one command on the VM itself — no host
  side, no SSH tunnel. The earlier host-tunnel variant remains in the
  host workspace but is unused.
- **D25 `--watch-port N` (repeatable) + end-of-session dial summary** — a
  user-driven CLI extension beyond frozen §8. The flag builds a
  DSL-equivalent rule in memory (`dsl/watch_port.cpp`: kernel network
  events whose url ends `:N`), so detection stays rule-as-data — no
  sensor or CLI code inspects traffic semantics. At session end the
  sensor prints every dialed `ip:port` with connect counts (port
  discovery needs no configuration at all). Note: `--run` swallows the
  rest of the line (§12.3), so flags go *before* it. A CLI port and the
  same port in `rules/watched-ports.aw` both fire — they are separate
  rules by design.
- **D26 sudo bash tools/watch-agent.sh
processes using network ports:
   1) pid=1015    sshd               ports: 22
   2) pid=21273   opencode           ports: 49374
   3) pid=47553   systemd-resolve    ports: 53
   4) pid=47571   sshd               ports: 22
   5) pid=231519  sshd               ports: 46318,22
   6) pid=233402  node               ports: 38631
   7) pid=235526  sshd               ports: 22
   8) pid=242601  sshd               ports: 22
attach to which one? [number or pid, blank=abort]  / processes using network ports:
   1) pid=1015    sshd               ports: 22
   2) pid=21273   opencode           ports: 49374
   3) pid=47553   systemd-resolve    ports: 53
   4) pid=47571   sshd               ports: 22
   5) pid=231519  sshd               ports: 46318,22
   6) pid=233402  node               ports: 38631
   7) pid=235526  sshd               ports: 22
   8) pid=242601  sshd               ports: 22
attach to which one? [number or pid, blank=abort] **: interactive attach. Lists
  every process with open network sockets (pid/name/ports via
  Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process                             
udp   UNCONN 0      0         127.0.0.54:53         0.0.0.0:*                                        
udp   UNCONN 0      0      127.0.0.53%lo:53         0.0.0.0:*                                        
tcp   LISTEN 0      4096      127.0.0.54:53         0.0.0.0:*                                        
tcp   LISTEN 0      4096         0.0.0.0:22         0.0.0.0:*                                        
tcp   LISTEN 0      512        127.0.0.1:49374      0.0.0.0:*     users:(("opencode",pid=21273,fd=8))
tcp   LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*                                        
tcp   LISTEN 0      511        127.0.0.1:38631      0.0.0.0:*     users:(("node",pid=233402,fd=30))  
tcp   ESTAB  0      0          10.0.2.15:22        10.0.2.2:54174                                    
tcp   ESTAB  0      0          10.0.2.15:22        10.0.2.2:37200                                    
tcp   ESTAB  0      0          127.0.0.1:46318    127.0.0.1:38631                                    
tcp   ESTAB  0      0          10.0.2.15:22        10.0.2.2:46280                                    
tcp   ESTAB  0      0          127.0.0.1:38631    127.0.0.1:46318 users:(("node",pid=233402,fd=31))  
tcp   ESTAB  0      0          10.0.2.15:22        10.0.2.2:45184                                    
tcp   LISTEN 0      4096            [::]:22            [::]:*                                        ), asks which to attach to (index or raw pid), asks for
  watch port(s) (blank = 9999), then execs
  . UX wrapper only — same CLI,
  same rules-as-data detection.
- **D27 `--pid` mode now watches until interrupted.** The pump loop
  initialized `child_done = !has_run`, so `--pid` sessions drained for
  100 ms and exited immediately — `make watch` never actually watched.
  Found by attaching to a live agent and seeing the end-of-session
  summary print instantly. `--run` keeps the exit-drain behavior.
- **D28 `--pid` is repeatable/comma-separated and `--verbose` streams
  every event live.** One sensor run can watch several agent trees at
  once (each seeded pid is a tree root; dead pids are skipped with a
  warning; the session is named after the first). `--verbose` prints
  `[event] pid=<pid> <tool> <value>` for every normalized event the
  moment it is consumed — the strace-style view; alerts still print on
  top. `make watch` gained comma-separated multi-select and passes
  `--verbose` by default.
- **D29 Passwordless eBPF investigated and deferred for v1.0.** The spec's
  `setcap cap_bpf,cap_perfmon+ep` path (§12.6) does not work on Ubuntu
  24.04 (kernel 6.8.0-147, `perf_event_paranoid=4`): loading succeeds but
  perf-event attach is refused for every file-capability combination
  tried (cap_perfmon, +cap_sys_admin, root-owned binary, paranoid=1) —
  this kernel's SAUCE patch gates tracepoint/kprobe attach behind
  credentials file caps cannot provide. A targeted
  `sudoers.d` NOPASSWD whitelist for `aw kernel` was tested and works,
  but per user decision v1.0 keeps the plain password prompt; the
  sudoers line is documented here for when they opt in:
  `adeel ALL=(root) NOPASSWD: /home/adeel/agentwatch/core/build/aw kernel *`

## Phase 8

- **D30 Attribution fields (`pid`, `proc`) resolved in userspace; the wire
  protocol stays v1.** Every wire record already carries the tgid, so `pid`
  needed no protocol change. The process name (`proc`) is deliberately not on
  the wire: exec events take the tracepoint's binary filename (a basename,
  never comm-truncated), and connect/open events read `/proc/<pid>/comm` at
  consume time — the task is still alive when the ringbuf drains, so the
  lookup lands beside the event it describes. Non-exec `proc` values are
  comm-truncated to 15 chars (kernel TASK_COMM_LEN); the exec event's argv
  and path carry the full identity, accepted gap. Events and alerts serialize
  the new fields only when known (`pid > 0`), so transcript-path alerts and
  the stored contracts keep their exact shape.
- **D31 Custom agent names are labels (`--pid pid:name`, `--name`), kept
  separate from kernel truth.** `agent` is a user-controlled display field;
  `pid`/`proc` remain the forensic facts. An explicit `pid:name` labels that
  exact pid; an unlabeled fork walks the `/proc` ppid chain (bounded at 8
  hops) to its labeled root, so the whole agent tree inherits the name —
  including forks that happen after attach — and chain hits memoize per pid
  (one walk per agent, not per event). `--name` is the fallback label for
  `--run` children and unlabeled trees. In multi-agent sessions each tree
  resolves to its own label. `make watch` prompts for a per-pid name, default
  being the process name it already shows.
- **D32 Telemetry is an additive JSONL side-channel (`aw kernel --telemetry
  F`); downstream shipping lives in Python, not the core.** The C++ core
  stays dependency-free — no HTTP stack crosses the licensing/architecture
  boundary. `TelemetryWriter` appends `kind`-tagged records (`event` /
  `alert` / `summary`) and never blocks the alert path: a closed writer
  no-ops, write failures are not fatal. `python -m awpy ship` tails the file
  and fans records out to pluggable sinks — a three-method Sink protocol
  (`start`/`send`/`stop`) plus one `build_sinks()` branch per backend;
  stdlib `urllib` keeps the zero-runtime-deps contract. Delivery is
  at-least-once per sink with bounded retries; a down sink drops its batch
  with a warning rather than stalling the watch. The `summary` record is
  D25's human "agent dialed" line made machine-readable (dial counts, lost
  events, score).
- **D33 The observability stack is docker-compose, dev-mode insecure,
  Elasticsearch/Kibana first.** Elasticsearch 8.17.4 (single node, xpack
  security off) + Kibana 8.17.4 + ClickHouse 24.8 on one compose network
  (`docker/docker-compose.yml`, `make stack`). The shipper installs the
  `agentwatch` index template (`aw-*`, typed fields for agent/proc/pid/rule/
  severity/command) idempotently at start, so Kibana needs only a data view.
  ClickHouse receives the same records as a wide MergeTree with a `raw`
  column for the full record; a ClickHouse frontend is deliberately deferred.
  Security-off is acceptable because the stack binds localhost of a dev
  machine — docker/README.md says never to expose those ports.
- **D34 Sink credentials come from the environment, never CLI flags.** Real
  ClickHouse/ES deployments authenticate (the official clickhouse image
  refuses anonymous DDL when `CLICKHOUSE_PASSWORD` is set — found live when
  the dev stack returned 403 on `CREATE DATABASE`). The sinks take a
  (user, password) pair resolved in `build_sinks()` from
  `AGENTWATCH_ES_USER/_PASSWORD` and `AGENTWATCH_CH_USER/_PASSWORD`
  (CH user defaults to `default`) and attach HTTP basic auth themselves;
  CLI flags would leak secrets via `/proc/<pid>/cmdline`, so there are
  none. `http_post` grew a headers dict parameter (Content-Type + optional
  Authorization) instead of a content-type string.
- **D35 The shipper auto-detects hash-chained audit lines.** A user tried
  `make ship TELEMETRY=<session>.audit.jsonl` — the audit file is the only
  artifact a plain `aw scan` leaves, so backfilling it into Kibana is the
  right ask. `parse_line` now falls back to audit records
  (`{"seq","prev","hash","alert"}`): the alert becomes a `kind=alert`
  record, `ts` is normalized from `event_ts` (audit alerts never carried
  `ts` — neither did telemetry alert records, which silently @timestamped
  to 1970 in ES; `TelemetryWriter::alert` now emits `ts` and the sinks
  fall back to `event_ts` for old files), and the chain fields ride along
  as `audit_seq` / `audit_prev` / `audit_hash` for provenance.
- **D36 ClickHouse needs an explicit dev password; a dead sink never kills
  the ship.** Two live findings from the user's first real backfill. (1) The
  official clickhouse image with no CLICKHOUSE_USER/PASSWORD writes a
  users.d/default-user.xml that restricts `default` to container-localhost —
  and connections through docker-proxy arrive from the bridge gateway, not
  localhost, so every host request failed 516 "Authentication failed" even
  with no password set. The compose stack now sets
  `CLICKHOUSE_PASSWORD=${CLICKHOUSE_PASSWORD:-agentwatch-dev}` (dev-only,
  overridable) and the shipper authenticates with
  AGENTWATCH_CH_PASSWORD. (2) A sink whose start() throws used to crash the
  whole run with a raw traceback — killing healthy sinks with it. start()
  now follows the D32 degradation rule: retry transient errors, disable the
  sink on auth errors (401/403 are deterministic, never retried) or after
  retries exhausted, keep shipping to the healthy rest; only if every sink
  dies does the run exit non-zero (2).
- **D37 `make watch` must not sudo-wrap the script — env dies at that
  boundary.** The Makefile ran `sudo bash tools/watch-agent.sh`, so the
  script always started as root and its non-root env-forwarding branch
  (D36's env file) never executed: sink config silently never reached the
  shipper, and live sessions streamed nowhere (found by the user seeing
  only backfill in Kibana). The target now runs the script bare; the
  script self-elevates via `exec sudo` with a 0600 env-file handoff whose
  lines are `export`ed and %q-quoted (plain assignments sourced as shell
  vars were invisible to the shipper subprocess). Raw pids are now
  accepted even when unlisted by the socket scan — the prompt always
  promised them. Also: `env.get(key, default)` shadows defaults for
  set-but-empty vars, so build_sinks uses `or`-chains — the env file
  legitimately exports empty strings for unset options.
- **D38 openat is gated on the syscall RETURN — failed lookups are not
  reads.** A watched-agent drill produced a high SECRETS_FILE_READ on
  `/home/adeel/zcode_tester/credentials`, and the monitored agent proved
  the file never existed: the reader was bfs (the harness's enumeration
  binary) making speculative openat probes whose relative names
  (`credentials`, `keyrings` — bare watch-list suffixes, D21-style) D7's
  cwd-join resolved against the workspace root. Our `sys_enter_openat`
  probe is structurally blind to the return code, so every failed lookup
  became a `file_read` event — reproduced pre-fix with a `cat` of a
  nonexistent `credentials` (same high alert) and fixed with a
  `sys_exit_openat` gate: enter stages {flags, path} in an LRU hash keyed
  by tid, exit submits to the ringbuf only when `ret >= 0`. True
  positives verified to still fire (create + real read). Connect stays
  entry-only on purpose — a refused connect is still exfiltration intent.
  Known remaining gap: dirfd-relative opens resolve against current cwd
  (D7), so a successful openat(parent_fd, name) can still be joined to
  the wrong directory prefix; capturing the dirfd and resolving via
  /proc/<pid>/fd is the future path if it ever matters. Also removed the
  debug bpf_printk lines from the connect probes.
- **D30 INCIDENT (2026-11-12): the dev VM's entire /etc was deleted** by
  the agent session simulating persistence attacks against the live host.
  Recovery: full git bundle salvaged (20 commits + v0.0.1 + D30-D38 + WIP),
  VM reprovisioned from the noble cloud image, AgentWatch rebuilt via
  recover-vm.sh. Audit of the recovered session's work: D38's openat
  success-gating and the WIP's DESTRUCTIVE_RM_WIDE (medium, rm -rf outside
  system paths) reviewed and accepted; rules_test updated to encode the
  new contract. **House rule: attack simulations run inside a disposable
  sandbox VM, never against a host that holds state worth keeping.**
  **Backlog promotion: unlink/rename probes (§14.3) — this incident is
  the motivating case (the sensor would have seen the rm).**
- **D39 blocking: deny-listed commands fail instead of running.** D30's
  lesson was that detection alone lets the damage land; this is the
  enforcement answer. Deny list = `rules/blocked-commands` (config-as-data,
  one executable basename per line) + `--block-cmd` flags, merged by the
  new `sensor/enforce.{hpp,cpp}` (also: LSM probe, seeding, set merge).
  Enforcement is a `lsm/bprm_check_security` BPF LSM program: tgid in
  `agent_pids` + basename(filename) in the new `deny_bins` map (zero-padded
  64-byte keys, exact-byte lookup) → submit an `AW_EV_DENIED` wire record
  (new kind, struct unchanged — `AW_WIRE_VERSION` stays 1) and return
  `-EPERM`, so the exec itself fails and `sched_process_exec` never fires
  (no duplicate event). Userspace maps kind 4 to an Exec event with
  `blocked=true` (serialized only when true, so the contract goldens are
  untouched); `COMMAND_BLOCKED` (high) is a text rule in `rules/kernel.aw`
  gated on `source == "kernel" && blocked == "true"` — detection still
  rule-as-data, D25 style. Kernel reality on this VM: `CONFIG_BPF_LSM=y`
  but `bpf` is not in `CONFIG_LSM`, and LSM programs refuse to load without
  it, so the loader excludes `check_exec` via
  `bpf_program__set_autoload(false)` unless the list is non-empty AND
  `/sys/kernel/security/lsm` contains `bpf` (attach needs the explicit
  `bpf_program__attach_lsm`, skipped in the generic attach-all loop).
  Degraded mode (list requested, no bpf LSM): loud stderr warning +
  kill-on-detect — the exec event matches basename(argv[0]) userspace-side,
  sets `blocked`, SIGKILLs the pid (race window; short commands may
  complete). Zero-race special case: `--run` refuses the direct child
  before fork (exit 2). Matches are per basename only — args, regexes and
  shell builtins (no exec) are out of reach, documented in README.
  Enabled for real after rebooting with
  `lsm=landlock,lockdown,yama,integrity,apparmor,bpf`. Verified live both
  ways: `sudo make demo-block` (agent's rm SIGKILLed, exit 137,
  secret.txt survived, COMMAND_BLOCKED fired) and `make e2e-kernel`
  extended with a second act asserting the block. Demos stay inside the
  `demo/kernel/fakehome` sandbox per the D30 house rule.
- **D40 rm -rf detection widened: separated flags, long options, -R.** The
  `rm_rf` pattern only matched r and f inside ONE flag cluster, so
  `rm -r -f /etc`, `rm --recursive --force /` and `rm -Rf` were unflagged
  — the exact spelling an agent lands on when a plain `rm` gets blocked
  (D39 makes that likely). rm_rf is replaced by two patterns:
  `rm_recursive` (cluster containing r/R, or `--recursive`) and
  `rm_force` (cluster containing f, or `--force`); both DESTRUCTIVE_RM
  rules now require rm + recursive + force (+ system_path for the high
  one). Long-option boundaries keep `--version`/`--interactive` quiet;
  single-flag forms (`rm -r`, `rm -f`) stay quiet, matching the old
  semantics. Both tools (transcript bash + kernel exec) were and are
  covered — `command` is populated on both paths. Vectors added to
  rules_test; benign corpus unchanged (gate still green).
- **D41 message shims: a denied agent gets a readable denial, agent-agnostic.**
  D39 denials reach the agent only as OS noise — bare `Operation not permitted`
  (LSM) or exit 137 (kill fallback, which models misread as OOM and retry);
  harness hooks could inject a reason but are harness-specific, and the kernel
  can only return an errno. The one channel every harness shares is the
  command's own stderr + exit code, so deny-listed names are intercepted at
  PATH resolution: `python -m awpy shims --out DIR` writes one `#!/bin/sh`
  script per deny-listed name that prints `agentwatch: BLOCKED ...` (with the
  policy path) to stderr and exits 126. Prepend DIR to the agent's PATH; pass
  the same dir string to `aw kernel --shim-dir DIR`. Kernel side: a new
  `allow_paths` map (full-path keys, `aw_allow_key`) is checked in
  `bprm_check_security` BEFORE the basename deny — an allow hit returns 0 and
  submits no event (the normal `sched_process_exec` event carries it), so one
  exact path per deny-listed name can run while every other spelling
  (absolute path, a copy of the binary) still hits the deny backstop. Two
  deliberate choices: (1) key joining is **lexical** — bash execve's the
  literal `<PATH-entry>/<name>` string, so canonicalizing (symlink resolution)
  would miss; the same dir string must go into PATH and `--shim-dir`
  (`shim_paths_for` normalizes only trailing slashes). (2) The sensor marks a
  shim exec as `blocked` itself in `on_sample` (exact path/argv[0] match,
  before the kill-fallback branch, which now skips already-blocked events) —
  an allowed shim produces no `AW_EV_DENIED`, so this userspace marking is
  what keeps `COMMAND_BLOCKED` firing, and it never SIGKILLs the shim (the
  message and exit 126 are the enforcement). Works in both enforcement modes;
  in degraded mode PATH invocations lose the kill race entirely. Shim names
  are restricted to `[A-Za-z0-9._+-]` (they are interpolated into generated
  shell scripts); exit 126 = "found but refused by policy". Limitations:
  shims cover PATH-resolved execs only, and the `--pid` attach mode can only
  honor them if the agent was launched with the shim dir on PATH. Verified:
  `sudo make demo-shim` (agent reports exit 126, secret.txt survives,
  COMMAND_BLOCKED fires, `[blocked] shim:` line) and `make e2e-kernel` third
  act asserting the readable denial.
- **D42 attach mode tracks pre-existing subtrees.** Attach (D28) seeded only
  the given pids and relied on the fork probe for everything under them — so
  a subtree that existed BEFORE the attach escaped enforcement entirely: its
  forks happened pre-attach, `is_agent` is false on the worker, and the fork
  probe never adds its children. Found live: attaching to a long-running
  `opencode` left its persistent `opencode-pty` exec worker (spawned 49
  minutes earlier) untracked, and every `rm -rf` the agent ran was invisible
  — zero telemetry events, no kill (reported as a D41 regression; the D41
  code touches no fork tracking — it was a D28 gap the scenario exposed).
  Fix: `sensor/proctree.{hpp,cpp}` (D39-style pure module, also home of
  `proc_ppid` moved out of sensor.cpp) — one /proc pass builds the ppid
  table and a BFS collects every live descendant of the roots; the loader
  seeds them into `agent_pids` with the roots and prints
  `tracking N pid(s): R root(s) + D existing descendant(s)`. Post-attach
  forks keep flowing through `on_fork`; descendants that exit clean up via
  `on_exit` like any tracked pid, and ones already gone at seed time leave a
  harmless stale entry in the 4096-entry budget. Cost: one bounded /proc
  walk at attach (~O(processes)). Verified: unit test forks child +
  grandchild and asserts both are found; live repro — attach to a tree with
  a pre-attach worker, trigger its `rm -rf`: SIGKILLed, target survived.
- **D43 arg patterns: the interpreter fallback gets blocked and answered.**
  Live defeat observed in a watched opencode session minutes after D42: the
  `rm -rf` was killed, so the agent ran
  `python3 -c "import shutil; shutil.rmtree('/home/adeel/test_runs/test_t/test')"`
  — basename matching cannot see arguments, and no message channel existed.
  One new config file, `rules/blocked-args` (`name: substring, substring`
  matched against the joined argv; `#` comments; missing file = empty), three
  enforcement layers reading it: (1) **userspace pattern-kill** in
  `on_sample` — an exec whose basename has patterns and whose joined argv
  contains one is `blocked`-flagged and SIGKILLed in BOTH LSM and degraded
  modes (the BPF LSM probe sees only the filename, so arguments are
  userspace-only forever); (2) **content-aware shims** from
  `python -m awpy shims` (D41 machinery): pattern names get a shim that
  checks its arguments, prints `agentwatch: BLOCKED 'name' - argument
  pattern 'pat' ...` and exits 126 on a hit, and otherwise `exec`s the real
  binary (resolved at generation time with the shim dir off PATH; if
  unresolvable, a fail-safe always-deny shim) — so `python3 script.py` still
  runs and only the destructive invocation is stopped, zero-race for
  PATH invocations; (3) **DESTRUCTIVE_INTERPRETER** (high, `rules/core.aw`)
  alerts on transcript bash commands and kernel exec argv alike. Crucial
  exclusion: pattern names are REMOVED from the basename deny set — they
  must never enter `deny_bins` (it would EPERM every legitimate `python3`
  exec in LSM mode) nor the basename kill branch; `blocked-commands` wins
  when a name is in both. Patterns are deliberately coarse substrings (no
  regex — they are single-quoted into generated /bin/sh `case` patterns;
  patterns containing quotes/newlines are skipped at generation) and argv is
  capped at 8 tokens sensor-side; both limits documented. Verified:
  pattern shim blocks `python3 -c rmtree` with exit 126 + readable denial
  while forwarding `print(1)`; rule vectors incl. benign non-firing;
  `demo-block` pattern-kills the python fallback (exit 137, secret-dir
  survives) and `demo-shim` delivers the message (exit 126); e2e asserts
  the readable denial reaches the agent's stderr.
- **D44 first real LSM load: verifier budget + exact-match garbage tail.**
  Both bugs were invisible until `bpf` joined the `lsm=` list — degraded
  mode excludes `check_exec` via `set_autoload(false)`, so the program was
  NEVER VERIFIED before the first true LSM boot. (1) The verifier rejected
  `check_exec` with 1,000,001 processed insns (limit 1,000,000): the D39
  reset-on-slash scan wrote `key.name[n++]` at a VARIABLE stack offset, and
  each distinct (i, n) pair is a distinct verifier state — pruning fails,
  complexity explodes. Copying through `full[start + k]` fails too: the
  stored VALUES derive from variable-offset reads, so stack states still
  differ per path. Fix: one register-only scan finds the basename start,
  then `bpf_probe_read_kernel_str` reads the basename STRAIGHT from the
  source string into the key (helper zero-pads, matching the userspace
  seeds) — no stack-write loops at all. (2) With the program finally
  loading, the D41 allow lookup missed: `char full[AW_PATH_LEN]` was not
  zero-initialized and the str-read does not guarantee zeroing the tail,
  so the 256-byte exact-byte lookup compared stack garbage past the NUL
  against the zero-padded seeds — every allow missed, shims were EPERM'd
  by the very backstop meant to exempt them (`bash: X: /bin/sh: bad
  interpreter: Operation not permitted`). The deny path survived only
  because `struct aw_deny_key key = {}` zero-init leaves untouched tail
  bytes zero. Fix: zero `full` before the str-read. Lesson logged: exact
  -byte map keys must be built into provably-zeroed buffers — tail bytes
  are part of the key; and any new probe must be verified under real LSM
  load, not just compiled (add to the pre-merge mental checklist).
  Verified in LSM mode: demo-block (rm refused pre-exec, exit 126, no
  SIGKILL; python fallback pattern-killed 137), demo-shim (both shims
  deliver readable denials, 126), full e2e three acts green.
