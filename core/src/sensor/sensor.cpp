// libbpf loader + ringbuf pump (spec §12.3-12.5). The only sanctioned RAII
// wrappers over C handles live here (rule C3 exception, documented).
#include "sensor.hpp"

#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "audit.hpp"
#include "enforce.hpp"
#include "engine.hpp"
#include "proctree.hpp"
#include "raw_to_event.hpp"
#include "report.hpp"
#include "score.hpp"
#include "sensitive.hpp"
#include "telemetry.hpp"
#include "wire.hpp"

namespace aw::sensor {
namespace {

volatile sig_atomic_t g_interrupted = 0; // signal handler needs storage (documented C3 exception)
void on_signal(int) { g_interrupted = 1; }

struct BpfObjectDeleter {
  void operator()(bpf_object *o) const { bpf_object__close(o); }
};
using BpfObject = std::unique_ptr<bpf_object, BpfObjectDeleter>;

struct RingBufDeleter {
  void operator()(ring_buffer *r) const { ring_buffer__free(r); }
};
using RingBuf = std::unique_ptr<ring_buffer, RingBufDeleter>;

struct LinkDeleter {
  void operator()(bpf_link *l) const { bpf_link__destroy(l); }
};
using Link = std::unique_ptr<bpf_link, LinkDeleter>;

std::vector<char *> to_argv(const std::vector<std::string> &cmd) {
  std::vector<char *> argv;
  argv.reserve(cmd.size() + 1);
  for (const auto &c : cmd)
    argv.push_back(const_cast<char *>(c.c_str()));
  argv.push_back(nullptr);
  return argv;
}

std::optional<std::int64_t> proc_start_ticks(std::int64_t pid) {
  std::ifstream f("/proc/" + std::to_string(pid) + "/stat");
  if (!f)
    return std::nullopt;
  std::string field;
  for (int i = 0; i < 22; ++i) { // field 22 = starttime (after the comm word)
    if (!(f >> field))
      return std::nullopt;
  }
  return std::stoll(field);
}

std::optional<std::string> proc_cwd(std::int64_t pid) {
  char buf[512];
  const ssize_t n =
      ::readlink(("/proc/" + std::to_string(pid) + "/cwd").c_str(), buf, sizeof(buf) - 1);
  if (n <= 0)
    return std::nullopt;
  buf[n] = '\0';
  return std::string(buf, static_cast<std::size_t>(n));
}

// D30: /proc/<pid>/comm — the task is alive when the ringbuf drains, so the
// lookup lands in the same syscall window that produced the event.
std::string proc_comm(std::int64_t pid) {
  std::ifstream f("/proc/" + std::to_string(pid) + "/comm");
  std::string line;
  if (!f || !std::getline(f, line))
    return "";
  while (!line.empty() && (line.back() == '\n' || line.back() == '\r'))
    line.pop_back();
  return line;
}

// D30: exec events carry the binary name from the tracepoint itself; for
// connect/open the comm lookup is the only kernel-truth name available.
std::string proc_name(const WireEvent &w, Tool tool) {
  if (tool == Tool::Exec)
    return basename_of(w.path);
  return proc_comm(static_cast<std::int64_t>(w.pid));
}

// D31: label for an event's process. An explicit --pid pid:name wins; an
// unlabeled fork walks the /proc ppid chain (bounded) to its labeled agent
// root — so the whole tree inherits the name — and falls back to --name.
// Chain hits memoize per pid: one procfs walk per agent, not per event.
std::string agent_label(std::int64_t pid, const std::map<std::int64_t, std::string> &labels,
                        const std::string &fallback, std::map<std::int64_t, std::string> &memo) {
  if (const auto direct = labels.find(pid); direct != labels.end())
    return direct->second;
  if (const auto cached = memo.find(pid); cached != memo.end())
    return cached->second;
  std::int64_t cur = pid;
  for (int hops = 0; hops < 8; ++hops) {
    const auto ppid = proc_ppid(cur);
    if (!ppid)
      break;
    if (const auto it = labels.find(*ppid); it != labels.end()) {
      memo.emplace(pid, it->second);
      return it->second;
    }
    cur = *ppid;
  }
  return fallback;
}

struct PumpCtx {
  Engine *engine;
  std::string session;
  std::vector<Alert> *alerts;
  std::map<std::string, int> *dialed; // D25: url -> connect count
  bool verbose = false;               // D28: live event log
  std::uint64_t seen = 0;
  const std::map<std::int64_t, std::string> *labels = nullptr; // D31: pid -> custom name
  std::string default_label;                      // D31: --name fallback for the whole agent tree
  std::map<std::int64_t, std::string> label_memo; // D31: ppid-chain hits, per session
  TelemetryWriter *telemetry = nullptr; // D32: JSONL side-channel (closed writer = disabled)
  const std::set<std::string> *blocked_names = nullptr; // D39: deny-list basenames
  bool kill_fallback = false; // D39: no bpf LSM — SIGKILL on detect instead of pre-exec deny
  const std::set<std::string> *shim_paths = nullptr; // D41: exact shim-script paths
  const std::map<std::string, std::vector<std::string>> *arg_patterns =
      nullptr; // D43: argv substrings per basename
};

int on_sample(void *raw_ctx, void *data, [[maybe_unused]] unsigned long size) {
  auto *ctx = static_cast<PumpCtx *>(raw_ctx);
  const auto *wire = static_cast<const struct aw_wire_event *>(data);
  if (wire->version != AW_WIRE_VERSION)
    return 0; // refuse mismatched records (B4)

  WireEvent w;
  w.version = wire->version;
  w.kind = wire->kind;
  w.pid = wire->pid;
  w.flags = wire->flags;
  w.family = wire->family;
  w.port = wire->port;
  w.dst.assign(wire->dst, wire->dst + 16);
  w.path = wire->path;
  w.argv = split_argv(std::string_view(wire->argv, AW_ARGV_BYTES));

  const std::int64_t ts = static_cast<std::int64_t>(std::time(nullptr));
  std::string cwd;
  if (w.kind == kEvOpen) {
    if (auto c = proc_cwd(static_cast<std::int64_t>(w.pid)))
      cwd = *c;
  }
  auto event = wire_to_event(w, ctx->session, ts, cwd);
  if (!event)
    return 0;
  event->pid = static_cast<std::int64_t>(w.pid); // D30: attribution on every event
  event->proc = proc_name(w, event->tool);
  static const std::map<std::int64_t, std::string> kNoLabels;
  const auto &labels = ctx->labels != nullptr ? *ctx->labels : kNoLabels;
  event->agent =
      agent_label(static_cast<std::int64_t>(w.pid), labels, ctx->default_label, ctx->label_memo);
  if (ctx->shim_paths != nullptr && event->tool == Tool::Exec &&
      (ctx->shim_paths->contains(w.path) ||
       (!w.argv.empty() && ctx->shim_paths->contains(w.argv[0])))) {
    // D41: the exec was routed to a message shim — the agent gets a readable
    // denial on its own stderr plus exit 126, so no enforcement here (a kill
    // would only race the message). Flag the event so COMMAND_BLOCKED still
    // fires: in LSM mode no AW_EV_DENIED exists for an allowed shim.
    event->blocked = true;
    std::cerr << "[blocked] shim: deny-listed command routed to shim (" << event_primary(*event)
              << ")\n";
  }
  if (ctx->arg_patterns != nullptr && !ctx->arg_patterns->empty() && !event->blocked &&
      event->tool == Tool::Exec && !w.argv.empty()) {
    // D43: interpreter fallback — the basename layer passed (e.g. python3 is
    // allowed), but the argv makes the call destructive. Kill in BOTH modes:
    // the LSM probe cannot see arguments. PATH-invoked commands never get
    // here (their shim already denied them with a message + exit 126).
    std::string joined = w.argv[0];
    for (std::size_t i = 1; i < w.argv.size(); ++i) {
      joined += ' ';
      joined += w.argv[i];
    }
    if (const std::string *pat =
            arg_pattern_hit(*ctx->arg_patterns, basename_of(w.argv[0]), joined)) {
      event->blocked = true;
      std::cerr << "[blocked] pattern '" << *pat << "': SIGKILL pid " << w.pid << " ("
                << event_primary(*event) << ")\n";
      kill(static_cast<pid_t>(w.pid), SIGKILL);
    }
  }
  if (ctx->kill_fallback && !event->blocked && event->tool == Tool::Exec && !w.argv.empty() &&
      ctx->blocked_names->contains(basename_of(w.argv[0]))) {
    // D39 degraded mode: the exec already happened — kill it and flag the
    // event so COMMAND_BLOCKED fires. Unconditional stderr line: enforcement
    // actions are always visible, not just under --verbose.
    event->blocked = true;
    std::cerr << "[blocked] kill-on-detect: SIGKILL pid " << w.pid << " (" << event_primary(*event)
              << ")\n";
    kill(static_cast<pid_t>(w.pid), SIGKILL);
  }
  if (ctx->verbose) { // D28: live log of every normalized event
    std::cerr << "[event] pid=" << w.pid;
    if (!event->proc.empty())
      std::cerr << " proc=" << event->proc;
    if (!event->agent.empty())
      std::cerr << " agent=" << event->agent;
    std::cerr << " " << tool_to_string(event->tool) << " " << event_primary(*event);
    if (event->blocked) // D39
      std::cerr << " [BLOCKED]";
    std::cerr << "\n";
  }
  ctx->telemetry->event(*event); // D32: no-op when no --telemetry file was given
  if (event->tool == Tool::Network)
    (*ctx->dialed)[event->url]++;
  for (auto &a : ctx->engine->feed(*event)) {
    ctx->telemetry->alert(a);
    ctx->alerts->push_back(std::move(a));
  }
  ctx->seen++;
  return 0;
}

std::string sensor_object_path() {
  if (const char *env = std::getenv("AW_BPF_OBJECT"); env != nullptr)
    return env;
  char buf[512];
  const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  if (n > 0) {
    buf[n] = '\0';
    const std::filesystem::path candidate =
        std::filesystem::path(buf).parent_path() / "sensor.bpf.o";
    std::error_code ec;
    if (std::filesystem::exists(candidate, ec))
      return candidate.string();
  }
  return "sensor.bpf.o";
}

} // namespace

int run_kernel(const Options &opts, const dsl::RuleSet &rules) {
  // D39: block list = rules/blocked-commands + --block-cmd, resolved once.
  const std::set<std::string> deny_names =
      blocked_set(load_blocked_commands(opts.rules_dir), opts.block_cmds);
  // D43: arg patterns own their names — python3 must stay runnable, so they
  // are excluded from the basename deny set (map seed + kill branch) and
  // enforced by the pattern layer instead (shim / userspace pattern-kill).
  const auto arg_patterns = load_blocked_args(opts.rules_dir);
  std::set<std::string> blocked = deny_names;
  for (const auto &[name, pats] : arg_patterns)
    blocked.erase(name);
  // D41: shim scripts that deliver a readable denial (allow-map keys + the
  // userspace marker that keeps COMMAND_BLOCKED firing for shim execs).
  // D43: pattern names get shims too (content-aware variants).
  std::set<std::string> shim_src = blocked;
  for (const auto &[name, pats] : arg_patterns)
    shim_src.insert(name);
  const std::set<std::string> shims = shim_paths_for(opts.shim_dir, shim_src);
  const bool lsm_active = lsm_bpf_active();
  const bool enforce_lsm = !blocked.empty() && lsm_active;
  const bool kill_fallback = !blocked.empty() && !lsm_active;
  if (kill_fallback)
    std::cerr
        << "aw kernel: WARNING: bpf LSM is not enabled - blocking is DEGRADED to kill-on-detect\n"
           "  (the command starts before the kill lands; short commands may complete).\n"
           "  True pre-exec denial: add 'bpf' to the lsm= kernel boot parameter, then reboot.\n"
           "  Shims (--shim-dir) still deliver a readable denial for PATH invocations.\n";
  if (!opts.shim_dir.empty() && shim_src.empty())
    std::cerr << "aw kernel: warning: --shim-dir given but the deny list is empty - no shims\n";
  for (const auto &p : shims) {
    std::error_code ec;
    if (!std::filesystem::exists(p, ec))
      std::cerr << "aw kernel: warning: shim '" << p
                << "' does not exist - run "
                   "'python -m awpy shims --out <dir>' to generate, then prepend it to PATH\n";
  }
  if (opts.has_run && blocked.contains(basename_of(opts.run_cmd[0]))) { // D39: zero-race refusal
    std::cerr << "aw kernel: refusing to run blocked command '" << opts.run_cmd[0] << "'\n";
    return 2;
  }

  TelemetryWriter telemetry; // D32: a closed writer no-ops; open() below enables it
  if (!opts.telemetry.empty()) {
    auto t = TelemetryWriter::open(opts.telemetry);
    if (!t.is_ok()) {
      std::cerr << "error: " << t.error() << "\n";
      return 2;
    }
    telemetry = std::move(t.value());
  }

  const std::string obj_path = sensor_object_path();
  BpfObject obj(bpf_object__open(obj_path.c_str()));
  if (!obj) {
    const int err = -errno;
    if (err == EPERM) {
      std::cerr
          << "aw kernel: insufficient privileges. The eBPF sensor needs root, or the binary\n"
          << "granted 'setcap cap_bpf,cap_perfmon+ep'. Unprivileged eBPF is disabled on stock\n"
          << "kernels; the transcript path (aw scan / aw watch) is unaffected.\n";
      return 2;
    }
    std::cerr << "aw kernel: cannot open " << obj_path << ": " << strerror(err) << "\n";
    return 2;
  }

  // D39: LSM programs refuse to load unless 'bpf' is in the active lsm list,
  // so check_exec is excluded from the load unless we will actually enforce.
  bpf_program *lsm_prog = bpf_object__find_program_by_name(obj.get(), "check_exec");
  if (enforce_lsm && lsm_prog == nullptr) {
    std::cerr << "aw kernel: " << obj_path << " has no check_exec program - rebuild sensor.bpf.o\n";
    return 2;
  }
  if (lsm_prog != nullptr && !enforce_lsm)
    bpf_program__set_autoload(lsm_prog, false);

  if (bpf_object__load(obj.get()) != 0) {
    if (errno == EPERM) {
      std::cerr
          << "aw kernel: insufficient privileges. The eBPF sensor needs root, or the binary\n"
          << "granted 'setcap cap_bpf,cap_perfmon+ep'. Unprivileged eBPF is disabled on stock\n"
          << "kernels; the transcript path (aw scan / aw watch) is unaffected.\n";
      return 2;
    }
    std::cerr << "aw kernel: bpf_object__load failed: " << strerror(errno) << "\n";
    return 2;
  }
  std::vector<Link> links; // links must outlive the pump or probes detach
  for (bpf_program *prog = bpf_object__next_program(obj.get(), nullptr); prog != nullptr;
       prog = bpf_object__next_program(obj.get(), prog)) {
    if (prog == lsm_prog) // D39: attached separately below, only when enforcing
      continue;
    bpf_link *link = bpf_program__attach(prog);
    if (link == nullptr) {
      std::cerr << "aw kernel: attach failed for " << bpf_program__name(prog) << "\n";
      return 2;
    }
    links.emplace_back(link);
  }
  if (enforce_lsm) { // D39: LSM hooks need their own attach call
    bpf_link *link = bpf_program__attach_lsm(lsm_prog);
    if (link == nullptr) {
      std::cerr << "aw kernel: lsm attach failed for check_exec: " << strerror(errno) << "\n";
      return 2;
    }
    links.emplace_back(link);
  }

  bpf_map *pids = bpf_object__find_map_by_name(obj.get(), "agent_pids");
  bpf_map *dropped = bpf_object__find_map_by_name(obj.get(), "dropped");
  bpf_map *events = bpf_object__find_map_by_name(obj.get(), "events");
  bpf_map *deny_bins = bpf_object__find_map_by_name(obj.get(), "deny_bins");
  bpf_map *allow_paths = bpf_object__find_map_by_name(obj.get(), "allow_paths");
  if (!pids || !dropped || !events) {
    std::cerr << "aw kernel: maps missing from object\n";
    return 2;
  }
  if (enforce_lsm && !deny_bins) {
    std::cerr << "aw kernel: deny_bins map missing from object - rebuild sensor.bpf.o\n";
    return 2;
  }
  if (enforce_lsm && !shims.empty() && !allow_paths) {
    std::cerr << "aw kernel: allow_paths map missing from object - rebuild sensor.bpf.o\n";
    return 2;
  }

  std::vector<std::int64_t> watch_pids; // D28: every seeded pid
  int sync_pipe[2] = {-1, -1};
  if (opts.has_run) {
    if (pipe(sync_pipe) != 0) {
      std::cerr << "aw kernel: pipe failed\n";
      return 2;
    }
    const pid_t pid = fork();
    if (pid < 0) {
      std::cerr << "aw kernel: fork failed\n";
      return 2;
    }
    if (pid == 0) { // child: block until the parent seeded the maps (§12.3, no race)
      close(sync_pipe[1]);
      char b = 0;
      while (read(sync_pipe[0], &b, 1) < 0 && errno == EINTR) {
      }
      close(sync_pipe[0]);
      std::vector<char *> argv = to_argv(opts.run_cmd);
      execvp(opts.run_cmd[0].c_str(), argv.data());
      _exit(127);
    }
    watch_pids.push_back(pid);
  } else {
    for (const std::int64_t pid : opts.pids) { // D28: seed every live pid
      if (!proc_start_ticks(pid)) {
        std::cerr << "aw kernel: warning: pid " << pid << " is not running - skipped\n";
        continue;
      }
      watch_pids.push_back(pid);
    }
    if (watch_pids.empty()) {
      std::cerr << "aw kernel: none of the given pids are running\n";
      return 2;
    }
    // D42: subtrees that existed before attach are invisible to the fork
    // probe — their forks happened pre-attach, so an agent worker spawned
    // earlier (e.g. a persistent PTY shell) would escape enforcement. Walk
    // /proc once and track every existing descendant too.
    const auto descendants = existing_descendants(watch_pids);
    watch_pids.insert(watch_pids.end(), descendants.begin(), descendants.end());
    std::cerr << "aw kernel: tracking " << watch_pids.size() << " pid(s): " << opts.pids.size()
              << " root(s) + " << descendants.size() << " existing descendant(s)\n";
  }
  const __u8 one = 1;
  for (const std::int64_t pid : watch_pids) {
    const __u32 seed = static_cast<__u32>(pid);
    if (bpf_map_update_elem(bpf_map__fd(pids), &seed, &one, BPF_ANY) != 0) {
      std::cerr << "aw kernel: cannot seed agent_pids for pid " << pid << "\n";
      return 2;
    }
  }
  if (enforce_lsm) { // D39: deny map seeded before any watched agent can exec
    for (const auto &name : blocked) {
      struct aw_deny_key key = {};
      if (name.size() >= sizeof(key.name)) {
        std::cerr << "aw kernel: warning: blocked name '" << name << "' is too long - skipped\n";
        continue;
      }
      name.copy(key.name, sizeof(key.name) - 1);
      if (bpf_map_update_elem(bpf_map__fd(deny_bins), &key, &one, BPF_ANY) != 0) {
        std::cerr << "aw kernel: cannot seed deny_bins for '" << name << "'\n";
        return 2;
      }
    }
    for (const auto &p : shims) { // D41: exempt the shims so they can speak
      struct aw_allow_key key = {};
      if (p.size() >= sizeof(key.path)) {
        std::cerr << "aw kernel: warning: shim path '" << p << "' is too long - skipped\n";
        continue;
      }
      p.copy(key.path, sizeof(key.path) - 1);
      if (bpf_map_update_elem(bpf_map__fd(allow_paths), &key, &one, BPF_ANY) != 0) {
        std::cerr << "aw kernel: cannot seed allow_paths for '" << p << "'\n";
        return 2;
      }
    }
  }

  const std::int64_t child_pid = watch_pids.front(); // session named after the first
  const auto session_ticks = proc_start_ticks(child_pid);
  const std::string session = make_session(child_pid, session_ticks.value_or(0)); // §12.3

  if (opts.has_run) { // release the child only after load + seed
    if (write(sync_pipe[1], "G", 1) < 0) {
      std::cerr << "aw kernel: child sync write failed\n";
      return 2;
    }
    close(sync_pipe[1]);
    close(sync_pipe[0]);
  }

  Engine engine(rules);
  std::vector<Alert> alerts;
  std::map<std::string, int> dialed;
  const std::map<std::int64_t, std::string> labels = opts.pid_names; // D31: pid -> custom name
  PumpCtx pump_ctx{.engine = &engine,
                   .session = session,
                   .alerts = &alerts,
                   .dialed = &dialed,
                   .verbose = opts.verbose,
                   .seen = 0,
                   .labels = &labels,
                   .default_label = opts.name,
                   .label_memo = {},
                   .telemetry = &telemetry,
                   .blocked_names = &blocked,
                   .kill_fallback = kill_fallback,
                   .shim_paths = &shims,
                   .arg_patterns = &arg_patterns};
  RingBuf rb(ring_buffer__new(bpf_map__fd(events), on_sample, &pump_ctx, nullptr));
  if (!rb) {
    std::cerr << "aw kernel: ring_buffer__new failed\n";
    return 2;
  }

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);

  int wstatus = 0;
  // --pid has no child to wait on: watch until interrupted or max-events (D27).
  // --run: watch until the child exits, then drain and stop.
  bool child_done = false;
  while (pump_ctx.seen < static_cast<std::uint64_t>(opts.max_events) && !g_interrupted) {
    const int n = ring_buffer__poll(rb.get(), 200);
    if (n < 0 && n != -EINTR) {
      std::cerr << "aw kernel: poll error " << n << "\n";
      break;
    }
    if (opts.has_run && waitpid(static_cast<pid_t>(child_pid), &wstatus, WNOHANG) == child_pid)
      child_done = true;
    if (child_done) {
      ring_buffer__poll(rb.get(), 100); // drain briefly, then stop
      break;
    }
  }
  if (opts.has_run && !child_done) {
    kill(static_cast<pid_t>(child_pid), SIGTERM);
    waitpid(static_cast<pid_t>(child_pid), &wstatus, 0);
  }

  __u32 zero = 0;
  __u64 lost = 0;
  if (bpf_map_lookup_elem(bpf_map__fd(dropped), &zero, &lost) != 0)
    lost = 0;
  if (!dialed.empty()) { // D25: port discovery summary
    std::cerr << "agent dialed:";
    for (const auto &[url, n] : dialed)
      std::cerr << " " << url << " x" << n;
    std::cerr << "\n";
  }

  const auto score = score_alerts(alerts);
  telemetry.summary(session, pump_ctx.seen, alerts.size(), dialed, score, lost); // D32
  emit_output(alerts, score, session, opts.json);
  const std::string audit_path =
      opts.audit_path.empty() ? session + ".audit.jsonl" : opts.audit_path;
  auto writer = AuditWriter::open(audit_path);
  if (!writer.is_ok()) {
    std::cerr << "error: " << writer.error() << "\n";
    return 2;
  }
  for (const auto &a : alerts) {
    if (const auto st = writer.value().append(alert_to_json(a)); !st.is_ok()) {
      std::cerr << "error: " << st.error() << "\n";
      return 2;
    }
  }
  return alerts.empty() ? 0 : 1;
}

} // namespace aw::sensor
