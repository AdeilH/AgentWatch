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
#include <sstream>
#include <string>
#include <vector>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "audit.hpp"
#include "engine.hpp"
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

// Field 4 of /proc/<pid>/stat; parsed after the last ')' so a comm containing
// spaces cannot shift the fields.
std::optional<std::int64_t> proc_ppid(std::int64_t pid) {
  std::ifstream f("/proc/" + std::to_string(pid) + "/stat");
  if (!f)
    return std::nullopt;
  const std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  const auto paren = data.rfind(')');
  if (paren == std::string::npos)
    return std::nullopt;
  std::istringstream ss(data.substr(paren + 1));
  std::string state;
  std::int64_t ppid = 0;
  if (!(ss >> state >> ppid) || ppid <= 0)
    return std::nullopt;
  return ppid;
}

std::string basename_of(const std::string &p) {
  const auto pos = p.find_last_of('/');
  return pos == std::string::npos ? p : p.substr(pos + 1);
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
  if (ctx->verbose) { // D28: live log of every normalized event
    std::cerr << "[event] pid=" << w.pid;
    if (!event->proc.empty())
      std::cerr << " proc=" << event->proc;
    if (!event->agent.empty())
      std::cerr << " agent=" << event->agent;
    std::cerr << " " << tool_to_string(event->tool) << " " << event_primary(*event) << "\n";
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
    bpf_link *link = bpf_program__attach(prog);
    if (link == nullptr) {
      std::cerr << "aw kernel: attach failed for " << bpf_program__name(prog) << "\n";
      return 2;
    }
    links.emplace_back(link);
  }

  bpf_map *pids = bpf_object__find_map_by_name(obj.get(), "agent_pids");
  bpf_map *dropped = bpf_object__find_map_by_name(obj.get(), "dropped");
  bpf_map *events = bpf_object__find_map_by_name(obj.get(), "events");
  if (!pids || !dropped || !events) {
    std::cerr << "aw kernel: maps missing from object\n";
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
  }
  const __u8 one = 1;
  for (const std::int64_t pid : watch_pids) {
    const __u32 seed = static_cast<__u32>(pid);
    if (bpf_map_update_elem(bpf_map__fd(pids), &seed, &one, BPF_ANY) != 0) {
      std::cerr << "aw kernel: cannot seed agent_pids for pid " << pid << "\n";
      return 2;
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
                   .telemetry = &telemetry};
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
