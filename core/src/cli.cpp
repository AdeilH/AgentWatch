#include "cli.hpp"

#include <string>

namespace aw {
namespace {

std::optional<std::int64_t> to_int(const std::string &s) {
  if (s.empty())
    return std::nullopt;
  std::int64_t value = 0;
  for (const char c : s) {
    if (c < '0' || c > '9')
      return std::nullopt;
    value = value * 10 + (c - '0');
  }
  return value;
}

} // namespace

Result<Options> parse_args(int argc, const char *const *argv) {
  if (argc < 2)
    return Result<Options>::err("missing command");
  Options o;
  const std::string cmd = argv[1];
  if (cmd == "version") {
    o.mode = Mode::Version;
    return Result<Options>::ok(std::move(o));
  }
  if (cmd == "check") {
    o.mode = Mode::Check;
    if (argc > 4)
      return Result<Options>::err("check takes one optional directory");
    o.input = argc > 2 ? argv[2] : "rules";
    return Result<Options>::ok(std::move(o));
  }
  if (cmd == "verify") {
    o.mode = Mode::Verify;
    if (argc != 3)
      return Result<Options>::err("verify takes exactly one audit file");
    o.input = argv[2];
    return Result<Options>::ok(std::move(o));
  }
  if (cmd == "scan")
    o.mode = Mode::Scan;
  else if (cmd == "watch")
    o.mode = Mode::Watch;
  else if (cmd == "kernel")
    o.mode = Mode::Kernel;
  else
    return Result<Options>::err("unknown command '" + cmd + "'");

  std::vector<std::string> positional;
  int i = 2;
  while (i < argc) {
    const std::string a = argv[i];
    if (a == "--rules") {
      if (++i >= argc)
        return Result<Options>::err("--rules needs a value");
      o.rules_dir = argv[i];
    } else if (a == "--audit-path") {
      if (++i >= argc)
        return Result<Options>::err("--audit-path needs a value");
      o.audit_path = argv[i];
    } else if (a == "--json") {
      o.json = true;
    } else if (a == "--watch-port") { // D25
      if (++i >= argc)
        return Result<Options>::err("--watch-port needs a value");
      const auto port = to_int(argv[i]);
      if (!port || *port < 1 || *port > 65535)
        return Result<Options>::err("--watch-port must be an integer in 1..65535");
      o.watch_ports.push_back(static_cast<int>(*port));
    } else if (a == "--pid") { // D28: repeatable; commas allowed; D31: <pid>:<name> labels
      if (++i >= argc)
        return Result<Options>::err("--pid needs a value");
      const std::string list = argv[i];
      std::size_t start = 0;
      while (true) {
        const std::size_t comma = list.find(',', start);
        const std::string tok =
            list.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
        const std::size_t colon = tok.find(':');
        const std::string num = colon == std::string::npos ? tok : tok.substr(0, colon);
        const auto pid = to_int(num);
        if (!pid || *pid <= 0)
          return Result<Options>::err("--pid must be positive integers, optional :name "
                                      "(comma-separated ok)");
        if (colon != std::string::npos) {
          const std::string label = tok.substr(colon + 1);
          if (label.empty())
            return Result<Options>::err("--pid label after ':' must not be empty");
          o.pid_names[*pid] = label;
        }
        o.pids.push_back(*pid);
        if (comma == std::string::npos)
          break;
        start = comma + 1;
      }
    } else if (a == "--block-cmd") { // D39: executable basenames the tree may not run
      if (++i >= argc)
        return Result<Options>::err("--block-cmd needs a value");
      const std::string list = argv[i];
      std::size_t start = 0;
      while (true) {
        const std::size_t comma = list.find(',', start);
        const std::string tok =
            list.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
        if (tok.empty())
          return Result<Options>::err("--block-cmd entries must not be empty");
        if (tok.find('/') != std::string::npos)
          return Result<Options>::err("--block-cmd takes basenames, not paths ('" + tok + "')");
        if (tok.size() >= 64) // AW_DENY_NAME_LEN incl. NUL; longer names can never match
          return Result<Options>::err("--block-cmd names must be shorter than 64 chars");
        o.block_cmds.push_back(tok);
        if (comma == std::string::npos)
          break;
        start = comma + 1;
      }
    } else if (a == "--shim-dir") { // D41: shims that give the agent a readable denial
      if (++i >= argc)
        return Result<Options>::err("--shim-dir needs a value");
      o.shim_dir = argv[i];
      if (o.shim_dir.empty())
        return Result<Options>::err("--shim-dir must not be empty");
    } else if (a == "--name") { // D31: default label for the agent tree
      if (++i >= argc)
        return Result<Options>::err("--name needs a value");
      o.name = argv[i];
      if (o.name.empty())
        return Result<Options>::err("--name must not be empty");
    } else if (a == "--telemetry") { // D32: JSONL side-channel for downstream sinks
      if (++i >= argc)
        return Result<Options>::err("--telemetry needs a value");
      o.telemetry = argv[i];
      if (o.telemetry.empty())
        return Result<Options>::err("--telemetry must not be empty");
    } else if (a == "--verbose") { // D28: live event log while attached
      o.verbose = true;
    } else if (a == "--format") {
      if (++i >= argc)
        return Result<Options>::err("--format needs a value");
      const std::string f = argv[i];
      if (f == "auto")
        o.format = Format::Auto;
      else if (f == "claude")
        o.format = Format::Claude;
      else if (f == "events")
        o.format = Format::Events;
      else
        return Result<Options>::err("--format must be auto|claude|events");
    } else if (a == "--max-events") {
      if (++i >= argc)
        return Result<Options>::err("--max-events needs a value");
      const auto n = to_int(argv[i]);
      if (!n || *n <= 0)
        return Result<Options>::err("--max-events must be a positive integer");
      o.max_events = *n;
    } else if (a == "--run") {
      o.has_run = true;
      o.run_cmd.assign(argv + i + 1, argv + argc);
      if (o.run_cmd.empty())
        return Result<Options>::err("--run needs a command");
      i = argc;
      break;
    } else if (!a.empty() && a[0] == '-') {
      return Result<Options>::err("unknown flag '" + a + "'");
    } else {
      positional.push_back(a);
    }
    i++;
  }
  if ((o.mode == Mode::Scan || o.mode == Mode::Watch) && positional.size() != 1)
    return Result<Options>::err("scan/watch takes exactly one input file");
  if (o.mode == Mode::Kernel) {
    if (o.has_run == !o.pids.empty())
      return Result<Options>::err("kernel needs exactly one of --run/--pid");
  } else {
    if (!o.watch_ports.empty())
      return Result<Options>::err("--watch-port is only valid with 'aw kernel'");
    if (!o.block_cmds.empty())
      return Result<Options>::err("--block-cmd is only valid with 'aw kernel'");
    if (!o.shim_dir.empty())
      return Result<Options>::err("--shim-dir is only valid with 'aw kernel'");
    if (!o.pid_names.empty() || !o.name.empty())
      return Result<Options>::err("--pid name labels / --name are only valid with 'aw kernel'");
    if (!o.telemetry.empty())
      return Result<Options>::err("--telemetry is only valid with 'aw kernel'");
    if (!positional.empty())
      o.input = positional[0];
  }
  return Result<Options>::ok(std::move(o));
}

const char *usage_text() {
  return "usage:\n"
         "  aw scan   <events.jsonl | transcript.jsonl> [--rules DIR] [--audit-path F] [--json]\n"
         "  aw watch  <transcript.jsonl> [same flags]\n"
         "  aw kernel (--run <cmd...> | --pid <pid>[:name][,pid...]) [--name LABEL]\n"
         "            [--watch-port N]... [--block-cmd NAME[,NAME...]]... [--shim-dir DIR]\n"
         "            [--verbose]\n"
         "            [--telemetry FILE] [--rules DIR] [--audit-path F] [--json]\n"
         "            [--max-events N]\n"
         "  aw verify <audit.jsonl>\n"
         "  aw check  [DIR]\n"
         "  aw version";
}

} // namespace aw
