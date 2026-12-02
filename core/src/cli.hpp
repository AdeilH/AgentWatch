#pragma once
// Hand-rolled arg parsing (spec §8). Exit codes: 0 clean, 1 alerts, 2 usage/IO/priv/error.
#include <map>
#include <string>
#include <vector>

#include "parser.hpp"
#include "result.hpp"

namespace aw {

enum class Mode { Scan, Watch, Kernel, Verify, Check, Version };

struct Options {
  Mode mode = Mode::Version;
  std::string input;
  std::string rules_dir = "rules";
  std::string audit_path;
  bool json = false;
  Format format = Format::Auto;
  bool has_run = false;
  std::vector<std::string> run_cmd;
  std::vector<std::int64_t> pids; // D28: attach to one or more agent pids
  bool verbose = false;           // D28: print every event as it arrives
  std::int64_t max_events = 100000;
  std::vector<int> watch_ports;                  // D25: injects a watched-port rule at startup
  std::map<std::int64_t, std::string> pid_names; // D31: --pid <pid>:<name> labels
  std::string name;                              // D31: --name, label for the agent tree
  std::string telemetry;                         // D32: --telemetry FILE (JSONL side-channel)
  std::vector<std::string> block_cmds;           // D39: --block-cmd names (merged with rules dir)
  std::string shim_dir;                          // D41: --shim-dir, message-shim scripts dir
};

[[nodiscard]] Result<Options> parse_args(int argc, const char *const *argv);
[[nodiscard]] const char *usage_text();

} // namespace aw
