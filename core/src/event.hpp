#pragma once
// Normalized event model (spec §5.1). One closed set of tools, one source tag.
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <json.hpp>

namespace aw {

enum class Tool { Bash, FileEdit, FileRead, Network, Exec };

[[nodiscard]] std::optional<Tool> tool_from_string(std::string_view name);
[[nodiscard]] const char *tool_to_string(Tool tool);

struct Event {
  std::int64_t ts = 0;
  std::string session;
  std::string source = "transcript"; // "transcript" | "kernel"
  Tool tool = Tool::Bash;
  std::string command;
  std::string path;
  std::string url;
  std::string method;
  std::string content;
  std::int64_t body_size = 0;
  std::int64_t pid = 0; // D30: watched process (kernel source); 0 = unknown
  std::string proc;     // D30: process name (exec basename / /proc/<pid>/comm)
  std::string agent;    // D31: user label for the agent (--pid pid:name / --name)
  bool blocked = false; // D39: exec denied by the block list (kernel source only)
};

[[nodiscard]] std::optional<Event> event_from_json(const nlohmann::json &line);
[[nodiscard]] nlohmann::json event_to_json(const Event &event);
// Primary human-readable value (command/path/url) used in alert detail lines.
[[nodiscard]] const std::string &event_primary(const Event &event);

} // namespace aw
