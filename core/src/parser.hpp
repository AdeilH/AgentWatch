#pragma once
// Ingestion: Claude Code transcript JSONL and normalized event JSONL (spec §5.1).
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "event.hpp"
#include "result.hpp"

namespace aw {

enum class Format { Auto, Claude, Events };

struct LoadedEvents {
  std::vector<Event> events;
  std::size_t total_lines = 0;
  std::size_t skipped = 0;
  std::vector<std::string> warnings;
};

[[nodiscard]] std::optional<nlohmann::json> parse_json(std::string_view line);
[[nodiscard]] std::optional<std::int64_t> parse_iso8601(std::string_view ts);
[[nodiscard]] std::vector<Event> claude_line_to_events(std::string_view line, std::string &err);
[[nodiscard]] std::optional<Event> events_line_to_event(std::string_view line, std::string &err);
[[nodiscard]] Result<LoadedEvents> load_events(std::string_view path, Format fmt);

} // namespace aw
