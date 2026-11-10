#include "parser.hpp"

#include <fstream>
#include <utility>

namespace aw {

// The single catch in the codebase (spec C1): nlohmann parse errors become nullopt.
std::optional<nlohmann::json> parse_json(std::string_view line) {
  try {
    return nlohmann::json::parse(line);
  } catch (const nlohmann::json::parse_error &) {
    return std::nullopt;
  }
}

namespace {

std::int64_t days_from_civil(std::int64_t y, unsigned m, unsigned d) {
  y -= m <= 2;
  const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = static_cast<unsigned>(y - era * 400);
  const unsigned doy = (153 * (m > 2 ? static_cast<unsigned>(m) - 3U : m + 9) + 2) / 5 + d - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + static_cast<std::int64_t>(doe) - 719468;
}

std::optional<unsigned> digits_to_uint(std::string_view s) {
  if (s.empty())
    return std::nullopt;
  unsigned value = 0;
  for (const char c : s) {
    if (c < '0' || c > '9')
      return std::nullopt;
    value = value * 10U + static_cast<unsigned>(c - '0');
  }
  return value;
}

} // namespace

std::optional<std::int64_t> parse_iso8601(std::string_view s) {
  if (s.size() < 19)
    return std::nullopt;
  const auto y = digits_to_uint(s.substr(0, 4));
  const auto mo = digits_to_uint(s.substr(5, 2));
  const auto d = digits_to_uint(s.substr(8, 2));
  const auto h = digits_to_uint(s.substr(11, 2));
  const auto mi = digits_to_uint(s.substr(14, 2));
  const auto sec = digits_to_uint(s.substr(17, 2));
  if (!y || !mo || !d || !h || !mi || !sec)
    return std::nullopt;
  if (s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != 't' && s[10] != ' '))
    return std::nullopt;
  if (s[13] != ':' || s[16] != ':')
    return std::nullopt;
  if (*mo < 1 || *mo > 12 || *d < 1 || *d > 31 || *h > 23 || *mi > 59 || *sec > 60)
    return std::nullopt;

  std::int64_t offset = 0;
  if (s.size() > 19 && (s[19] == '+' || s[19] == '-')) {
    const auto oh = digits_to_uint(s.substr(20, 2));
    const auto om = digits_to_uint(s.substr(23, 2));
    if (!oh || !om || s.size() < 25 || s[22] != ':')
      return std::nullopt;
    offset = static_cast<std::int64_t>(*oh) * 3600 + static_cast<std::int64_t>(*om) * 60;
    if (s[19] == '-')
      offset = -offset;
  }
  const std::int64_t days = days_from_civil(static_cast<std::int64_t>(*y), *mo, *d);
  const std::int64_t secs =
      static_cast<std::int64_t>(*h) * 3600 + static_cast<std::int64_t>(*mi) * 60 + *sec;
  return days * 86400 + secs - offset;
}

namespace {

const std::string &get_str(const nlohmann::json &j, const char *key) {
  static const std::string empty;
  const auto it = j.find(key);
  if (it != j.end() && it->is_string())
    return it->get_ref<const std::string &>();
  return empty;
}

std::optional<Event> tool_use_to_event(const nlohmann::json &block, std::int64_t ts,
                                       const std::string &session) {
  const std::string &name = get_str(block, "name");
  const auto input_it = block.find("input");
  if (input_it == block.end() || !input_it->is_object())
    return std::nullopt;
  const nlohmann::json &input = *input_it;

  Event e;
  e.ts = ts;
  e.session = session;
  e.source = "transcript";
  if (name == "Bash") {
    e.tool = Tool::Bash;
    e.command = get_str(input, "command");
  } else if (name == "Write") {
    e.tool = Tool::FileEdit;
    e.path = get_str(input, "file_path");
    e.content = get_str(input, "content");
  } else if (name == "Edit" || name == "MultiEdit") {
    e.tool = Tool::FileEdit;
    e.path = get_str(input, "file_path");
    e.content = get_str(input, "new_string");
  } else if (name == "Read") {
    e.tool = Tool::FileRead;
    e.path = get_str(input, "file_path");
  } else if (name == "WebFetch") {
    e.tool = Tool::Network;
    e.url = get_str(input, "url");
    e.method = "GET";
  } else {
    return std::nullopt; // harness-internal tools are dropped, not guessed (spec §5.1)
  }
  return e;
}

} // namespace

std::vector<Event> claude_line_to_events(std::string_view line, std::string &err) {
  err.clear();
  const auto j = parse_json(line);
  if (!j || !j->is_object()) {
    err = "not a JSON object";
    return {};
  }
  const auto type_it = j->find("type");
  if (type_it == j->end() || !type_it->is_string() || type_it->get<std::string>() != "assistant")
    return {};

  const auto msg_it = j->find("message");
  const auto content_it = msg_it != j->end() ? msg_it->find("content") : j->end();
  if (msg_it == j->end() || content_it == msg_it->end() || !content_it->is_array())
    return {};

  std::int64_t ts = 0;
  if (auto ts_it = j->find("timestamp"); ts_it != j->end() && ts_it->is_string()) {
    if (auto parsed = parse_iso8601(ts_it->get_ref<const std::string &>()))
      ts = *parsed;
  }
  const std::string &session = get_str(*j, "session_id");

  std::vector<Event> events;
  for (const auto &block : *content_it) {
    if (!block.is_object() || get_str(block, "type") != "tool_use")
      continue;
    auto event = tool_use_to_event(block, ts, session);
    if (!event) {
      err = "tool_use block with unusable input";
      continue;
    }
    events.push_back(std::move(*event));
  }
  return events;
}

std::optional<Event> events_line_to_event(std::string_view line, std::string &err) {
  err.clear();
  const auto j = parse_json(line);
  if (!j || !j->is_object()) {
    err = "not a JSON object";
    return std::nullopt;
  }
  auto event = event_from_json(*j);
  if (!event)
    err = "not a normalized event (missing/unknown tool)";
  return event;
}

namespace {

Format detect_format(const nlohmann::json &j) {
  if (!j.is_object())
    return Format::Auto;
  if (j.find("tool") != j.end())
    return Format::Events;
  if (j.find("type") != j.end())
    return Format::Claude;
  return Format::Auto;
}

void record_skip(LoadedEvents &out, std::size_t lineno, const std::string &err) {
  out.skipped++;
  out.warnings.push_back("line " + std::to_string(lineno) + ": " + err);
}

} // namespace

Result<LoadedEvents> load_events(std::string_view path, Format fmt) {
  std::ifstream in{std::string(path)};
  if (!in)
    return Result<LoadedEvents>::err("cannot open " + std::string(path));

  LoadedEvents out;
  std::string line;
  std::size_t lineno = 0;
  Format active = fmt;
  while (std::getline(in, line)) {
    lineno++;
    if (line.find_first_not_of(" \t\r") == std::string::npos)
      continue;
    out.total_lines++;

    if (active == Format::Auto) {
      const auto j = parse_json(line);
      const Format seen = j ? detect_format(*j) : Format::Auto;
      if (seen == Format::Auto) {
        record_skip(out, lineno, "unrecognized format");
        continue;
      }
      active = seen;
    }

    std::string err;
    if (active == Format::Claude) {
      auto events = claude_line_to_events(line, err);
      if (!err.empty()) {
        record_skip(out, lineno, err);
        continue;
      }
      out.events.insert(out.events.end(), std::make_move_iterator(events.begin()),
                        std::make_move_iterator(events.end()));
    } else {
      auto event = events_line_to_event(line, err);
      if (!event) {
        record_skip(out, lineno, err);
        continue;
      }
      out.events.push_back(std::move(*event));
    }
  }
  return Result<LoadedEvents>::ok(std::move(out));
}

} // namespace aw
