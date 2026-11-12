#include "event.hpp"

namespace aw {

std::optional<Tool> tool_from_string(std::string_view name) {
  if (name == "bash")
    return Tool::Bash;
  if (name == "file_edit")
    return Tool::FileEdit;
  if (name == "file_read")
    return Tool::FileRead;
  if (name == "network")
    return Tool::Network;
  if (name == "exec")
    return Tool::Exec;
  return std::nullopt;
}

const char *tool_to_string(Tool tool) {
  switch (tool) {
  case Tool::Bash:
    return "bash";
  case Tool::FileEdit:
    return "file_edit";
  case Tool::FileRead:
    return "file_read";
  case Tool::Network:
    return "network";
  case Tool::Exec:
    return "exec";
  }
  return "bash";
}

std::optional<Event> event_from_json(const nlohmann::json &j) {
  if (!j.is_object())
    return std::nullopt;
  const auto tool_it = j.find("tool");
  if (tool_it == j.end() || !tool_it->is_string())
    return std::nullopt;
  const auto tool = tool_from_string(tool_it->get<std::string>());
  if (!tool)
    return std::nullopt;

  Event e;
  e.tool = *tool;
  if (auto it = j.find("ts"); it != j.end() && it->is_number())
    e.ts = it->get<std::int64_t>();
  if (auto it = j.find("session"); it != j.end() && it->is_string())
    e.session = it->get<std::string>();
  if (auto it = j.find("source"); it != j.end() && it->is_string())
    e.source = it->get<std::string>();
  if (auto it = j.find("command"); it != j.end() && it->is_string())
    e.command = it->get<std::string>();
  if (auto it = j.find("path"); it != j.end() && it->is_string())
    e.path = it->get<std::string>();
  if (auto it = j.find("url"); it != j.end() && it->is_string())
    e.url = it->get<std::string>();
  if (auto it = j.find("method"); it != j.end() && it->is_string())
    e.method = it->get<std::string>();
  if (auto it = j.find("content"); it != j.end() && it->is_string())
    e.content = it->get<std::string>();
  if (auto it = j.find("body_size"); it != j.end() && it->is_number())
    e.body_size = it->get<std::int64_t>();
  if (auto it = j.find("pid"); it != j.end() && it->is_number())
    e.pid = it->get<std::int64_t>();
  if (auto it = j.find("proc"); it != j.end() && it->is_string())
    e.proc = it->get<std::string>();
  if (auto it = j.find("agent"); it != j.end() && it->is_string())
    e.agent = it->get<std::string>();
  if (auto it = j.find("blocked"); it != j.end() && it->is_boolean())
    e.blocked = it->get<bool>();
  return e;
}

nlohmann::json event_to_json(const Event &e) {
  nlohmann::json j;
  j["ts"] = e.ts;
  j["session"] = e.session;
  j["source"] = e.source;
  j["tool"] = tool_to_string(e.tool);
  if (!e.command.empty())
    j["command"] = e.command;
  if (!e.path.empty())
    j["path"] = e.path;
  if (!e.url.empty())
    j["url"] = e.url;
  if (!e.method.empty())
    j["method"] = e.method;
  if (e.tool == Tool::FileEdit)
    j["content"] = e.content;
  if (e.tool == Tool::Network)
    j["body_size"] = e.body_size;
  if (e.pid > 0) // D30: attribution fields ride along only when known
    j["pid"] = e.pid;
  if (!e.proc.empty())
    j["proc"] = e.proc;
  if (!e.agent.empty())
    j["agent"] = e.agent;
  if (e.blocked) // D39: rides along only when true, so goldens stay stable
    j["blocked"] = true;
  return j;
}

const std::string &event_primary(const Event &e) {
  switch (e.tool) {
  case Tool::Bash:
  case Tool::Exec:
    return e.command;
  case Tool::FileEdit:
  case Tool::FileRead:
    return e.path;
  case Tool::Network:
    return e.url;
  }
  return e.command;
}

} // namespace aw
