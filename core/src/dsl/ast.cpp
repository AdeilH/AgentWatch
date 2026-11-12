#include "ast.hpp"

namespace aw::dsl {

std::optional<Severity> severity_from_string(std::string_view s) {
  if (s == "high")
    return Severity::High;
  if (s == "medium")
    return Severity::Medium;
  if (s == "low")
    return Severity::Low;
  return std::nullopt;
}

const char *severity_to_string(Severity s) {
  switch (s) {
  case Severity::High:
    return "high";
  case Severity::Medium:
    return "medium";
  case Severity::Low:
    return "low";
  }
  return "medium";
}

std::optional<ToolKey> toolkey_from_string(std::string_view s) {
  if (s == "bash")
    return ToolKey::Bash;
  if (s == "file_edit")
    return ToolKey::FileEdit;
  if (s == "file_read")
    return ToolKey::FileRead;
  if (s == "network")
    return ToolKey::Network;
  if (s == "exec")
    return ToolKey::Exec;
  if (s == "any")
    return ToolKey::Any;
  return std::nullopt;
}

const char *toolkey_to_string(ToolKey t) {
  switch (t) {
  case ToolKey::Bash:
    return "bash";
  case ToolKey::FileEdit:
    return "file_edit";
  case ToolKey::FileRead:
    return "file_read";
  case ToolKey::Network:
    return "network";
  case ToolKey::Exec:
    return "exec";
  case ToolKey::Any:
    return "any";
  }
  return "any";
}

std::optional<Field> field_from_string(std::string_view s) {
  if (s == "tool")
    return Field::Tool;
  if (s == "command")
    return Field::Command;
  if (s == "path")
    return Field::Path;
  if (s == "url")
    return Field::Url;
  if (s == "method")
    return Field::Method;
  if (s == "body_size")
    return Field::BodySize;
  if (s == "session")
    return Field::Session;
  if (s == "source")
    return Field::Source;
  if (s == "blocked")
    return Field::Blocked;
  return std::nullopt;
}

} // namespace aw::dsl
