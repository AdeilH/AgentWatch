#include "raw_to_event.hpp"

#include <array>
#include <cstdio>

#include "sensitive.hpp"
#include <utility>

namespace aw::sensor {
namespace {

constexpr std::int64_t kOAccmode = 3;    // O_ACCMODE
constexpr std::int64_t kOAppend = 02000; // O_APPEND
constexpr std::int64_t kOTrunc = 01000;  // O_TRUNC
constexpr std::uint32_t kAfInet6 = 10;

std::string ipv4_string(const std::vector<std::uint8_t> &dst) {
  if (dst.size() < 4)
    return "?";
  char buf[16];
  std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", dst[0], dst[1], dst[2], dst[3]);
  return buf;
}

std::string ipv6_string(const std::vector<std::uint8_t> &dst) {
  if (dst.size() < 16)
    return "?";
  char buf[64];
  std::size_t used = 0;
  for (std::size_t i = 0; i < 16; i += 2) {
    const int n = std::snprintf(buf + used, sizeof(buf) - used, "%s%x", i == 0 ? "" : ":",
                                (dst[i] << 8) | dst[i + 1]);
    if (n < 0)
      return "?";
    used += static_cast<std::size_t>(n);
    if (used >= sizeof(buf))
      return "?";
  }
  return buf;
}

} // namespace

std::string join_argv(const std::vector<std::string> &argv) {
  std::string out;
  for (std::size_t i = 0; i < argv.size(); ++i) {
    if (i > 0)
      out.push_back(' ');
    out += argv[i];
  }
  return out;
}

std::string resolve_path(const std::string &path, const std::string &cwd) {
  if (cwd.empty() || path.empty() || path.front() == '/')
    return path;
  return cwd + (cwd.back() == '/' ? "" : "/") + path;
}

std::vector<std::string> split_argv(std::string_view blob) {
  std::vector<std::string> args;
  std::size_t start = 0;
  while (start < blob.size() && args.size() < 8) {
    const std::size_t end = blob.find('\0', start);
    const std::size_t token_end = end == std::string_view::npos ? blob.size() : end;
    if (token_end == start)
      break; // empty token = end of argv
    args.emplace_back(blob.substr(start, token_end - start));
    if (end == std::string_view::npos)
      break;
    start = end + 1;
  }
  return args;
}

std::string make_session(std::int64_t pid, std::int64_t start_ticks) {
  return std::to_string(pid) + "-" + std::to_string(start_ticks);
}

std::string format_endpoint(std::uint32_t family, const std::vector<std::uint8_t> &dst,
                            std::uint16_t port) {
  std::string host = family == kAfInet6 ? ipv6_string(dst) : ipv4_string(dst);
  return host + ":" + std::to_string(port);
}

bool is_sensitive_path(const std::string &path) {
  for (const char *suffix : kSensitiveSuffixes) {
    const std::string s(suffix);
    if (path.size() >= s.size() && path.compare(path.size() - s.size(), s.size(), s) == 0)
      return true;
  }
  return false;
}

bool openat_is_write(std::int64_t flags) {
  return (flags & kOAccmode) != 0 || (flags & kOAppend) != 0 || (flags & kOTrunc) != 0;
}

std::optional<Event> wire_to_event(const WireEvent &w, const std::string &session, std::int64_t ts,
                                   const std::string &cwd) {
  if (w.version != kWireVersion)
    return std::nullopt;
  Event e;
  e.ts = ts;
  e.session = session;
  e.source = "kernel";
  if (w.kind == kEvExec) {
    e.tool = Tool::Exec;
    e.path = w.path;
    e.command = w.argv.empty() ? w.path : join_argv(w.argv);
    return e;
  }
  if (w.kind == kEvDenied) { // D39: the LSM refused this exec — never ran
    e.tool = Tool::Exec;
    e.path = w.path;
    e.command = w.path;
    e.blocked = true;
    return e;
  }
  if (w.kind == kEvConnect) {
    e.tool = Tool::Network;
    e.url = format_endpoint(w.family, w.dst, w.port);
    e.method = "CONNECT";
    e.body_size = 0;
    return e;
  }
  if (w.kind == kEvOpen) {
    e.path = resolve_path(w.path, cwd);
    if (openat_is_write(w.flags)) {
      e.tool = Tool::FileEdit;
      e.content = ""; // metadata only (§12.7)
      return e;
    }
    if (!is_sensitive_path(e.path))
      return std::nullopt; // D19: userspace watch-list filter
    e.tool = Tool::FileRead;
    return e;
  }
  return std::nullopt;
}

} // namespace aw::sensor
