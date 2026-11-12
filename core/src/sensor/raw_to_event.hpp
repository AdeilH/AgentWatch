#pragma once
// Pure raw->Event converters (spec §12.4). No libbpf types cross this boundary.
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "event.hpp"

namespace aw::sensor {

// Mirrors struct aw_wire_event with parsed strings (B4: version checked by loader).
struct WireEvent {
  std::uint32_t version = 0;
  std::uint8_t kind = 0;
  std::uint32_t pid = 0;
  std::int64_t flags = 0;
  std::uint32_t family = 0;
  std::uint16_t port = 0;
  std::vector<std::uint8_t> dst;
  std::string path;
  std::vector<std::string> argv;
};

constexpr std::uint32_t kWireVersion = 1;
constexpr std::uint8_t kEvExec = 1;
constexpr std::uint8_t kEvConnect = 2;
constexpr std::uint8_t kEvOpen = 3;
constexpr std::uint8_t kEvDenied = 4; // D39: exec refused by the deny list

// NUL-separated argv blob -> tokens (max 8, stops at the first empty token).
[[nodiscard]] std::vector<std::string> split_argv(std::string_view blob);
// Session id: "<pid>-<start_ticks>" (spec §12.3).
[[nodiscard]] std::string make_session(std::int64_t pid, std::int64_t start_ticks);
// Dotted quad / colon-hex + ":port" formatting for kernel network events.
[[nodiscard]] std::string format_endpoint(std::uint32_t family,
                                          const std::vector<std::uint8_t> &dst, std::uint16_t port);
// openat flags -> write intent (O_WRONLY/O_RDWR/O_APPEND/O_TRUNC, spec §12.2).
[[nodiscard]] bool openat_is_write(std::int64_t flags);
// Suffix watch list (D19: userspace filtering — the verifier rejected in-kernel loops).
[[nodiscard]] bool is_sensitive_path(const std::string &path);
// Joins argv tokens back into one command line (single source with EXEC mapping).
[[nodiscard]] std::string join_argv(const std::vector<std::string> &argv);
// Applies cwd to a relative path (D7). Absolute paths pass through.
[[nodiscard]] std::string resolve_path(const std::string &path, const std::string &cwd);
// cwd resolves relative openat paths (D7); pass empty to skip resolution.
[[nodiscard]] std::optional<Event> wire_to_event(const WireEvent &w, const std::string &session,
                                                 std::int64_t ts, const std::string &cwd);

} // namespace aw::sensor
