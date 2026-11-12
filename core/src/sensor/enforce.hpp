#pragma once
// D39: block-list helpers (pure userspace, unit-testable without libbpf).
#include <set>
#include <string>
#include <vector>

namespace aw::sensor {

// Parses <rules_dir>/blocked-commands: one executable basename per line,
// '#' comments, blank lines ignored. A missing file is an empty list, not an
// error — a CLI-only block list is valid.
[[nodiscard]] std::vector<std::string> load_blocked_commands(const std::string &rules_dir);

// File names + CLI --block-cmd names merged into one unique name set.
[[nodiscard]] std::set<std::string> blocked_set(const std::vector<std::string> &file_names,
                                                const std::vector<std::string> &cli_names);

// True when "bpf" appears in the active LSM list (default
// /sys/kernel/security/lsm). A path parameter keeps this unit-testable.
[[nodiscard]] bool lsm_bpf_active(const std::string &path = "/sys/kernel/security/lsm");

// Text after the last '/'; the whole string when there is no slash.
[[nodiscard]] std::string basename_of(std::string_view p);

} // namespace aw::sensor
