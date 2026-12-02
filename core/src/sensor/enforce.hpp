#pragma once
// D39: block-list helpers (pure userspace, unit-testable without libbpf).
#include <map>
#include <set>
#include <string>
#include <vector>

namespace aw::sensor {

// Parses <rules_dir>/blocked-commands: one executable basename per line,
// '#' comments, blank lines ignored. A missing file is an empty list, not an
// error — a CLI-only block list is valid.
[[nodiscard]] std::vector<std::string> load_blocked_commands(const std::string &rules_dir);

// D43: parses <rules_dir>/blocked-args — "name: pat1, pat2" lines where each
// pattern is a substring of the joined argv that makes the binary
// destructive (e.g. python3: rmtree). '#' comments, blank lines ignored;
// malformed lines (no ':', no usable patterns, path-like name) are skipped.
// A missing file means no patterns. These names are NOT basename-denied.
[[nodiscard]] std::map<std::string, std::vector<std::string>>
load_blocked_args(const std::string &rules_dir);

// D43: the pattern that fires for this basename inside the joined argv
// (space-joined, argv[0] included), or nullptr. Pure — the returned pointer
// points into the map.
[[nodiscard]] const std::string *
arg_pattern_hit(const std::map<std::string, std::vector<std::string>> &patterns,
                const std::string &basename, const std::string &joined);

// File names + CLI --block-cmd names merged into one unique name set.
[[nodiscard]] std::set<std::string> blocked_set(const std::vector<std::string> &file_names,
                                                const std::vector<std::string> &cli_names);

// D41: <shim-dir>/<name> path per blocked name — the allow map keys and the
// userspace shim-exec marker. Empty shim_dir yields an empty set; joining is
// deliberately lexical (bash execve's the literal PATH-entry string), only
// trailing slashes are normalized; names longer than the deny key can never
// match and are skipped, mirroring deny seeding.
[[nodiscard]] std::set<std::string> shim_paths_for(const std::string &shim_dir,
                                                   const std::set<std::string> &blocked);

// True when "bpf" appears in the active LSM list (default
// /sys/kernel/security/lsm). A path parameter keeps this unit-testable.
[[nodiscard]] bool lsm_bpf_active(const std::string &path = "/sys/kernel/security/lsm");

// Text after the last '/'; the whole string when there is no slash.
[[nodiscard]] std::string basename_of(std::string_view p);

} // namespace aw::sensor
