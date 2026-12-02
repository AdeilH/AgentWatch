#pragma once
// D42: process-tree helpers (pure userspace, unit-testable without libbpf).
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace aw::sensor {

// Field 4 of /proc/<pid>/stat; parsed after the last ')' so a comm containing
// spaces cannot shift the fields. nullopt when the pid is gone.
[[nodiscard]] std::optional<std::int64_t> proc_ppid(std::int64_t pid);

// Every live descendant of the roots, one /proc pass + BFS. Attach mode seeds
// these too: subtrees that existed before the sensor attached are invisible
// to the fork probe (their forks happened pre-attach), so an agent worker
// spawned earlier — e.g. a persistent PTY shell — would escape enforcement.
// Order is BFS from the roots; the roots themselves are not included.
[[nodiscard]] std::vector<std::int64_t>
existing_descendants(const std::vector<std::int64_t> &roots);

} // namespace aw::sensor
