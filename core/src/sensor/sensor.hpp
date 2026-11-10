#pragma once
// Kernel sensor entry point (spec §12). Linux-only; a stub exists elsewhere.
#include "cli.hpp"
#include "dsl/ast.hpp"

namespace aw::sensor {

// Runs `aw kernel`; returns the process exit code (0/1/2, spec §8).
[[nodiscard]] int run_kernel(const Options &opts, const dsl::RuleSet &rules);

} // namespace aw::sensor
