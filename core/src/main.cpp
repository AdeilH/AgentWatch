#include <iostream>

#include "cli.hpp"
#include "dsl/parse.hpp"

#include "version.h"

namespace {

int run_check(const aw::Options &opts) {
  const auto rs = aw::dsl::load_ruleset(opts.input);
  if (!rs.is_ok()) {
    std::cerr << "error: " << rs.error() << "\n";
    return 2;
  }
  std::cout << "check: " << rs.value().rules.size() << " rules, " << rs.value().pattern_count
            << " patterns — OK\n";
  return 0;
}

} // namespace

int main(int argc, char **argv) {
  const auto opts = aw::parse_args(argc, argv);
  if (!opts.is_ok()) {
    std::cerr << aw::usage_text() << "\nerror: " << opts.error() << "\n";
    return 2;
  }
  switch (opts.value().mode) {
  case aw::Mode::Version:
    std::cout << "aw " << AW_VERSION << "\n";
    return 0;
  case aw::Mode::Check:
    return run_check(opts.value());
  case aw::Mode::Scan:
  case aw::Mode::Watch:
  case aw::Mode::Kernel:
  case aw::Mode::Verify:
    std::cerr << "error: mode not built yet\n";
    return 2;
  }
  return 2;
}
