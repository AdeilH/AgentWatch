#include <iostream>
#include <vector>

#include "audit.hpp"
#include "cli.hpp"
#include "dsl/parse.hpp"
#include "dsl/watch_port.hpp"
#include "engine.hpp"
#include "parser.hpp"
#include "report.hpp"
#include "score.hpp"
#include "sensor/sensor.hpp"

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

int run_verify(const aw::Options &opts) {
  const auto r = aw::verify_audit(opts.input);
  if (!r.is_ok()) {
    std::cerr << "verify: FAILED — " << r.error() << "\n";
    return 1;
  }
  std::cout << "verify: OK — " << r.value() << " records\n";
  return 0;
}

int run_scan(const aw::Options &opts) {
  const auto rules = aw::dsl::load_ruleset(opts.rules_dir);
  if (!rules.is_ok()) {
    std::cerr << "error: " << rules.error() << "\n";
    return 2;
  }
  const auto loaded = aw::load_events(opts.input, opts.format);
  if (!loaded.is_ok()) {
    std::cerr << "error: " << loaded.error() << "\n";
    return 2;
  }
  for (const auto &w : loaded.value().warnings)
    std::cerr << "warn: " << w << "\n";

  aw::Engine engine(rules.value());
  std::vector<aw::Alert> alerts;
  std::string session;
  for (const auto &event : loaded.value().events) {
    auto hits = engine.feed(event);
    if (session.empty() && !event.session.empty())
      session = event.session;
    alerts.insert(alerts.end(), std::make_move_iterator(hits.begin()),
                  std::make_move_iterator(hits.end()));
  }
  const auto score = aw::score_alerts(alerts);
  aw::emit_output(alerts, score, session, opts.json);

  const std::string audit_path =
      opts.audit_path.empty() ? opts.input + ".audit.jsonl" : opts.audit_path;
  auto writer = aw::AuditWriter::open(audit_path);
  if (!writer.is_ok()) {
    std::cerr << "error: " << writer.error() << "\n";
    return 2;
  }
  for (const auto &a : alerts) {
    const auto st = writer.value().append(aw::alert_to_json(a));
    if (!st.is_ok()) {
      std::cerr << "error: " << st.error() << "\n";
      return 2;
    }
  }
  return alerts.empty() ? 0 : 1;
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
  case aw::Mode::Verify:
    return run_verify(opts.value());
  case aw::Mode::Scan:
    return run_scan(opts.value());
  case aw::Mode::Kernel: {
    auto rules = aw::dsl::load_ruleset(opts.value().rules_dir);
    if (!rules.is_ok()) {
      std::cerr << "error: " << rules.error() << "\n";
      return 2;
    }
    aw::dsl::inject_watch_port_rules(rules.value().rules, opts.value().watch_ports);
    return aw::sensor::run_kernel(opts.value(), rules.value());
  }
  case aw::Mode::Watch:
    std::cerr << "error: mode not built yet\n";
    return 2;
  }
  return 2;
}
