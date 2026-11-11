#include "engine.hpp"

#include <cstdlib>
#include <utility>

namespace aw {

Engine::Engine(const dsl::RuleSet &rules, std::string home) : rules_(rules) {
  // Empty home falls back to $HOME — the ~ expansion target (spec §6.5).
  if (home.empty()) {
    if (const char *h = std::getenv("HOME"); h != nullptr)
      home = h;
  }
  evaluators_.reserve(rules.rules.size());
  for (const auto &rule : rules.rules)
    evaluators_.emplace_back(rule, home);
  seq_.resize(rules.rules.size());
}

std::vector<Alert> Engine::feed(const Event &event) {
  std::vector<Alert> alerts;
  for (std::size_t i = 0; i < evaluators_.size(); ++i) {
    if (!evaluators_[i].feed(event, index_, seq_[i]))
      continue;
    const dsl::Rule &rule = rules_.rules[i];
    Alert a;
    a.rule = rule.id;
    a.severity = dsl::severity_to_string(rule.severity);
    a.tool = tool_to_string(event.tool);
    a.summary = rule.description;
    a.why = rule.why;
    a.event_ts = event.ts;
    a.session = event.session;
    a.detail = event_primary(event) + " (" + event.source + ")";
    a.pid = event.pid; // D30: attribution travels with every alert
    a.proc = event.proc;
    a.agent = event.agent;
    alerts.push_back(std::move(a));
  }
  index_++;
  return alerts;
}

} // namespace aw
