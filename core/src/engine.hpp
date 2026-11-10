#pragma once
// Engine: normalized event stream x RuleSet -> alerts (spec §4).
#include <cstddef>
#include <string>
#include <vector>

#include "dsl/ast.hpp"
#include "dsl/eval.hpp"
#include "event.hpp"

namespace aw {

struct Alert {
  std::string rule;
  std::string severity;
  std::string tool;
  std::string summary;
  std::string why;
  std::int64_t event_ts = 0;
  std::string session;
  std::string detail;
};

class Engine {
public:
  explicit Engine(const dsl::RuleSet &rules, std::string home = "");
  // Feed one event; returns the alerts it produced.
  [[nodiscard]] std::vector<Alert> feed(const Event &event);

private:
  std::vector<dsl::RuleEvaluator> evaluators_;
  std::vector<dsl::SeqState> seq_;
  std::size_t index_ = 0;
  const dsl::RuleSet &rules_;
};

} // namespace aw
