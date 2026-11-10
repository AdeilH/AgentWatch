#pragma once
// Tree-walking evaluator (spec §6.5). No codegen, no caching beyond window state.
#include <cstddef>
#include <string>
#include <vector>

#include "ast.hpp"
#include "event.hpp"

namespace aw::dsl {

struct SeqState {
  bool primed = false;
  std::size_t prime_index = 0;
};

[[nodiscard]] bool rule_applies(const Rule &rule, const Event &event);
[[nodiscard]] bool eval_expr(const Expr &expr, const Event &event, const std::string &home);

// One evaluator per rule; feed() drives single-clause and when/then rules alike.
class RuleEvaluator {
public:
  RuleEvaluator(const Rule &rule, std::string home) : rule_(rule), home_(std::move(home)) {}

  // Returns true when this event fires the rule (window semantics: §6.5).
  [[nodiscard]] bool feed(const Event &event, std::size_t index, SeqState &state);

private:
  const Rule &rule_;
  std::string home_;
};

} // namespace aw::dsl
