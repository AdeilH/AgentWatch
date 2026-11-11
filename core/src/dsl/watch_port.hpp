#pragma once
// D25: builds the equivalent of a watched-port DSL rule in memory, so
// `aw kernel --watch-port N` is rule-as-data too — detection still lives
// in a Rule, never in sensor or CLI code.
#include <string>
#include <vector>

#include "ast.hpp"

namespace aw::dsl {

[[nodiscard]] Rule make_watch_port_rule(int port);
// Appends one rule per port; no-ops for an empty list.
void inject_watch_port_rules(std::vector<Rule> &rules, const std::vector<int> &ports);

} // namespace aw::dsl
