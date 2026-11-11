#include "watch_port.hpp"

#include <regex>
#include <utility>

namespace aw::dsl {

Rule make_watch_port_rule(int port) {
  Rule r;
  r.id = "WATCHED_PORT_CLI_" + std::to_string(port);
  r.description = "agent dialed watched port " + std::to_string(port) + " (--watch-port)";
  r.why = "you asked to watch this port; check what the agent sent there";
  r.severity = Severity::Medium;
  r.tool = ToolKey::Network;
  r.line = 0;

  Compare source_is_kernel;
  source_is_kernel.line = 0;
  source_is_kernel.lhs = FieldRef{Field::Source};
  source_is_kernel.op = Op::Eq;
  source_is_kernel.rhs = Operand{StrLit{"kernel", std::nullopt}};

  Compare url_matches_port;
  url_matches_port.line = 0;
  url_matches_port.lhs = FieldRef{Field::Url};
  url_matches_port.op = Op::Matches;
  StrLit pattern;
  pattern.value = ":" + std::to_string(port) + "$";
  pattern.re = std::regex(pattern.value); // literal digits: cannot fail
  url_matches_port.rhs = Operand{std::move(pattern)};

  And both;
  both.terms.push_back(Expr{std::move(source_is_kernel)});
  both.terms.push_back(Expr{std::move(url_matches_port)});
  r.where = Expr{std::move(both)};
  return r;
}

void inject_watch_port_rules(std::vector<Rule> &rules, const std::vector<int> &ports) {
  for (const int port : ports)
    rules.push_back(make_watch_port_rule(port));
}

} // namespace aw::dsl
