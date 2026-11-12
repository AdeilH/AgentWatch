#include "eval.hpp"

#include <optional>
#include <regex>
#include <type_traits>
#include <utility>
#include <variant>

namespace aw::dsl {
namespace {

// A field the event does not carry becomes "no value" -> comparison false (§6.5).
struct Value {
  std::optional<std::string> text;
  std::optional<std::int64_t> num;
};

std::string expand_home(const std::string &s, const std::string &home) {
  if (s == "~")
    return home;
  if (s.rfind("~/", 0) == 0)
    return home + s.substr(1);
  return s;
}

Value field_value(Field f, const Event &e) {
  switch (f) {
  case Field::Tool:
    return Value{tool_to_string(e.tool), std::nullopt};
  case Field::Command:
    return e.tool == Tool::Bash || e.tool == Tool::Exec ? Value{e.command, std::nullopt} : Value{};
  case Field::Path:
    return e.tool == Tool::FileEdit || e.tool == Tool::FileRead || e.tool == Tool::Exec
               ? Value{e.path, std::nullopt}
               : Value{};
  case Field::Url:
    return e.tool == Tool::Network ? Value{e.url, std::nullopt} : Value{};
  case Field::Method:
    return e.tool == Tool::Network ? Value{e.method, std::nullopt} : Value{};
  case Field::BodySize:
    return e.tool == Tool::Network ? Value{std::nullopt, e.body_size} : Value{};
  case Field::Session:
    return Value{e.session, std::nullopt};
  case Field::Source:
    return Value{e.source, std::nullopt};
  case Field::Blocked: // D39: "true" only when set; otherwise no value -> false
    return e.blocked ? Value{std::string("true"), std::nullopt} : Value{};
  }
  return Value{};
}

Value operand_value(const Operand &op, const Event &e, const std::string &home) {
  if (const auto *f = std::get_if<FieldRef>(&op))
    return field_value(f->field, e);
  if (const auto *s = std::get_if<StrLit>(&op))
    return Value{expand_home(s->value, home), std::nullopt};
  if (const auto *i = std::get_if<IntLit>(&op))
    return Value{std::nullopt, i->value};
  return Value{}; // ListLit has no scalar value
}

bool strings_equal(const Value &l, const Value &r) {
  return l.text.has_value() && r.text.has_value() && *l.text == *r.text;
}

bool compare(const Compare &cmp, const Event &e, const std::string &home) {
  const Value lhs = operand_value(cmp.lhs, e, home);
  if (!cmp.rhs.has_value()) { // bare operand truthiness
    return (lhs.text.has_value() && !lhs.text->empty()) || (lhs.num.has_value() && *lhs.num != 0);
  }
  const Value rhs = operand_value(*cmp.rhs, e, home);

  switch (cmp.op) {
  case Op::Eq:
    return strings_equal(lhs, rhs) || (lhs.num.has_value() && lhs.num == rhs.num);
  case Op::Ne: {
    if (lhs.text.has_value() && rhs.text.has_value())
      return *lhs.text != *rhs.text;
    if (lhs.num.has_value() && rhs.num.has_value())
      return *lhs.num != *rhs.num;
    return false; // type mismatch or missing value -> false; `!` applies after
  }
  case Op::Contains:
    return lhs.text.has_value() && rhs.text.has_value() &&
           lhs.text->find(*rhs.text) != std::string::npos;
  case Op::Matches: {
    if (!lhs.text.has_value())
      return false;
    const auto *str = std::get_if<StrLit>(&*cmp.rhs);
    if (str == nullptr || !str->re.has_value())
      return false;
    return std::regex_search(*lhs.text, *str->re);
  }
  case Op::StartsWith:
    return lhs.text.has_value() && rhs.text.has_value() && lhs.text->rfind(*rhs.text, 0) == 0;
  case Op::EndsWith: {
    if (!lhs.text.has_value() || !rhs.text.has_value() || rhs.text->size() > lhs.text->size())
      return false;
    return lhs.text->compare(lhs.text->size() - rhs.text->size(), rhs.text->size(), *rhs.text) == 0;
  }
  case Op::In: {
    if (!lhs.text.has_value())
      return false;
    const auto *list = std::get_if<ListLit>(&*cmp.rhs);
    if (list == nullptr)
      return false;
    for (const auto &item : list->values) {
      if (*lhs.text == expand_home(item, home))
        return true;
    }
    return false;
  }
  case Op::Gt:
    return lhs.num.has_value() && rhs.num.has_value() && *lhs.num > *rhs.num;
  case Op::Lt:
    return lhs.num.has_value() && rhs.num.has_value() && *lhs.num < *rhs.num;
  case Op::Ge:
    return lhs.num.has_value() && rhs.num.has_value() && *lhs.num >= *rhs.num;
  case Op::Le:
    return lhs.num.has_value() && rhs.num.has_value() && *lhs.num <= *rhs.num;
  }
  return false;
}

} // namespace

bool toolkey_matches(ToolKey key, const Event &event) {
  if (key == ToolKey::Any)
    return true;
  switch (event.tool) {
  case Tool::Bash:
    return key == ToolKey::Bash;
  case Tool::FileEdit:
    return key == ToolKey::FileEdit;
  case Tool::FileRead:
    return key == ToolKey::FileRead;
  case Tool::Network:
    return key == ToolKey::Network;
  case Tool::Exec:
    return key == ToolKey::Exec;
  }
  return false;
}

bool rule_applies(const Rule &rule, const Event &event) {
  return toolkey_matches(rule.tool, event);
}

bool eval_expr(const Expr &expr, const Event &event, const std::string &home) {
  return std::visit(
      [&](const auto &node) -> bool {
        using T = std::decay_t<decltype(node)>;
        if constexpr (std::is_same_v<T, Compare>) {
          return compare(node, event, home);
        } else if constexpr (std::is_same_v<T, Not>) {
          return !eval_expr(*node.inner, event, home);
        } else if constexpr (std::is_same_v<T, Or>) {
          for (const auto &term : node.terms) {
            if (eval_expr(term, event, home))
              return true;
          }
          return false;
        } else {
          for (const auto &term : node.terms) {
            if (!eval_expr(term, event, home))
              return false;
          }
          return true;
        }
      },
      expr.node);
}

bool RuleEvaluator::feed(const Event &event, std::size_t index, SeqState &state) {
  if (!rule_applies(rule_, event))
    return false;
  if (!rule_.is_sequence)
    return eval_expr(rule_.where, event, home_);

  // when/then window (spec §6.5): prime, re-prime, expire, fire once.
  if (state.primed && index - state.prime_index > static_cast<std::size_t>(rule_.within))
    state.primed = false;

  if (state.primed && toolkey_matches(rule_.then_tool, event) &&
      eval_expr(rule_.then_where, event, home_)) {
    state.primed = false;
    if (rule_applies(rule_, event) && eval_expr(rule_.where, event, home_)) {
      state.primed = true; // the firing event itself re-primes (D14)
      state.prime_index = index;
    }
    return true;
  }
  if (rule_applies(rule_, event) && eval_expr(rule_.where, event, home_)) {
    state.primed = true;
    state.prime_index = index;
  }
  return false;
}

} // namespace aw::dsl
