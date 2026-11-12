#include "validate.hpp"

#include <regex>
#include <set>
#include <utility>
#include <variant>
#include <vector>

namespace aw::dsl {
namespace {

constexpr const char *RESERVED[] = {"tool",      "command",     "path",      "url",     "method",
                                    "body_size", "session",     "source",    "blocked", "contains",
                                    "matches",   "starts_with", "ends_with", "in"};

bool field_valid_for(Field f, ToolKey t) {
  if (t == ToolKey::Any)
    return true;
  switch (f) {
  case Field::Command:
    return t == ToolKey::Bash || t == ToolKey::Exec;
  case Field::Path:
    return t == ToolKey::FileEdit || t == ToolKey::FileRead || t == ToolKey::Exec;
  case Field::Url:
  case Field::Method:
  case Field::BodySize:
    return t == ToolKey::Network;
  case Field::Tool:
  case Field::Session:
  case Field::Source:
  case Field::Blocked:
    return true;
  }
  return false;
}

const char *field_name(Field f) {
  switch (f) {
  case Field::Tool:
    return "tool";
  case Field::Command:
    return "command";
  case Field::Path:
    return "path";
  case Field::Url:
    return "url";
  case Field::Method:
    return "method";
  case Field::BodySize:
    return "body_size";
  case Field::Session:
    return "session";
  case Field::Source:
    return "source";
  case Field::Blocked:
    return "blocked";
  }
  return "?";
}

// Resolves PatRefs against this file's pattern table and applies per-comparison
// type checks (spec §6.5). Regex compilation happens here, fail fast.
class Validator {
public:
  Validator(const PatternTable &pats, const std::string &file) : pats_(pats), file_(file) {}

  bool expr(Expr &e, ToolKey tool, LoadError &err) {
    return std::visit([&](auto &node) { return visit_node(node, tool, err); }, e.node);
  }

private:
  const PatternTable &pats_;
  const std::string &file_;

  bool visit_node(Compare &cmp, ToolKey tool, LoadError &err) { return comparison(cmp, tool, err); }
  bool visit_node(Not &n, ToolKey tool, LoadError &err) { return expr(*n.inner, tool, err); }
  bool visit_node(Or &o, ToolKey tool, LoadError &err) { return terms(o.terms, tool, err); }
  bool visit_node(And &a, ToolKey tool, LoadError &err) { return terms(a.terms, tool, err); }

  bool terms(std::vector<Expr> &ts, ToolKey tool, LoadError &err) {
    for (auto &t : ts) {
      if (!expr(t, tool, err))
        return false;
    }
    return true;
  }

  bool operand_field_ok(const Operand &op, ToolKey tool, int line, LoadError &err) {
    const auto *fr = std::get_if<FieldRef>(&op);
    if (fr == nullptr)
      return true;
    if (!field_valid_for(fr->field, tool)) {
      err = LoadError{file_, line, -1,
                      std::string("field '") + field_name(fr->field) + "' is not valid for tool '" +
                          toolkey_to_string(tool) + "'"};
      return false;
    }
    return true;
  }

  bool comparison(Compare &cmp, ToolKey tool, LoadError &err) {
    if (!operand_field_ok(cmp.lhs, tool, cmp.line, err))
      return false;
    if (!cmp.rhs.has_value())
      return true; // bare operand truthiness
    if (!operand_field_ok(*cmp.rhs, tool, cmp.line, err))
      return false;

    if (cmp.op == Op::In) {
      const auto *list = std::get_if<ListLit>(&*cmp.rhs);
      if (list == nullptr) {
        err = LoadError{file_, cmp.line, -1, "'in' requires a list pattern on the right"};
        return false;
      }
      return true;
    }
    if (cmp.op == Op::Matches) {
      auto *str = std::get_if<StrLit>(&*cmp.rhs);
      if (str == nullptr) {
        err =
            LoadError{file_, cmp.line, -1, "'matches' requires a string (use r\"...\" for regex)"};
        return false;
      }
      try {
        str->re = std::regex(str->value);
      } catch (const std::regex_error &e) {
        // Sanctioned catch site #2 (D10): load-time regex compile -> Result error.
        err = LoadError{file_, cmp.line, -1, std::string("bad regex: ") + e.what()};
        return false;
      }
      return true;
    }
    const bool numeric =
        cmp.op == Op::Gt || cmp.op == Op::Lt || cmp.op == Op::Ge || cmp.op == Op::Le;
    if (numeric) {
      const auto *lhs = std::get_if<FieldRef>(&cmp.lhs);
      const auto *rhs = std::get_if<IntLit>(&*cmp.rhs);
      if (lhs == nullptr || lhs->field != Field::BodySize || rhs == nullptr) {
        err = LoadError{file_, cmp.line, -1, "numeric comparisons are only body_size vs INT"};
        return false;
      }
    }
    if (std::holds_alternative<PatRef>(cmp.lhs) || std::holds_alternative<PatRef>(*cmp.rhs)) {
      err = LoadError{file_, cmp.line, -1, "unresolved pattern reference"};
      return false;
    }
    return true;
  }

public:
  bool operand(Operand &op, int line, LoadError &err) {
    auto *ref = std::get_if<PatRef>(&op);
    if (ref == nullptr)
      return true;
    const auto it = pats_.find(ref->name);
    if (it == pats_.end()) {
      err = LoadError{file_, line, -1, "unresolved pattern '" + ref->name + "'"};
      return false;
    }
    if (it->second.is_list)
      op = Operand{ListLit{it->second.values}};
    else
      op = Operand{StrLit{it->second.value, std::nullopt}};
    return true;
  }
};

bool resolve_refs(Expr &e, Validator &v, LoadError &err) {
  struct Resolve {
    Validator &v;
    LoadError &err;
    bool ok = true;
    void walk(Expr &node) {
      if (!ok)
        return;
      std::visit([&](auto &n) { walk_node(n); }, node.node);
    }
    void walk_node(Compare &cmp) {
      ok = ok && v.operand(cmp.lhs, cmp.line, err);
      if (cmp.rhs.has_value())
        ok = ok && v.operand(*cmp.rhs, cmp.line, err);
    }
    void walk_node(Not &n) { walk(*n.inner); }
    void walk_node(Or &o) {
      for (auto &t : o.terms)
        walk(t);
    }
    void walk_node(And &a) {
      for (auto &t : a.terms)
        walk(t);
    }
  } r{v, err};
  r.walk(e);
  return r.ok;
}

bool validate_expr(Expr &e, ToolKey tool, const PatternTable &pats, const std::string &file,
                   LoadError &err) {
  // First resolve PatRefs in place, then run checks.
  Validator v(pats, file);
  if (!resolve_refs(e, v, err))
    return false;
  return v.expr(e, tool, err);
}

} // namespace

std::string format_error(const LoadError &e) {
  std::string where = e.file + ":" + std::to_string(e.line);
  if (e.col > 0)
    where += ":" + std::to_string(e.col);
  return where + ": " + e.msg;
}

bool is_reserved_word(std::string_view s) {
  for (const char *r : RESERVED) {
    if (s == r)
      return true;
  }
  return false;
}

bool validate_file(FileAst &fa, const std::string &file, LoadError &err) {
  std::set<std::string> ids;
  for (auto &rule : fa.rules) {
    if (rule.why.empty()) {
      err = LoadError{file, rule.line, -1,
                      "rule '" + rule.id + "' is missing a required 'why' string"};
      return false;
    }
    if (rule.is_sequence && (rule.within < 1 || rule.within > 1000)) {
      err = LoadError{file, rule.line, -1, "rule '" + rule.id + "' within must be in 1..=1000"};
      return false;
    }
    if (!ids.insert(rule.id).second) {
      err = LoadError{file, rule.line, -1, "duplicate rule id '" + rule.id + "'"};
      return false;
    }
    if (!validate_expr(rule.where, rule.tool, fa.patterns, file, err))
      return false;
    if (rule.is_sequence && !validate_expr(rule.then_where, rule.then_tool, fa.patterns, file, err))
      return false;
  }
  return true;
}

} // namespace aw::dsl
