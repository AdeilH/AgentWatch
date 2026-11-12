#pragma once
// DSL AST (spec §6.3). std::variant + std::visit everywhere; no inheritance.
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <regex>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace aw::dsl {

enum class Severity { High, Medium, Low };
[[nodiscard]] std::optional<Severity> severity_from_string(std::string_view s);
[[nodiscard]] const char *severity_to_string(Severity s);

enum class ToolKey { Bash, FileEdit, FileRead, Network, Exec, Any };
[[nodiscard]] std::optional<ToolKey> toolkey_from_string(std::string_view s);
[[nodiscard]] const char *toolkey_to_string(ToolKey t);

enum class Field { Tool, Command, Path, Url, Method, BodySize, Session, Source, Blocked };
[[nodiscard]] std::optional<Field> field_from_string(std::string_view s);

enum class Op { Eq, Ne, Contains, Matches, StartsWith, EndsWith, In, Gt, Lt, Ge, Le };

struct FieldRef {
  Field field;
};
struct StrLit {
  std::string value;
  std::optional<std::regex> re; // set only for `matches` right-hand sides
};
struct IntLit {
  std::int64_t value;
};
struct ListLit {
  std::vector<std::string> values;
}; // resolved list pattern
struct PatRef {
  std::string name;
}; // pre-resolution only
using Operand = std::variant<FieldRef, StrLit, IntLit, ListLit, PatRef>;

struct Expr;

struct Compare {
  Operand lhs;
  Op op = Op::Eq;
  std::optional<Operand> rhs; // empty = bare-operand truthiness
  int line = 0;               // source line of the comparison start
};
struct Not {
  std::unique_ptr<Expr> inner;
}; // recursive AST needs indirection (rule C3 exception, documented)
struct Or {
  std::vector<Expr> terms;
};
struct And {
  std::vector<Expr> terms;
};

struct Expr {
  std::variant<Compare, Not, Or, And> node;
};

struct Rule {
  std::string id;
  std::string description;
  std::string why;
  Severity severity = Severity::Medium;
  ToolKey tool = ToolKey::Any;
  Expr where;
  bool is_sequence = false;
  ToolKey then_tool = ToolKey::Any;
  Expr then_where;
  std::int64_t within = 0;
  int line = 0;
};

struct Pattern {
  bool is_list = false;
  std::string value;
  std::vector<std::string> values;
};
using PatternTable = std::map<std::string, Pattern>;

struct FileAst {
  PatternTable patterns;
  std::vector<Rule> rules;
};

struct RuleSet {
  std::vector<Rule> rules;
  std::size_t pattern_count = 0;
};

} // namespace aw::dsl
