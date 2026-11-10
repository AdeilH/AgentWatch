#pragma once
// Shared parser internals: the recursive-descent Parser class and per-file AST.
#include <string>
#include <vector>

#include "ast.hpp"
#include "lexer.hpp"
#include "validate.hpp"

namespace aw::dsl {

template <class T> using PR = Result<T, LoadError>;

struct Clause {
  ToolKey tool = ToolKey::Any;
  Expr where;
};

bool is_severity_kw(const Token &t);

// Grammar parser over one file's tokens (spec §6.3). Methods are split across
// parse.cpp (rules) and parse_expr.cpp (expressions) to keep files small.
class Parser {
public:
  Parser(std::vector<Token> toks, std::string file)
      : toks_(std::move(toks)), file_(std::move(file)) {}

  [[nodiscard]] PR<FileAst> parse_ruleset();

private:
  friend class ExprParser;

  const Token &peek() const { return toks_[i_]; }
  void advance() {
    if (i_ + 1 < toks_.size())
      i_++;
  }
  bool accept(Tok type) {
    if (peek().type == type) {
      advance();
      return true;
    }
    return false;
  }
  LoadError err_at(const Token &t, const std::string &msg) const {
    return LoadError{file_, t.line, t.col, msg};
  }
  bool keyword_is(const char *kw) const { return peek().type == Tok::Keyword && peek().text == kw; }

  [[nodiscard]] PR<PatternTable> parse_pattern_block();
  [[nodiscard]] PR<Pattern> parse_literal();
  [[nodiscard]] PR<Rule> parse_rule();
  [[nodiscard]] PR<Clause> parse_clause();
  [[nodiscard]] PR<Expr> parse_expr();
  [[nodiscard]] PR<Expr> parse_and_expr();
  [[nodiscard]] PR<Expr> parse_unary();
  [[nodiscard]] PR<Expr> parse_primary();
  [[nodiscard]] PR<Expr> parse_comparison();
  std::optional<Op> parse_op();
  [[nodiscard]] PR<Operand> parse_operand();

  std::vector<Token> toks_;
  std::string file_;
  std::size_t i_ = 0;
};

} // namespace aw::dsl
