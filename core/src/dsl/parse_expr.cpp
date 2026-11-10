// Expression grammar (spec §6.3): or -> and -> unary -> primary -> comparison.
#include "parse_internal.hpp"

#include <optional>
#include <utility>

namespace aw::dsl {

bool is_severity_kw(const Token &t) {
  return t.type == Tok::Keyword && severity_from_string(t.text).has_value();
}

PR<Expr> Parser::parse_expr() {
  auto first = parse_and_expr();
  if (!first.is_ok())
    return first;
  std::vector<Expr> terms;
  terms.push_back(std::move(first.value()));
  while (accept(Tok::Or2)) {
    auto next = parse_and_expr();
    if (!next.is_ok())
      return next;
    terms.push_back(std::move(next.value()));
  }
  if (terms.size() == 1)
    return PR<Expr>::ok(std::move(terms[0]));
  return PR<Expr>::ok(Expr{Or{std::move(terms)}});
}

PR<Expr> Parser::parse_and_expr() {
  auto first = parse_unary();
  if (!first.is_ok())
    return first;
  std::vector<Expr> terms;
  terms.push_back(std::move(first.value()));
  while (accept(Tok::And2)) {
    auto next = parse_unary();
    if (!next.is_ok())
      return next;
    terms.push_back(std::move(next.value()));
  }
  if (terms.size() == 1)
    return PR<Expr>::ok(std::move(terms[0]));
  return PR<Expr>::ok(Expr{And{std::move(terms)}});
}

PR<Expr> Parser::parse_unary() {
  if (accept(Tok::Bang)) {
    auto inner = parse_unary();
    if (!inner.is_ok())
      return inner;
    auto up = std::make_unique<Expr>(std::move(inner.value()));
    return PR<Expr>::ok(Expr{Not{std::move(up)}});
  }
  return parse_primary();
}

PR<Expr> Parser::parse_primary() {
  if (accept(Tok::LParen)) {
    auto e = parse_expr();
    if (!e.is_ok())
      return e;
    if (!accept(Tok::RParen))
      return PR<Expr>::err(err_at(peek(), "expected ')'"));
    return e;
  }
  return parse_comparison();
}

PR<Expr> Parser::parse_comparison() {
  auto lhs = parse_operand();
  if (!lhs.is_ok())
    return PR<Expr>::err(lhs.error());
  Compare cmp;
  cmp.line = peek().line;
  cmp.lhs = std::move(lhs.value());
  const auto op = parse_op();
  if (!op.has_value())
    return PR<Expr>::ok(Expr{std::move(cmp)}); // bare operand
  cmp.op = *op;
  auto rhs = parse_operand();
  if (!rhs.is_ok())
    return PR<Expr>::err(rhs.error());
  cmp.rhs = std::move(rhs.value());
  return PR<Expr>::ok(Expr{std::move(cmp)});
}

std::optional<Op> Parser::parse_op() {
  const Token &t = peek();
  struct WordOp {
    const char *name;
    Op op;
  };
  static constexpr WordOp WORD_OPS[] = {{"contains", Op::Contains},
                                        {"matches", Op::Matches},
                                        {"starts_with", Op::StartsWith},
                                        {"ends_with", Op::EndsWith},
                                        {"in", Op::In}};
  if (t.type == Tok::Ident) {
    for (const auto &w : WORD_OPS) {
      if (t.text == w.name) {
        advance();
        return w.op;
      }
    }
    return std::nullopt;
  }
  const std::pair<Tok, Op> SYM_OPS[] = {{Tok::Eq, Op::Eq}, {Tok::Ne, Op::Ne}, {Tok::Gt, Op::Gt},
                                        {Tok::Lt, Op::Lt}, {Tok::Ge, Op::Ge}, {Tok::Le, Op::Le}};
  for (const auto &s : SYM_OPS) {
    if (t.type == s.first) {
      advance();
      return s.second;
    }
  }
  return std::nullopt;
}

PR<Operand> Parser::parse_operand() {
  const Token &t = peek();
  if (t.type == Tok::Str || t.type == Tok::RawStr) {
    advance();
    return PR<Operand>::ok(Operand{StrLit{t.text, std::nullopt}});
  }
  if (t.type == Tok::Int) {
    advance();
    return PR<Operand>::ok(Operand{IntLit{std::stoll(t.text)}});
  }
  if (t.type == Tok::Keyword && (t.text == "true" || t.text == "false")) {
    advance();
    return PR<Operand>::ok(Operand{StrLit{t.text, std::nullopt}});
  }
  if (t.type == Tok::Ident) {
    advance();
    const auto f = field_from_string(t.text);
    if (f.has_value())
      return PR<Operand>::ok(Operand{FieldRef{*f}});
    return PR<Operand>::ok(Operand{PatRef{t.text}});
  }
  return PR<Operand>::err(err_at(t, "expected field, pattern name, or literal"));
}

} // namespace aw::dsl
