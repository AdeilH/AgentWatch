#pragma once
// DSL lexer (spec §6.4). Every token carries line:col.
#include <string>
#include <string_view>
#include <vector>

#include "result.hpp"

namespace aw::dsl {

enum class Tok {
  Ident,   // [a-z_][a-z0-9_]* — pattern names and word operators
  RuleId,  // [A-Z][A-Z0-9_]* — rule ids
  Keyword, // reserved words (spec §6.4)
  Str,     // "..." with escapes
  RawStr,  // r"..." without escapes
  Int,     // [0-9]+
  LParen,
  RParen,
  LBrace,
  RBrace,
  LBracket,
  RBracket,
  Comma,
  Equal,
  Semi,
  Or2,
  And2,
  Bang,
  Eq,
  Ne,
  Gt,
  Lt,
  Ge,
  Le,
  End,
};

struct Token {
  Tok type = Tok::End;
  std::string text;
  int line = 0;
  int col = 0;
};

[[nodiscard]] Result<std::vector<Token>> lex(std::string_view src, std::string_view file);

} // namespace aw::dsl
