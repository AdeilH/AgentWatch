#include "lexer.hpp"

namespace aw::dsl {
namespace {

constexpr const char *KEYWORDS[] = {"rule",    "patterns", "match", "when",      "then",
                                    "within",  "events",   "where", "why",       "high",
                                    "medium",  "low",      "bash",  "file_edit", "file_read",
                                    "network", "exec",     "any",   "true",      "false"};

bool is_keyword(std::string_view s) {
  for (const char *k : KEYWORDS) {
    if (s == k)
      return true;
  }
  return false;
}

bool is_ident_start(char c) { return (c >= 'a' && c <= 'z') || c == '_'; }
bool is_ident_char(char c) { return is_ident_start(c) || (c >= '0' && c <= '9'); }
bool is_rule_char(char c) { return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; }
bool is_digit(char c) { return c >= '0' && c <= '9'; }

} // namespace

Result<std::vector<Token>> lex(std::string_view src, std::string_view file) {
  std::vector<Token> out;
  int line = 1;
  int col = 1;
  std::size_t i = 0;
  auto fail = [&](int l, int c, const std::string &msg) {
    return Result<std::vector<Token>>::err(std::string(file) + ":" + std::to_string(l) + ":" +
                                           std::to_string(c) + ": " + msg);
  };
  auto push = [&](Tok t, std::string text) { out.push_back(Token{t, std::move(text), line, col}); };

  while (i < src.size()) {
    const char c = src[i];
    if (c == '\n') {
      line++;
      col = 1;
      i++;
      continue;
    }
    if (c == ' ' || c == '\t' || c == '\r') {
      col++;
      i++;
      continue;
    }
    if (c == '/' && i + 1 < src.size() && src[i + 1] == '/') {
      while (i < src.size() && src[i] != '\n') {
        i++;
        col++;
      }
      continue;
    }
    const int tl = line;
    const int tc = col;
    auto two = [&](char second, Tok t, const char *txt) {
      if (i + 1 < src.size() && src[i + 1] == second) {
        out.push_back(Token{t, txt, tl, tc});
        i += 2;
        col += 2;
        return true;
      }
      return false;
    };
    switch (c) {
    case '(':
      push(Tok::LParen, "(");
      i++;
      col++;
      continue;
    case ')':
      push(Tok::RParen, ")");
      i++;
      col++;
      continue;
    case '{':
      push(Tok::LBrace, "{");
      i++;
      col++;
      continue;
    case '}':
      push(Tok::RBrace, "}");
      i++;
      col++;
      continue;
    case '[':
      push(Tok::LBracket, "[");
      i++;
      col++;
      continue;
    case ']':
      push(Tok::RBracket, "]");
      i++;
      col++;
      continue;
    case ',':
      push(Tok::Comma, ",");
      i++;
      col++;
      continue;
    case ';':
      push(Tok::Semi, ";");
      i++;
      col++;
      continue;
    case '=':
      if (two('=', Tok::Eq, "=="))
        continue;
      push(Tok::Equal, "=");
      i++;
      col++;
      continue;
    case '|':
      if (two('|', Tok::Or2, "||"))
        continue;
      return fail(tl, tc, "unexpected '|' (did you mean '||'?)");
    case '&':
      if (two('&', Tok::And2, "&&"))
        continue;
      return fail(tl, tc, "unexpected '&' (did you mean '&&'?)");
    case '!':
      if (two('=', Tok::Ne, "!="))
        continue;
      push(Tok::Bang, "!");
      i++;
      col++;
      continue;
    case '>':
      if (two('=', Tok::Ge, ">="))
        continue;
      push(Tok::Gt, ">");
      i++;
      col++;
      continue;
    case '<':
      if (two('=', Tok::Le, "<="))
        continue;
      push(Tok::Lt, "<");
      i++;
      col++;
      continue;
    default:
      break;
    }
    if (is_digit(c)) {
      std::string text;
      while (i < src.size() && is_digit(src[i])) {
        text.push_back(src[i]);
        i++;
        col++;
      }
      out.push_back(Token{Tok::Int, std::move(text), tl, tc});
      continue;
    }
    if (c == 'r' && i + 1 < src.size() && src[i + 1] == '"') {
      i += 2;
      col += 2;
      std::string text;
      while (i < src.size() && src[i] != '"') {
        if (src[i] == '\n')
          return fail(tl, tc, "unterminated raw string");
        text.push_back(src[i]);
        i++;
        col++;
      }
      if (i >= src.size())
        return fail(tl, tc, "unterminated raw string");
      i++;
      col++;
      out.push_back(Token{Tok::RawStr, std::move(text), tl, tc});
      continue;
    }
    if (c == '"') {
      i++;
      col++;
      std::string text;
      while (i < src.size() && src[i] != '"') {
        if (src[i] == '\n')
          return fail(tl, tc, "unterminated string");
        if (src[i] == '\\') {
          i++;
          col++;
          if (i >= src.size())
            return fail(tl, tc, "unterminated escape");
          if (src[i] == 'n')
            text.push_back('\n');
          else if (src[i] == '"')
            text.push_back('"');
          else if (src[i] == '\\')
            text.push_back('\\');
          else
            return fail(tl, tc, std::string("bad escape '\\") + src[i] + "'");
        } else {
          text.push_back(src[i]);
        }
        i++;
        col++;
      }
      if (i >= src.size())
        return fail(tl, tc, "unterminated string");
      i++;
      col++;
      out.push_back(Token{Tok::Str, std::move(text), tl, tc});
      continue;
    }
    if (is_ident_start(c) || (c >= 'A' && c <= 'Z')) {
      const bool rule = c >= 'A' && c <= 'Z';
      std::string text;
      while (i < src.size() && (rule ? is_rule_char(src[i]) : is_ident_char(src[i]))) {
        text.push_back(src[i]);
        i++;
        col++;
      }
      if (i < src.size() &&
          (is_ident_char(src[i]) || is_rule_char(src[i]) || (src[i] >= 'A' && src[i] <= 'Z')))
        return fail(tl, tc, "malformed identifier '" + text + src[i] + "...' (spec §6.4)");
      if (is_keyword(text))
        out.push_back(Token{Tok::Keyword, std::move(text), tl, tc});
      else
        out.push_back(Token{rule ? Tok::RuleId : Tok::Ident, std::move(text), tl, tc});
      continue;
    }
    return fail(tl, tc, std::string("unexpected character '") + c + "'");
  }
  out.push_back(Token{Tok::End, "", line, col});
  return Result<std::vector<Token>>::ok(std::move(out));
}

} // namespace aw::dsl
