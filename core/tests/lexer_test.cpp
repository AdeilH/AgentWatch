#include <string>

#include <doctest.h>

#include "dsl/lexer.hpp"

using aw::dsl::lex;
using aw::dsl::Tok;
using aw::dsl::Token;

static std::vector<aw::dsl::Token> lex_ok(const std::string &src) {
  const auto r = lex(src, "test.aw");
  REQUIRE(r.is_ok());
  return r.value();
}

TEST_CASE("lex basic rule") {
  const auto toks =
      lex_ok(R"(rule X "d" high { match bash where command matches r"curl|wget" why "w" })");
  REQUIRE(toks.size() >= 15);
  CHECK(toks[0].type == Tok::Keyword);
  CHECK(toks[0].text == "rule");
  CHECK(toks[1].type == Tok::RuleId);
  CHECK(toks[1].text == "X");
  CHECK(toks[1].line == 1);
  CHECK(toks[1].col == 6);
  bool saw_raw = false;
  for (const auto &t : toks) {
    if (t.type == Tok::RawStr) {
      saw_raw = true;
      CHECK(t.text == "curl|wget");
    }
  }
  CHECK(saw_raw);
}

TEST_CASE("lex operators") {
  const auto toks = lex_ok("a == b && c != d || e >= f <= g > h");
  bool or2 = false, and2 = false, ne = false, ge = false;
  for (const auto &t : toks) {
    if (t.type == Tok::Or2)
      or2 = true;
    if (t.type == Tok::And2)
      and2 = true;
    if (t.type == Tok::Ne)
      ne = true;
    if (t.type == Tok::Ge)
      ge = true;
  }
  CHECK(or2);
  CHECK(and2);
  CHECK(ne);
  CHECK(ge);
}

TEST_CASE("lex errors carry positions") {
  const auto r = lex("rule\n  X \"unterminated", "bad.aw");
  REQUIRE(!r.is_ok());
  CHECK(r.error().find("bad.aw:2:") != std::string::npos);

  const auto r2 = lex("x = \"a\\q\"", "bad.aw");
  REQUIRE(!r2.is_ok());
  CHECK(r2.error().find("bad escape") != std::string::npos);
}

TEST_CASE("mixed-case identifiers are rejected") {
  const auto r = lex("SSH_rule", "bad.aw");
  CHECK(!r.is_ok());
}
