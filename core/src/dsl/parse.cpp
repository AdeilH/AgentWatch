#include "parse.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <utility>

#include "parse_internal.hpp"

namespace aw::dsl {
namespace {

std::string read_file(const std::string &path, std::string &out) {
  std::ifstream in{path};
  if (!in)
    return "cannot read " + path;
  std::ostringstream ss;
  ss << in.rdbuf();
  out = ss.str();
  return {};
}

} // namespace

PR<FileAst> Parser::parse_ruleset() {
  FileAst out;
  while (peek().type != Tok::End) {
    const Token &t = peek();
    if (t.type == Tok::Keyword && t.text == "patterns") {
      auto pats = parse_pattern_block();
      if (!pats.is_ok())
        return PR<FileAst>::err(pats.error());
      for (auto &[name, pat] : pats.value()) {
        if (!out.patterns.emplace(name, std::move(pat)).second)
          return PR<FileAst>::err(err_at(t, "duplicate pattern '" + name + "'"));
      }
    } else if (t.type == Tok::Keyword && t.text == "rule") {
      auto rule = parse_rule();
      if (!rule.is_ok())
        return PR<FileAst>::err(rule.error());
      out.rules.push_back(std::move(rule.value()));
    } else {
      return PR<FileAst>::err(err_at(t, "expected 'rule' or 'patterns'"));
    }
  }
  return PR<FileAst>::ok(std::move(out));
}

PR<PatternTable> Parser::parse_pattern_block() {
  advance(); // 'patterns'
  PatternTable pats;
  if (!accept(Tok::LBrace))
    return PR<PatternTable>::err(err_at(peek(), "expected '{' after patterns"));
  while (peek().type != Tok::RBrace) {
    if (peek().type != Tok::Ident)
      return PR<PatternTable>::err(err_at(peek(), "expected pattern name"));
    const std::string name = peek().text;
    if (is_reserved_word(name))
      return PR<PatternTable>::err(err_at(peek(), "pattern name '" + name + "' is reserved"));
    advance();
    if (!accept(Tok::Equal))
      return PR<PatternTable>::err(err_at(peek(), "expected '='"));
    auto lit = parse_literal();
    if (!lit.is_ok())
      return PR<PatternTable>::err(lit.error());
    if (!pats.emplace(name, std::move(lit.value())).second)
      return PR<PatternTable>::err(err_at(peek(), "duplicate pattern '" + name + "'"));
    if (!accept(Tok::Comma))
      break;
  }
  if (!accept(Tok::RBrace))
    return PR<PatternTable>::err(err_at(peek(), "expected '}' in patterns block"));
  accept(Tok::Semi); // trailing ';' optional (D3)
  return PR<PatternTable>::ok(std::move(pats));
}

PR<Pattern> Parser::parse_literal() {
  if (peek().type == Tok::LBracket) {
    advance();
    Pattern p;
    p.is_list = true;
    while (peek().type != Tok::RBracket) {
      auto lit = parse_literal();
      if (!lit.is_ok())
        return PR<Pattern>::err(lit.error());
      if (lit.value().is_list)
        return PR<Pattern>::err(err_at(peek(), "nested lists are not allowed"));
      p.values.push_back(lit.value().value);
      if (!accept(Tok::Comma))
        break;
    }
    if (!accept(Tok::RBracket))
      return PR<Pattern>::err(err_at(peek(), "expected ']' in list"));
    return PR<Pattern>::ok(std::move(p));
  }
  if (peek().type == Tok::Str || peek().type == Tok::RawStr) {
    Pattern p;
    p.value = peek().text;
    advance();
    return PR<Pattern>::ok(std::move(p));
  }
  return PR<Pattern>::err(err_at(peek(), "expected string or list literal"));
}

PR<Rule> Parser::parse_rule() {
  advance(); // 'rule'
  Rule r;
  r.line = peek().line;
  if (peek().type != Tok::RuleId)
    return PR<Rule>::err(err_at(peek(), "expected RULE_ID"));
  r.id = peek().text;
  advance();
  if (peek().type != Tok::Str)
    return PR<Rule>::err(err_at(peek(), "expected rule description string"));
  r.description = peek().text;
  advance();
  if (!is_severity_kw(peek()))
    return PR<Rule>::err(err_at(peek(), "expected severity (high|medium|low)"));
  r.severity = *severity_from_string(peek().text);
  advance();
  if (!accept(Tok::LBrace))
    return PR<Rule>::err(err_at(peek(), "expected '{' after severity"));
  if (keyword_is("match") || keyword_is("when")) {
    auto head = parse_clause();
    if (!head.is_ok())
      return PR<Rule>::err(head.error());
    r.tool = head.value().tool;
    r.where = std::move(head.value().where);
  } else {
    return PR<Rule>::err(err_at(peek(), "expected 'match' or 'when'"));
  }
  if (keyword_is("then")) {
    r.is_sequence = true;
    auto tail = parse_clause();
    if (!tail.is_ok())
      return PR<Rule>::err(tail.error());
    r.then_tool = tail.value().tool;
    r.then_where = std::move(tail.value().where);
    if (!keyword_is("within"))
      return PR<Rule>::err(err_at(peek(), "expected 'within'"));
    advance();
    if (peek().type != Tok::Int)
      return PR<Rule>::err(err_at(peek(), "expected event count"));
    r.within = std::stoll(peek().text);
    advance();
    if (!keyword_is("events"))
      return PR<Rule>::err(err_at(peek(), "expected 'events'"));
    advance();
  }
  if (keyword_is("why")) {
    advance();
    if (peek().type != Tok::Str)
      return PR<Rule>::err(err_at(peek(), "expected why string"));
    r.why = peek().text;
    advance();
  }
  if (!accept(Tok::RBrace))
    return PR<Rule>::err(err_at(peek(), "expected '}' to close rule"));
  accept(Tok::Semi); // trailing ';' optional (D3)
  return PR<Rule>::ok(std::move(r));
}

PR<Clause> Parser::parse_clause() {
  advance(); // match/when/then
  Clause c;
  const auto tk = toolkey_from_string(peek().text);
  if (peek().type != Tok::Keyword || !tk.has_value())
    return PR<Clause>::err(
        err_at(peek(), "expected tool key (bash|file_edit|file_read|network|exec|any)"));
  c.tool = *tk;
  advance();
  if (keyword_is("where")) {
    advance();
    auto e = parse_expr();
    if (!e.is_ok())
      return PR<Clause>::err(e.error());
    c.where = std::move(e.value());
  }
  return PR<Clause>::ok(std::move(c));
}

Result<RuleSet> compile_file(std::string_view path) {
  std::string src;
  if (const std::string io_err = read_file(std::string(path), src); !io_err.empty())
    return Result<RuleSet>::err(io_err);
  auto toks = lex(src, path);
  if (!toks.is_ok())
    return Result<RuleSet>::err(toks.error());
  Parser parser(std::move(toks.value()), std::string(path));
  auto fa = parser.parse_ruleset();
  if (!fa.is_ok())
    return Result<RuleSet>::err(format_error(fa.error()));
  LoadError verr;
  if (!validate_file(fa.value(), std::string(path), verr))
    return Result<RuleSet>::err(format_error(verr));
  RuleSet rs;
  rs.rules = std::move(fa.value().rules);
  rs.pattern_count = fa.value().patterns.size();
  return Result<RuleSet>::ok(std::move(rs));
}

Result<RuleSet> load_ruleset(std::string_view dir) {
  namespace fs = std::filesystem;
  const fs::path root{dir};
  std::error_code ec;
  if (!fs::is_directory(root, ec))
    return Result<RuleSet>::err(std::string(dir) + " is not a directory");
  std::vector<fs::path> files;
  for (const auto &entry : fs::directory_iterator(root)) {
    if (entry.path().extension() == ".aw")
      files.push_back(entry.path());
  }
  std::sort(files.begin(), files.end());
  if (files.empty())
    return Result<RuleSet>::err("no .aw files under " + std::string(dir));

  RuleSet rs;
  std::map<std::string, std::string> rule_owner;
  for (const auto &f : files) {
    auto one = compile_file(f.string());
    if (!one.is_ok())
      return one;
    for (auto &rule : one.value().rules) {
      auto [it, inserted] = rule_owner.emplace(rule.id, f.string());
      if (!inserted)
        return Result<RuleSet>::err("duplicate rule id '" + rule.id + "' in " + it->second +
                                    " and " + f.string());
    }
    rs.rules.insert(rs.rules.end(), std::make_move_iterator(one.value().rules.begin()),
                    std::make_move_iterator(one.value().rules.end()));
    rs.pattern_count += one.value().pattern_count;
  }
  return Result<RuleSet>::ok(std::move(rs));
}

} // namespace aw::dsl
