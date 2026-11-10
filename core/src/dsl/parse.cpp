#include "parse.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <utility>

#include "lexer.hpp"
#include "validate.hpp"

namespace aw::dsl {
namespace {

template <class T> using PR = Result<T, LoadError>;

struct Clause {
  ToolKey tool = ToolKey::Any;
  Expr where;
};

bool is_severity_kw(const Token &t) {
  return t.type == Tok::Keyword && severity_from_string(t.text).has_value();
}

class Parser {
public:
  Parser(std::vector<Token> toks, std::string file)
      : toks_(std::move(toks)), file_(std::move(file)) {}

  [[nodiscard]] PR<FileAst> parse_ruleset() {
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

private:
  std::vector<Token> toks_;
  std::string file_;
  std::size_t i_ = 0;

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

  [[nodiscard]] PR<PatternTable> parse_pattern_block() {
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

  [[nodiscard]] PR<Pattern> parse_literal() {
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

  [[nodiscard]] PR<Rule> parse_rule() {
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

  [[nodiscard]] PR<Clause> parse_clause() {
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

  [[nodiscard]] PR<Expr> parse_expr() {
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

  [[nodiscard]] PR<Expr> parse_and_expr() {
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

  [[nodiscard]] PR<Expr> parse_unary() {
    if (accept(Tok::Bang)) {
      auto inner = parse_unary();
      if (!inner.is_ok())
        return inner;
      auto up = std::make_unique<Expr>(std::move(inner.value()));
      return PR<Expr>::ok(Expr{Not{std::move(up)}});
    }
    return parse_primary();
  }

  [[nodiscard]] PR<Expr> parse_primary() {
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

  [[nodiscard]] PR<Expr> parse_comparison() {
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

  std::optional<Op> parse_op() {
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

  [[nodiscard]] PR<Operand> parse_operand() {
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
};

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
