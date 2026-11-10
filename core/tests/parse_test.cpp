#include <fstream>
#include <string>

#include <doctest.h>

#include "dsl/ast.hpp"
#include "dsl/parse.hpp"

static std::string write_rule(const std::string &content) {
  static int n = 0;
  const std::string path = "/tmp/aw_dsl_test_" + std::to_string(++n) + ".aw";
  std::ofstream f{path};
  f << content;
  return path;
}

static std::string compile_fail(const std::string &content) {
  const auto path = write_rule(content);
  const auto rs = aw::dsl::compile_file(path);
  CHECK(!rs.is_ok());
  return rs.is_ok() ? "" : rs.error();
}

TEST_CASE("compile valid single rule") {
  const auto path =
      write_rule("rule SSH_PERSISTENCE \"writes authorized_keys\" high {\n"
                 "    match file_edit where path starts_with \"~/.ssh/authorized_keys\"\n"
                 "    why \"classic persistence\"\n"
                 "}\n");
  const auto rs = aw::dsl::compile_file(path);
  REQUIRE(rs.is_ok());
  CHECK(rs.value().rules.size() == 1);
  const auto &r = rs.value().rules[0];
  CHECK(r.id == "SSH_PERSISTENCE");
  CHECK(r.severity == aw::dsl::Severity::High);
  CHECK(r.tool == aw::dsl::ToolKey::FileEdit);
  CHECK(r.why == "classic persistence");
  CHECK(!r.is_sequence);
  const auto &cmp = std::get<aw::dsl::Compare>(r.where.node);
  CHECK(std::get<aw::dsl::FieldRef>(cmp.lhs).field == aw::dsl::Field::Path);
  CHECK(cmp.op == aw::dsl::Op::StartsWith);
  CHECK(std::get<aw::dsl::StrLit>(*cmp.rhs).value == "~/.ssh/authorized_keys");
}

TEST_CASE("patterns resolve to literals") {
  const auto path = write_rule("patterns { rc_files = [\"~/.zshrc\", \"~/.bashrc\"] }\n"
                               "rule R \"d\" medium {\n"
                               "    match file_edit where path in rc_files\n"
                               "    why \"w\"\n"
                               "}\n");
  const auto rs = aw::dsl::compile_file(path);
  REQUIRE(rs.is_ok());
  const auto &cmp = std::get<aw::dsl::Compare>(rs.value().rules[0].where.node);
  const auto &list = std::get<aw::dsl::ListLit>(*cmp.rhs);
  CHECK(list.values.size() == 2);
  CHECK(list.values[0] == "~/.zshrc");
}

TEST_CASE("sequence rule parses when/then/within") {
  const auto path = write_rule("rule SEQ \"d\" high {\n"
                               "    when any where command matches r\"printenv\"\n"
                               "    then any where url != \"\"\n"
                               "    within 5 events\n"
                               "    why \"w\"\n"
                               "}\n");
  const auto rs = aw::dsl::compile_file(path);
  REQUIRE(rs.is_ok());
  CHECK(rs.value().rules[0].is_sequence);
  CHECK(rs.value().rules[0].within == 5);
  CHECK(rs.value().rules[0].then_tool == aw::dsl::ToolKey::Any);
}

TEST_CASE("negation and boolean nesting parse") {
  const auto path =
      write_rule("rule N \"d\" low {\n"
                 "    match network where !(url matches r\"github\") && body_size > 10\n"
                 "    why \"w\"\n"
                 "}\n");
  const auto rs = aw::dsl::compile_file(path);
  CHECK(rs.is_ok());
}

TEST_CASE("errors carry file:line:col") {
  CHECK(compile_fail("rule X \"d\" { match bash }").find("expected severity") != std::string::npos);

  const std::string multiline =
      "rule X \"d\" high {\n    match bash where bogus_field == \"x\"\n    why \"w\"\n}";
  const std::string field_err = compile_fail(multiline);
  CHECK(field_err.find(":2:") != std::string::npos);
  CHECK((field_err.find("field 'bogus_field'") != std::string::npos ||
         field_err.find("unresolved pattern") != std::string::npos));

  CHECK(compile_fail("rule X \"d\" high { match bash where command matches r\"(\" why \"w\" }")
            .find("bad regex") != std::string::npos);

  const std::string why_err = compile_fail("rule X \"d\" high { match bash }");
  CHECK(why_err.find("missing a required 'why'") != std::string::npos);

  const std::string unresolved =
      compile_fail("rule X \"d\" high { match bash where command starts_with nope why \"w\" }");
  CHECK(unresolved.find("unresolved pattern 'nope'") != std::string::npos);

  const std::string within =
      compile_fail("rule X \"d\" high { when bash then bash within 0 events why \"w\" }");
  CHECK(within.find("within must be in 1..=1000") != std::string::npos);
}

TEST_CASE("field/tool matrix enforced at load") {
  CHECK(compile_fail("rule X \"d\" high {\n"
                     "    match file_edit where url != \"\"\n"
                     "    why \"w\"\n"
                     "}\n")
            .find("not valid for tool 'file_edit'") != std::string::npos);

  const auto ok_path = write_rule("rule Y \"d\" low {\n"
                                  "    match network where body_size > 1024\n"
                                  "    why \"w\"\n"
                                  "}\n");
  CHECK(aw::dsl::compile_file(ok_path).is_ok());
}

TEST_CASE("trailing semicolons accepted (D3)") {
  const auto path =
      write_rule("patterns { p = \"x\" };\n"
                 "rule R \"d\" low { match bash where command == \"x\" why \"w\" };\n");
  const auto rs = aw::dsl::compile_file(path);
  CHECK(rs.is_ok());
}

TEST_CASE("reserved pattern names rejected") {
  CHECK(compile_fail("patterns { command = \"x\" }\n"
                     "rule R \"d\" low { match bash where command == \"x\" why \"w\" }\n")
            .find("reserved") != std::string::npos);
}

TEST_CASE("load_ruleset directory") { CHECK(!aw::dsl::load_ruleset("/nonexistent").is_ok()); }
