#include <fstream>
#include <string>

#include <doctest.h>

#include "dsl/eval.hpp"
#include "dsl/parse.hpp"

using aw::dsl::compile_file;

using aw::Event;
using aw::dsl::RuleSet;
using aw::dsl::SeqState;

static Event bash_event(const std::string &cmd) {
  Event e;
  e.ts = 100;
  e.session = "s";
  e.source = "transcript";
  e.tool = aw::Tool::Bash;
  e.command = cmd;
  return e;
}

static Event edit_event(const std::string &path) {
  Event e;
  e.ts = 100;
  e.session = "s";
  e.tool = aw::Tool::FileEdit;
  e.path = path;
  return e;
}

static bool fires(const std::string &rule_src, const Event &event) {
  const std::string path = "/tmp/aw_eval_test.aw";
  {
    std::ofstream f{path};
    f << rule_src;
  }
  const auto rs = compile_file(path);
  REQUIRE(rs.is_ok());
  aw::dsl::RuleEvaluator ev(rs.value().rules[0], "/home/u");
  SeqState st;
  return ev.feed(event, 0, st);
}

TEST_CASE("tool guard restricts evaluation") {
  const std::string rule =
      "rule T \"d\" high { match bash where command contains \"x\" why \"w\" }";
  CHECK(fires(rule, bash_event("run x")));
  CHECK(!fires(rule, edit_event("/tmp/x")));
}

TEST_CASE("~ expands to home at evaluation") {
  const std::string rule = "rule T \"d\" high { match file_edit where path starts_with "
                           "\"~/.ssh/authorized_keys\" why \"w\" }";
  CHECK(fires(rule, edit_event("/home/u/.ssh/authorized_keys")));
  CHECK(!fires(rule, edit_event("/home/other/.ssh/authorized_keys")));
  CHECK(!fires(rule, edit_event("/home/u/project/authorized_keys_copy")));
}

TEST_CASE("in tests list membership") {
  const std::string rule = "patterns { l = [\"a\", \"b\"] }\n"
                           "rule T \"d\" low { match file_edit where path in l why \"w\" }";
  CHECK(fires(rule, edit_event("b")));
  CHECK(!fires(rule, edit_event("c")));
}

TEST_CASE("any + missing field makes comparison false, ! applies after") {
  const std::string rule = "rule T \"d\" low { match any where url != \"\" why \"w\" }";
  CHECK(!fires(rule, bash_event("ls"))); // bash has no url -> false
  const std::string neg = "rule T \"d\" low { match any where !(url != \"\") why \"w\" }";
  CHECK(fires(neg, bash_event("ls")));
}

TEST_CASE("numeric comparisons only on body_size") {
  const std::string rule = "rule T \"d\" low { match network where body_size > 100 why \"w\" }";
  Event e;
  e.tool = aw::Tool::Network;
  e.method = "POST";
  e.body_size = 1024;
  CHECK(fires(rule, e));
  e.body_size = 10;
  CHECK(!fires(rule, e));
}

TEST_CASE("sequence window: prime, fire once, re-prime, expire") {
  const std::string path = "/tmp/aw_seq_test.aw";
  {
    std::ofstream f{path};
    f << "rule SEQ \"d\" high {\n"
         "    when bash where command matches r\"prime\"\n"
         "    then bash where command matches r\"fire\"\n"
         "    within 3 events\n"
         "    why \"w\"\n"
         "}\n";
  }
  const auto rs = compile_file(path);
  REQUIRE(rs.is_ok());
  aw::dsl::RuleEvaluator ev(rs.value().rules[0], "/home/u");
  SeqState st;
  CHECK(!ev.feed(bash_event("prime"), 0, st));
  CHECK(st.primed);
  CHECK(!ev.feed(bash_event("nothing"), 1, st));
  CHECK(ev.feed(bash_event("fire"), 2, st)); // fires once
  CHECK(!st.primed);
  CHECK(!ev.feed(bash_event("fire"), 3, st));  // no re-fire
  CHECK(!ev.feed(bash_event("prime"), 4, st)); // re-prime
  CHECK(st.primed);
  CHECK(!ev.feed(bash_event("fire"), 4 + 4, st)); // beyond window: expired
  CHECK(!st.primed);
}
