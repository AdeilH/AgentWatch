#include <string>

#include <doctest.h>

#include "dsl/eval.hpp"
#include "dsl/watch_port.hpp"
#include "event.hpp"

using aw::dsl::inject_watch_port_rules;
using aw::dsl::make_watch_port_rule;

TEST_CASE("watch-port rule fires only on matching kernel network events") {
  auto rule = make_watch_port_rule(9999);
  aw::dsl::RuleEvaluator eval(rule, "/home/u");
  aw::dsl::SeqState st;

  aw::Event hit;
  hit.session = "s";
  hit.source = "kernel";
  hit.tool = aw::Tool::Network;
  hit.url = "127.0.0.1:9999";
  hit.method = "CONNECT";
  CHECK(eval.feed(hit, 0, st));

  aw::Event other = hit;
  other.url = "127.0.0.1:8080";
  CHECK(!eval.feed(other, 1, st));

  aw::Event transcript = hit;
  transcript.source = "transcript";
  CHECK(!eval.feed(transcript, 2, st)); // kernel truth only

  aw::Event suffix = hit;
  suffix.url = "10.0.2.15:59999";
  CHECK(!eval.feed(suffix, 3, st)); // anchored to the last colon group
}

TEST_CASE("inject appends one rule per port") {
  std::vector<aw::dsl::Rule> rules;
  inject_watch_port_rules(rules, {8080, 4444});
  REQUIRE(rules.size() == 2);
  CHECK(rules[0].id == "WATCHED_PORT_CLI_8080");
  CHECK(rules[1].id == "WATCHED_PORT_CLI_4444");
  CHECK(!rules[0].why.empty());
  inject_watch_port_rules(rules, {});
  CHECK(rules.size() == 2);
}
