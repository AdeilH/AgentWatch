// Contract tests (spec §5.3): C++ must reproduce the .out goldens exactly.
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include <doctest.h>

#include <json.hpp>

#include "audit.hpp"
#include "dsl/parse.hpp"
#include "engine.hpp"
#include "event.hpp"
#include "parser.hpp"
#include "report.hpp"
#include "score.hpp"

static std::vector<std::string> read_lines(const std::string &path) {
  std::ifstream in{path};
  REQUIRE(in.good());
  std::vector<std::string> lines;
  std::string line;
  while (std::getline(in, line)) {
    if (!line.empty())
      lines.push_back(line);
  }
  return lines;
}

TEST_CASE("contract: transcript parsing") {
  const auto in = read_lines("contracts/event_transcript.in.jsonl");
  const auto expected = read_lines("contracts/event_transcript.out.jsonl");
  std::vector<std::string> actual;
  std::string err;
  for (const auto &line : in) {
    for (auto &e : aw::claude_line_to_events(line, err))
      actual.push_back(aw::event_to_json(e).dump());
  }
  if (actual != expected) {
    for (const auto &a : actual)
      std::cerr << "actual:   " << a << "\\n";
  }
  REQUIRE(actual.size() == expected.size());
  for (std::size_t i = 0; i < expected.size(); ++i)
    CHECK(actual[i] == expected[i]);
}

TEST_CASE("contract: kernel event model round trip") {
  const auto in = read_lines("contracts/event_kernel.in.jsonl");
  const auto expected = read_lines("contracts/event_kernel.out.jsonl");
  std::vector<std::string> actual;
  std::string err;
  for (const auto &line : in) {
    auto e = aw::events_line_to_event(line, err);
    REQUIRE(e.has_value());
    actual.push_back(aw::event_to_json(*e).dump());
  }
  REQUIRE(actual.size() == expected.size());
  for (std::size_t i = 0; i < expected.size(); ++i)
    CHECK(actual[i] == expected[i]);
}

TEST_CASE("contract: alerts, score and audit from combined events") {
  const auto rs = aw::dsl::load_ruleset("rules");
  REQUIRE(rs.is_ok());
  std::vector<aw::Event> events;
  std::string err;
  for (const auto &line : read_lines("contracts/event_transcript.out.jsonl")) {
    auto e = aw::events_line_to_event(line, err);
    REQUIRE(e.has_value());
    events.push_back(*e);
  }
  for (const auto &line : read_lines("contracts/event_kernel.in.jsonl")) {
    auto e = aw::events_line_to_event(line, err);
    REQUIRE(e.has_value());
    events.push_back(*e);
  }

  aw::Engine engine(rs.value(), "/home/u");
  std::vector<aw::Alert> alerts;
  std::string session;
  for (const auto &e : events) {
    for (auto &a : engine.feed(e)) {
      if (session.empty())
        session = a.session;
      alerts.push_back(a);
    }
  }

  // alerts
  nlohmann::json expected_alerts = nlohmann::json::parse([&] {
    std::ifstream f{"contracts/alerts.out.json"};
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
  }());
  REQUIRE(alerts.size() == expected_alerts.size());
  for (std::size_t i = 0; i < alerts.size(); ++i)
    CHECK(aw::alert_to_json(alerts[i]) == expected_alerts[i]);

  // score
  const auto score = aw::score_alerts(alerts);
  const auto expected_score = nlohmann::json::parse([] {
    std::ifstream f{"contracts/score.out.json"};
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
  }());
  CHECK(score.points == expected_score.at("points").get<std::int64_t>());
  CHECK(std::string(aw::score_band(score.points)) == expected_score.at("band").get<std::string>());
  CHECK(score.high == expected_score.at("counts").at("high").get<int>());

  // audit chain committed alongside verifies and matches alert count
  const auto v = aw::verify_audit("contracts/audit.out.jsonl");
  REQUIRE(v.is_ok());
  CHECK(v.value() == static_cast<std::int64_t>(alerts.size()));
}
