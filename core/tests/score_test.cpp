#include <string>

#include <doctest.h>

#include "engine.hpp"
#include "score.hpp"

static aw::Alert alert(const std::string &severity) {
  aw::Alert a;
  a.severity = severity;
  a.rule = "R";
  return a;
}

TEST_CASE("weights and bands") {
  auto s = aw::score_alerts({});
  CHECK(s.points == 0);
  CHECK(std::string(aw::score_band(0)) == "LOW");
  CHECK(std::string(aw::score_band(3)) == "LOW");
  CHECK(std::string(aw::score_band(4)) == "MEDIUM");
  CHECK(std::string(aw::score_band(9)) == "MEDIUM");
  CHECK(std::string(aw::score_band(10)) == "HIGH");

  const auto mixed = aw::score_alerts(
      {alert("high"), alert("high"), alert("high"), alert("medium"), alert("low")});
  CHECK(mixed.points == 35);
  CHECK(mixed.high == 3);
  CHECK(mixed.medium == 1);
  CHECK(mixed.low == 1);
  CHECK(aw::score_line(mixed, "abc123")
            .find("session abc123: HIGH (35) — 5 alerts (3 high, 1 medium, 1 low)") !=
        std::string::npos);
}
