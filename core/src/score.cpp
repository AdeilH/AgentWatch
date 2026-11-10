#include "score.hpp"

namespace aw {

Score score_alerts(const std::vector<Alert> &alerts) {
  Score s;
  for (const auto &a : alerts) {
    if (a.severity == "high") {
      s.high++;
      s.points += 10;
    } else if (a.severity == "medium") {
      s.medium++;
      s.points += 4;
    } else {
      s.low++;
      s.points += 1;
    }
  }
  return s;
}

const char *score_band(std::int64_t points) {
  if (points >= 10)
    return "HIGH";
  if (points >= 4)
    return "MEDIUM";
  return "LOW";
}

std::string score_line(const Score &s, const std::string &session) {
  std::string out = "session " + (session.empty() ? "-" : session) + ": ";
  out += score_band(s.points);
  out += " (" + std::to_string(s.points) + ") — " + std::to_string(s.high + s.medium + s.low) +
         " alerts (";
  out += std::to_string(s.high) + " high, " + std::to_string(s.medium) + " medium, " +
         std::to_string(s.low) + " low)";
  return out;
}

} // namespace aw
