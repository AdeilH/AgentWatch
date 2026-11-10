#pragma once
// Session risk score (spec §10): high=10, medium=4, low=1; bands 0-3/4-9/>=10.
#include <cstdint>
#include <string>
#include <vector>

#include "engine.hpp"

namespace aw {

struct Score {
  std::int64_t points = 0;
  int high = 0;
  int medium = 0;
  int low = 0;
};

[[nodiscard]] Score score_alerts(const std::vector<Alert> &alerts);
[[nodiscard]] const char *score_band(std::int64_t points);
[[nodiscard]] std::string score_line(const Score &score, const std::string &session);

} // namespace aw
