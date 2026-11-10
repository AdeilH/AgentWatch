#pragma once
// Output: human alert blocks + score line on stderr, or one JSON envelope
// (alerts + score) on stdout when --json (spec §8).
#include <string>
#include <vector>

#include "engine.hpp"
#include "score.hpp"

namespace aw {

[[nodiscard]] nlohmann::json alert_to_json(const Alert &a);
void emit_output(const std::vector<Alert> &alerts, const Score &score, const std::string &session,
                 bool json_mode);

} // namespace aw
