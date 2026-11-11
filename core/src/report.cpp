#include "report.hpp"

#include <iostream>

#include <json.hpp>

namespace aw {

nlohmann::json alert_to_json(const Alert &a) {
  nlohmann::json j;
  j["rule"] = a.rule;
  j["severity"] = a.severity;
  j["tool"] = a.tool;
  j["summary"] = a.summary;
  j["why"] = a.why;
  j["event_ts"] = a.event_ts;
  j["session"] = a.session;
  j["detail"] = a.detail;
  if (a.pid > 0) // D30: attribution fields ride along only when known
    j["pid"] = a.pid;
  if (!a.proc.empty())
    j["proc"] = a.proc;
  if (!a.agent.empty())
    j["agent"] = a.agent;
  return j; // nlohmann default json: sorted keys, compact — the canonical form (D6)
}

namespace {

// "[pid 4242 bash as claude]" — attribution tag for human alert lines (D30/D31).
std::string attribution_tag(const Alert &a) {
  if (a.pid <= 0)
    return "";
  std::string tag = " [pid " + std::to_string(a.pid);
  if (!a.proc.empty())
    tag += " " + a.proc;
  if (!a.agent.empty())
    tag += " as " + a.agent;
  return tag + "]";
}

} // namespace

void emit_output(const std::vector<Alert> &alerts, const Score &score, const std::string &session,
                 bool json_mode) {
  if (json_mode) {
    nlohmann::json out;
    nlohmann::json list = nlohmann::json::array();
    for (const auto &a : alerts)
      list.push_back(alert_to_json(a));
    out["alerts"] = std::move(list);
    out["score"] = {
        {"band", score_band(score.points)},
        {"counts", {{"high", score.high}, {"low", score.low}, {"medium", score.medium}}},
        {"points", score.points},
        {"session", session}};
    std::cout << out.dump() << "\n";
    return;
  }
  for (const auto &a : alerts) {
    std::cerr << "[" << a.severity << "] " << a.rule << "  " << a.detail << attribution_tag(a)
              << "\n"
              << "       " << a.why << "\n";
  }
  std::cerr << score_line(score, session) << "\n";
}

} // namespace aw
