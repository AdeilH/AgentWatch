#include "telemetry.hpp"

#include <ctime>
#include <utility>

#include "report.hpp"

namespace aw {

Result<TelemetryWriter> TelemetryWriter::open(const std::string &path) {
  std::ofstream out{path, std::ios::app};
  if (!out)
    return Result<TelemetryWriter>::err("cannot open telemetry file " + path);
  return Result<TelemetryWriter>::ok(TelemetryWriter(std::move(out), path));
}

void TelemetryWriter::line(const nlohmann::json &record) {
  if (!out_.is_open())
    return;
  out_ << record.dump() << "\n";
  out_.flush(); // durable per record: the shipper tails this file live
}

void TelemetryWriter::event(const Event &e) {
  nlohmann::json rec = event_to_json(e);
  rec["kind"] = "event";
  line(rec);
}

void TelemetryWriter::alert(const Alert &a) {
  nlohmann::json rec = alert_to_json(a);
  rec["kind"] = "alert";
  rec["ts"] = a.event_ts; // alerts carry ts like events: sinks key @timestamp on it
  line(rec);
}

void TelemetryWriter::summary(const std::string &session, std::uint64_t events,
                              std::size_t alert_count, const std::map<std::string, int> &dialed,
                              const Score &score, std::uint64_t lost) {
  nlohmann::json rec;
  rec["kind"] = "summary";
  rec["ts"] = static_cast<std::int64_t>(std::time(nullptr));
  rec["session"] = session;
  rec["events"] = events;
  rec["alerts"] = alert_count;
  rec["lost"] = lost;
  rec["dialed"] = dialed; // D25's human summary line, now machine-readable
  rec["score"] = {{"band", score_band(score.points)}, {"points", score.points}};
  line(rec);
}

} // namespace aw
