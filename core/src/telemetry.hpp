#pragma once
// D32: append-only JSONL side-channel of "kind"-tagged records (event / alert /
// summary) that downstream sinks (`python -m awpy ship` -> Elasticsearch /
// ClickHouse) tail. Nothing in the alert path depends on it: a closed writer
// silently accepts writes, so callers never branch on whether it is enabled.
#include <cstdint>
#include <fstream>
#include <map>
#include <string>

#include "engine.hpp"
#include "event.hpp"
#include "result.hpp"
#include "score.hpp"

namespace aw {

class TelemetryWriter {
public:
  TelemetryWriter() = default;
  [[nodiscard]] static Result<TelemetryWriter> open(const std::string &path);
  void event(const Event &e);
  void alert(const Alert &a);
  void summary(const std::string &session, std::uint64_t events, std::size_t alert_count,
               const std::map<std::string, int> &dialed, const Score &score, std::uint64_t lost);
  [[nodiscard]] bool is_open() const { return out_.is_open(); }

private:
  TelemetryWriter(std::ofstream out, std::string path)
      : out_(std::move(out)), path_(std::move(path)) {}
  void line(const nlohmann::json &record);
  std::ofstream out_;
  std::string path_;
};

} // namespace aw
