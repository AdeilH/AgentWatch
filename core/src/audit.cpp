#include "audit.hpp"

#include <utility>

#include "sha256.h"

namespace aw {
namespace {

constexpr const char *HEX_ZERO_64 =
    "0000000000000000000000000000000000000000000000000000000000000000";

} // namespace

std::string chain_hash(const std::string &prev, const nlohmann::json &alert) {
  return sha256_hex(prev + alert.dump());
}

std::string first_prev() { return HEX_ZERO_64; }

Result<AuditWriter> AuditWriter::open(const std::string &path) {
  std::ofstream out{path, std::ios::app};
  if (!out)
    return Result<AuditWriter>::err("cannot open audit log " + path);
  return Result<AuditWriter>::ok(AuditWriter(std::move(out), path, first_prev()));
}

Status AuditWriter::append(const nlohmann::json &alert) {
  seq_++;
  const std::string hash = chain_hash(prev_, alert);
  nlohmann::json record;
  record["seq"] = seq_;
  record["prev"] = prev_;
  record["hash"] = hash;
  record["alert"] = alert;
  out_ << record.dump() << "\n";
  out_.flush(); // durable per record
  if (!out_)
    return Status::err("write failed to " + path_);
  prev_ = hash;
  return Status::ok(Unit{});
}

Result<std::int64_t> verify_audit(const std::string &path) {
  std::ifstream in{path};
  if (!in)
    return Result<std::int64_t>::err("cannot open " + path);
  std::string expected_prev = first_prev();
  std::int64_t count = 0;
  std::string line;
  while (std::getline(in, line)) {
    if (line.empty())
      continue;
    count++;
    auto record = nlohmann::json::parse(line, nullptr, false);
    if (record.is_discarded() || !record.is_object())
      return Result<std::int64_t>::err("broken at seq " + std::to_string(count) +
                                       ": not a JSON record");
    if (record.value("seq", std::int64_t{-1}) != count)
      return Result<std::int64_t>::err("broken at seq " + std::to_string(count) +
                                       ": wrong sequence number");
    if (record.value("prev", std::string{}) != expected_prev)
      return Result<std::int64_t>::err("broken at seq " + std::to_string(count) +
                                       ": prev hash mismatch");
    const std::string recomputed =
        chain_hash(expected_prev, record.value("alert", nlohmann::json::object()));
    if (record.value("hash", std::string{}) != recomputed)
      return Result<std::int64_t>::err("broken at seq " + std::to_string(count) +
                                       ": hash mismatch");
    expected_prev = recomputed;
  }
  return Result<std::int64_t>::ok(count);
}

} // namespace aw
