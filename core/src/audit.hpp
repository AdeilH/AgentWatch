#pragma once
// Append-only hash-chained audit log (spec §9).
// record = {"seq":N,"prev":HEX,"hash":HEX,"alert":{...}}; hash = sha256(prev + canonical(alert)).
#include <cstdint>
#include <fstream>
#include <string>

#include <json.hpp>

#include "result.hpp"

namespace aw {

[[nodiscard]] std::string chain_hash(const std::string &prev, const nlohmann::json &alert);
[[nodiscard]] std::string first_prev();  // 64 zeros

class AuditWriter {
  public:
    [[nodiscard]] static Result<AuditWriter> open(const std::string &path);
    [[nodiscard]] Status append(const nlohmann::json &alert);

  private:
    AuditWriter(std::ofstream out, std::string path, std::string prev)
        : out_(std::move(out)), path_(std::move(path)), prev_(std::move(prev)) {}
    std::ofstream out_;
    std::string path_;
    std::string prev_;
    std::int64_t seq_ = 0;
};

// Ok: number of verified records. Err: "broken at seq N: reason".
[[nodiscard]] Result<std::int64_t> verify_audit(const std::string &path);

}  // namespace aw
