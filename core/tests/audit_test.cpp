#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>

#include <doctest.h>

#include <json.hpp>

#include "audit.hpp"

static nlohmann::json sample_alert(const std::string &rule) {
  nlohmann::json a;
  a["detail"] = "x (transcript)";
  a["event_ts"] = 1;
  a["rule"] = rule;
  a["severity"] = "high";
  a["session"] = "s";
  a["summary"] = "d";
  a["tool"] = "bash";
  a["why"] = "w";
  return a;
}

static std::string read_all(const std::string &path) {
  std::ifstream f{path};
  std::ostringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

static void write_all(const std::string &path, const std::string &content) {
  std::ofstream out{path};
  out << content;
  out.flush(); // verify must see the tampered bytes
}

TEST_CASE("audit chain round trip verifies") {
  const std::string path = "/tmp/aw_audit_test.jsonl";
  std::remove(path.c_str());
  auto w = aw::AuditWriter::open(path);
  REQUIRE(w.is_ok());
  for (const char *rule : {"A", "B", "C"}) {
    CHECK(w.value().append(sample_alert(rule)).is_ok());
  }
  const auto v = aw::verify_audit(path);
  REQUIRE(v.is_ok());
  CHECK(v.value() == 3);
  CHECK(read_all(path).find(
            "\"prev\":\"0000000000000000000000000000000000000000000000000000000000000000\"") !=
        std::string::npos);
}

TEST_CASE("edited record breaks the chain at its seq") {
  const std::string path = "/tmp/aw_audit_edit.jsonl";
  std::remove(path.c_str());
  auto w = aw::AuditWriter::open(path);
  REQUIRE(w.is_ok());
  CHECK(w.value().append(sample_alert("A")).is_ok());
  CHECK(w.value().append(sample_alert("B")).is_ok());

  std::string all = read_all(path);
  const auto pos = all.find("\"rule\":\"B\"");
  REQUIRE(pos != std::string::npos);
  all.replace(pos, 10, "\"rule\":\"Z\"");
  write_all(path, all);

  const auto v = aw::verify_audit(path);
  CHECK(!v.is_ok());
  CHECK(v.error().find("seq 2") != std::string::npos);
}

TEST_CASE("deleted record breaks the chain") {
  const std::string path = "/tmp/aw_audit_del.jsonl";
  std::remove(path.c_str());
  auto w = aw::AuditWriter::open(path);
  REQUIRE(w.is_ok());
  CHECK(w.value().append(sample_alert("A")).is_ok());
  CHECK(w.value().append(sample_alert("B")).is_ok());
  CHECK(w.value().append(sample_alert("C")).is_ok());

  std::string all = read_all(path);
  const auto pos = all.find("\n{"); // start of record 2
  REQUIRE(pos != std::string::npos);
  const auto line_end = all.find("\n", pos + 1);
  REQUIRE(line_end != std::string::npos);
  all.erase(pos, line_end - pos); // drop record 2 entirely
  write_all(path, all);

  const auto v = aw::verify_audit(path);
  CHECK(!v.is_ok());
  CHECK(v.error().find("seq 2") != std::string::npos);
}

TEST_CASE("verify missing file errors") {
  CHECK(!aw::verify_audit("/nonexistent/aw.audit.jsonl").is_ok());
}
