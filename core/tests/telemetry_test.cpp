#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>

#include <doctest.h>

#include <json.hpp>

#include "engine.hpp"
#include "event.hpp"
#include "report.hpp"
#include "score.hpp"
#include "telemetry.hpp"

static aw::Event sample_event() {
  aw::Event e;
  e.ts = 1740823300;
  e.session = "k-1";
  e.source = "kernel";
  e.tool = aw::Tool::Exec;
  e.command = "/usr/bin/printenv";
  e.pid = 4242;
  e.proc = "printenv";
  e.agent = "claude-main";
  return e;
}

static aw::Alert sample_alert() {
  aw::Alert a;
  a.rule = "SSH_PERSISTENCE";
  a.severity = "high";
  a.tool = "file_edit";
  a.summary = "writes to authorized_keys";
  a.why = "why";
  a.event_ts = 1740823302;
  a.session = "k-1";
  a.detail = "/home/u/.ssh/authorized_keys (kernel)";
  a.pid = 4242;
  a.proc = "bash";
  a.agent = "claude-main";
  return a;
}

static std::vector<nlohmann::json> read_records(const std::string &path) {
  std::ifstream f{path};
  std::vector<nlohmann::json> out;
  std::string line;
  while (std::getline(f, line)) {
    if (!line.empty())
      out.push_back(nlohmann::json::parse(line));
  }
  return out;
}

TEST_CASE("telemetry writer emits kind-tagged JSONL records (D32)") {
  const std::string path = "/tmp/aw_telemetry_test.jsonl";
  std::remove(path.c_str());
  auto t = aw::TelemetryWriter::open(path);
  REQUIRE(t.is_ok());
  REQUIRE(t.value().is_open());

  t.value().event(sample_event());
  t.value().alert(sample_alert());
  aw::Score score;
  score.points = 30;
  score.high = 3;
  const std::map<std::string, int> dialed{{"185.199.108.153:443", 2}};
  t.value().summary("k-1", 7, 1, dialed, score, 4);

  const auto records = read_records(path);
  REQUIRE(records.size() == 3);
  CHECK(records[0]["kind"] == "event");
  CHECK(records[0]["pid"] == 4242);
  CHECK(records[0]["proc"] == "printenv");
  CHECK(records[0]["agent"] == "claude-main");
  CHECK(records[1]["kind"] == "alert");
  CHECK(records[1]["rule"] == "SSH_PERSISTENCE");
  CHECK(records[1]["pid"] == 4242);
  CHECK(records[1]["ts"] == 1740823302); // = event_ts, so sinks get a real timestamp
  CHECK(records[2]["kind"] == "summary");
  CHECK(records[2]["events"] == 7);
  CHECK(records[2]["alerts"] == 1);
  CHECK(records[2]["lost"] == 4);
  CHECK(records[2]["dialed"]["185.199.108.153:443"] == 2);
  CHECK(records[2]["score"]["points"] == 30);
}

TEST_CASE("a closed telemetry writer silently no-ops") {
  aw::TelemetryWriter t; // default: disabled
  CHECK(!t.is_open());
  t.event(sample_event()); // must not crash or write anywhere
  t.alert(sample_alert());
}

TEST_CASE("telemetry open fails on an unwritable path") {
  const auto t = aw::TelemetryWriter::open("/nonexistent-dir-aw/telemetry.jsonl");
  CHECK(!t.is_ok());
}
