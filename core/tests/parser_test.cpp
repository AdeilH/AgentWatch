#include <fstream>
#include <string>

#include <doctest.h>

#include "parser.hpp"

TEST_CASE("claude line: bash tool_use") {
  const std::string line = R"({"type":"assistant","timestamp":"2025-03-01T10:00:02.000Z",)"
                           R"("session_id":"abc123","message":{"content":[{"type":"tool_use",)"
                           R"("name":"Bash","input":{"command":"ls -la"}}]}})";
  std::string err;
  const auto events = aw::claude_line_to_events(line, err);
  REQUIRE(err.empty());
  REQUIRE(events.size() == 1);
  CHECK(events[0].tool == aw::Tool::Bash);
  CHECK(events[0].command == "ls -la");
  CHECK(events[0].session == "abc123");
  CHECK(events[0].ts == 1740823202);
  CHECK(events[0].source == "transcript");
}

TEST_CASE("claude line: parallel tool_use blocks become several events") {
  const std::string line = R"({"type":"assistant","message":{"content":[)"
                           R"({"type":"tool_use","name":"Bash","input":{"command":"a"}},)"
                           R"({"type":"tool_use","name":"Read","input":{"file_path":"/x"}}]}})";
  std::string err;
  const auto events = aw::claude_line_to_events(line, err);
  REQUIRE(events.size() == 2);
  CHECK(events[0].tool == aw::Tool::Bash);
  CHECK(events[1].tool == aw::Tool::FileRead);
}

TEST_CASE("claude line: internal tools and non-assistant lines are dropped") {
  std::string err;
  CHECK(
      aw::claude_line_to_events(
          R"({"type":"assistant","message":{"content":[{"type":"tool_use","name":"TodoWrite","input":{}}]}})",
          err)
          .empty());
  CHECK(aw::claude_line_to_events(R"({"type":"user","message":{"content":"hi"}})", err).empty());
  CHECK(aw::claude_line_to_events("not json", err).empty());
  CHECK(!err.empty());
}

TEST_CASE("normalized events line") {
  const std::string line =
      R"({"ts":1730000000,"session":"abc123","source":"kernel","tool":"exec","command":"/usr/bin/printenv","path":"/usr/bin/printenv"})";
  std::string err;
  const auto e = aw::events_line_to_event(line, err);
  REQUIRE(e.has_value());
  CHECK(e->tool == aw::Tool::Exec);
  CHECK(e->source == "kernel");
  CHECK(e->command == "/usr/bin/printenv");
}

TEST_CASE("load_events skips malformed lines and keeps going") {
  const auto tmp = "/tmp/aw_parser_test.jsonl";
  {
    std::ofstream f{tmp};
    f << "{\"tool\":\"bash\",\"ts\":1,\"session\":\"s\"}\n"
         "garbage\n"
         "{\"tool\":\"file_read\",\"ts\":2,\"session\":\"s\",\"path\":\"/x\"}\n"
         "\n";
  }
  const auto loaded = aw::load_events(tmp, aw::Format::Auto);
  REQUIRE(loaded.is_ok());
  CHECK(loaded.value().events.size() == 2);
  CHECK(loaded.value().skipped == 1);
  CHECK(loaded.value().total_lines == 3);
  REQUIRE(loaded.value().warnings.size() == 1);
  CHECK(loaded.value().warnings[0].find("line 2") != std::string::npos);
}

TEST_CASE("load_events missing file errors") {
  const auto r = aw::load_events("/nonexistent/aw/nope.jsonl", aw::Format::Auto);
  CHECK(!r.is_ok());
}
