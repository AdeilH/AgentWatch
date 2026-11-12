#include <string>

#include <doctest.h>

#include "event.hpp"
#include "parser.hpp"

using aw::Event;
using aw::Tool;

static Event make_event(Tool tool) {
  Event e;
  e.ts = 1730000000;
  e.session = "abc123";
  e.source = "transcript";
  e.tool = tool;
  return e;
}

TEST_CASE("tool name round trip") {
  for (const char *name : {"bash", "file_edit", "file_read", "network", "exec"}) {
    const auto tool = aw::tool_from_string(name);
    REQUIRE(tool.has_value());
    CHECK(std::string(aw::tool_to_string(*tool)) == name);
  }
  CHECK(!aw::tool_from_string("shell").has_value());
  CHECK(!aw::tool_from_string("").has_value());
}

TEST_CASE("event json round trip keeps only meaningful fields") {
  auto e = make_event(Tool::Bash);
  e.command = "ls -la";
  const auto j = aw::event_to_json(e);
  const auto back = aw::event_from_json(j);
  REQUIRE(back.has_value());
  CHECK(back->command == "ls -la");
  CHECK(back->path.empty());
  CHECK(back->tool == Tool::Bash);

  auto n = make_event(Tool::Network);
  n.url = "https://x.example/p";
  n.method = "POST";
  n.body_size = 8421;
  const auto nj = aw::event_to_json(n);
  CHECK(nj.contains("body_size"));
  CHECK(!aw::event_to_json(e).contains("body_size"));
  CHECK(!aw::event_to_json(e).contains("content"));
}

TEST_CASE("event_from_json rejects junk") {
  CHECK(!aw::event_from_json(nlohmann::json::parse("\"str\"")).has_value());
  CHECK(!aw::event_from_json(nlohmann::json::parse("{}")).has_value());
  CHECK(!aw::event_from_json(nlohmann::json::parse("{\"tool\":\"nope\"}")).has_value());
}

TEST_CASE("attribution fields ride along only when known (D30/D31)") {
  auto e = make_event(Tool::Bash); // transcript: no pid/proc/agent
  const auto plain = aw::event_to_json(e);
  CHECK(!plain.contains("pid"));
  CHECK(!plain.contains("proc"));
  CHECK(!plain.contains("agent"));

  auto k = make_event(Tool::Exec);
  k.pid = 4242;
  k.proc = "printenv";
  k.agent = "claude-main";
  const auto j = aw::event_to_json(k);
  CHECK(j["pid"] == 4242);
  CHECK(j["proc"] == "printenv");
  CHECK(j["agent"] == "claude-main");
  const auto back = aw::event_from_json(j);
  REQUIRE(back.has_value());
  CHECK(back->pid == 4242);
  CHECK(back->proc == "printenv");
  CHECK(back->agent == "claude-main");

  auto zero = make_event(Tool::Exec);
  zero.pid = 0; // pid 0 means unknown — never serialized
  CHECK(!aw::event_to_json(zero).contains("pid"));
}

TEST_CASE("blocked rides along only when true (D39)") {
  auto e = make_event(Tool::Exec); // blocked defaults to false
  CHECK(!aw::event_to_json(e).contains("blocked"));
  e.blocked = true;
  const auto j = aw::event_to_json(e);
  CHECK(j["blocked"] == true);
  const auto back = aw::event_from_json(j);
  REQUIRE(back.has_value());
  CHECK(back->blocked);
}

TEST_CASE("iso8601 timestamps") {
  CHECK(*aw::parse_iso8601("1970-01-01T00:00:00Z") == 0);
  CHECK(*aw::parse_iso8601("2025-03-01T10:00:02.000Z") == 1740823202);
  CHECK(*aw::parse_iso8601("2025-03-01T11:00:02+01:00") == 1740823202);
  CHECK(*aw::parse_iso8601("2025-03-01T09:30:02-01:00") == 1740825002);
  CHECK(!aw::parse_iso8601("nope").has_value());
  CHECK(!aw::parse_iso8601("2025-13-01T00:00:00Z").has_value());
}
