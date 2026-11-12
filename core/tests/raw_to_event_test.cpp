#include <string>
#include <vector>

#include <doctest.h>

#include "sensor/raw_to_event.hpp"

using aw::sensor::split_argv;
using aw::sensor::wire_to_event;
using aw::sensor::WireEvent;

static WireEvent exec_event(const std::vector<std::string> &argv, const std::string &path) {
  WireEvent w;
  w.version = aw::sensor::kWireVersion;
  w.kind = aw::sensor::kEvExec;
  w.pid = 42;
  w.argv = argv;
  w.path = path;
  return w;
}

TEST_CASE("split_argv stops at empty token and caps at 8") {
  const std::string blob = std::string("bash\0-c\0ls\0\0garbage-after-empty\0", 32);
  const auto args = split_argv(blob);
  REQUIRE(args.size() == 3);
  CHECK(args[0] == "bash");
  CHECK(args[2] == "ls");

  std::string long_blob;
  for (int i = 0; i < 12; ++i)
    long_blob += "a" + std::to_string(i) + std::string(1, '\0');
  CHECK(split_argv(long_blob).size() == 8);
  CHECK(split_argv("").empty());
}

TEST_CASE("exec event: argv joined, path kept") {
  const auto e =
      wire_to_event(exec_event({"curl", "-sS", "http://x"}, "/usr/bin/curl"), "s1-2", 100, "");
  REQUIRE(e.has_value());
  CHECK(e->tool == aw::Tool::Exec);
  CHECK(e->source == "kernel");
  CHECK(e->command == "curl -sS http://x");
  CHECK(e->path == "/usr/bin/curl");
  CHECK(e->session == "s1-2");
}

TEST_CASE("connect v4 formats ip:port") {
  WireEvent w;
  w.version = aw::sensor::kWireVersion;
  w.kind = aw::sensor::kEvConnect;
  w.family = 2;
  w.port = 443;
  w.dst = {127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
  const auto e = wire_to_event(w, "s", 1, "");
  REQUIRE(e.has_value());
  CHECK(e->tool == aw::Tool::Network);
  CHECK(e->url == "127.0.0.1:443");
  CHECK(e->method == "CONNECT");
  CHECK(e->body_size == 0);
}

TEST_CASE("connect v6 formats hex groups") {
  WireEvent w;
  w.version = aw::sensor::kWireVersion;
  w.kind = aw::sensor::kEvConnect;
  w.family = 10;
  w.port = 22;
  w.dst = {0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0, 8};
  const auto e = wire_to_event(w, "s", 1, "");
  REQUIRE(e.has_value());
  CHECK(e->url.find(":22") != std::string::npos);
  CHECK(e->url.find("1:2:3:4:5:6:7:8") != std::string::npos);
}

TEST_CASE("open write flags become file_edit with empty content; reads drop") {
  WireEvent w;
  w.version = aw::sensor::kWireVersion;
  w.kind = aw::sensor::kEvOpen;
  w.flags = 01001; // O_WRONLY | O_TRUNC
  w.path = "relative/key.txt";
  auto e = wire_to_event(w, "s", 1, "/home/u");
  REQUIRE(e.has_value());
  CHECK(e->tool == aw::Tool::FileEdit);
  CHECK(e->path == "/home/u/relative/key.txt"); // cwd resolution (D7)
  CHECK(e->content.empty());

  w.path = "/abs/key.txt";
  e = wire_to_event(w, "s", 1, "/home/u");
  CHECK(e->path == "/abs/key.txt"); // absolute untouched

  w.flags = 0; // O_RDONLY + non-sensitive path -> dropped by the watch list (D19)
  CHECK(!wire_to_event(w, "s", 1, "").has_value());
  CHECK(!aw::sensor::is_sensitive_path("/etc/ld.so.cache"));
  CHECK(aw::sensor::is_sensitive_path("/home/u/.ssh/id_rsa"));
  CHECK(aw::sensor::is_sensitive_path("/home/u/.gnupg/secring.gpg"));
  CHECK(!aw::sensor::is_sensitive_path("/home/u/project/main.cpp"));
  w.path = "/abs/.aws/credentials";
  auto e2 = wire_to_event(w, "s", 1, "");
  REQUIRE(e2.has_value());
  CHECK(e2->tool == aw::Tool::FileRead);
  CHECK(e2->path == "/abs/.aws/credentials");
}
TEST_CASE("version mismatch refuses the record (B4)") {
  auto w = exec_event({"x"}, "/bin/x");
  w.version = 99;
  CHECK(!wire_to_event(w, "s", 1, "").has_value());
}

TEST_CASE("denied exec (D39): never ran, blocked=true, command is the binary path") {
  WireEvent w;
  w.version = aw::sensor::kWireVersion;
  w.kind = aw::sensor::kEvDenied;
  w.pid = 42;
  w.path = "/usr/bin/rm";
  const auto e = wire_to_event(w, "s", 1, "");
  REQUIRE(e.has_value());
  CHECK(e->tool == aw::Tool::Exec);
  CHECK(e->source == "kernel");
  CHECK(e->blocked);
  CHECK(e->command == "/usr/bin/rm");
  CHECK(e->path == "/usr/bin/rm");
}

TEST_CASE("session id is pid-starttime") {
  CHECK(aw::sensor::make_session(1234, 5678) == "1234-5678");
}
