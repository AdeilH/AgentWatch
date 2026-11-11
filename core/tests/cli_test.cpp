#include <string>

#include <doctest.h>

#include "cli.hpp"

static aw::Options parse_ok(int argc, const char **argv) {
  const auto o = aw::parse_args(argc, argv);
  REQUIRE(o.is_ok());
  return o.value();
}

TEST_CASE("kernel mode accepts repeated --watch-port before --run") {
  // --run swallows the rest of the line, so flags go first (spec §12.3).
  const char *argv[] = {"aw",           "kernel", "--watch-port", "9999",
                        "--watch-port", "4444",   "--run",        "x"};
  auto o = parse_ok(8, argv);
  REQUIRE(o.watch_ports.size() == 2);
  CHECK(o.watch_ports[0] == 9999);
  CHECK(o.watch_ports[1] == 4444);
  CHECK(o.has_run);
  CHECK(o.run_cmd.size() == 1);
}

TEST_CASE("--run after --watch-port keeps the command intact") {
  const char *argv[] = {"aw", "kernel", "--watch-port", "80", "--run", "curl", "--json", "-v"};
  auto o = parse_ok(8, argv);
  CHECK(o.watch_ports.size() == 1);
  REQUIRE(o.run_cmd.size() == 3);
  CHECK(o.run_cmd[2] == "-v"); // flags after --run belong to the watched command
}

TEST_CASE("--watch-port rejects bad values and non-kernel modes") {
  const char *bad[] = {"aw", "kernel", "--watch-port", "0", "--run", "x"};
  CHECK(!aw::parse_args(6, bad).is_ok());
  const char *huge[] = {"aw", "kernel", "--watch-port", "99999", "--run", "x"};
  CHECK(!aw::parse_args(6, huge).is_ok());
  const char *missing[] = {"aw", "kernel", "--watch-port", "--run", "x"};
  CHECK(!aw::parse_args(5, missing).is_ok());
  const char *scan[] = {"aw", "scan", "f.jsonl", "--watch-port", "80"};
  CHECK(!aw::parse_args(5, scan).is_ok());
}
