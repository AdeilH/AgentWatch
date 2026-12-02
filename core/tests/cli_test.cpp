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

TEST_CASE("--pid accepts repeats and comma lists (D28)") {
  const char *argv[] = {"aw", "kernel", "--pid", "11", "--pid", "22,33", "--verbose"};
  auto o = parse_ok(7, argv);
  REQUIRE(o.pids.size() == 3);
  CHECK(o.pids[0] == 11);
  CHECK(o.pids[1] == 22);
  CHECK(o.pids[2] == 33);
  CHECK(o.verbose);
}

TEST_CASE("--run after flags keeps the command intact") {
  const char *argv[] = {"aw",        "kernel", "--watch-port", "80",
                        "--verbose", "--run",  "curl",         "--json"};
  auto o = parse_ok(8, argv);
  CHECK(o.watch_ports.size() == 1);
  CHECK(o.verbose);
  REQUIRE(o.run_cmd.size() == 2);
  CHECK(o.run_cmd[1] == "--json");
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

TEST_CASE("--pid rejects non-numeric, zero, and empty entries") {
  const char *abc[] = {"aw", "kernel", "--pid", "abc"};
  CHECK(!aw::parse_args(4, abc).is_ok());
  const char *zero[] = {"aw", "kernel", "--pid", "0"};
  CHECK(!aw::parse_args(4, zero).is_ok());
  const char *gap[] = {"aw", "kernel", "--pid", "1,,2"};
  CHECK(!aw::parse_args(4, gap).is_ok());
}

TEST_CASE("--pid <pid>:<name> attaches a label to that pid (D31)") {
  const char *argv[] = {"aw", "kernel", "--pid", "11:claude-main", "--pid", "22,33:worker"};
  auto o = parse_ok(6, argv);
  REQUIRE(o.pids.size() == 3);
  CHECK(o.pid_names.at(11) == "claude-main");
  CHECK(o.pid_names.at(33) == "worker");
  CHECK(o.pid_names.size() == 2);
}

TEST_CASE("--pid labels are validated (D31)") {
  const char *empty[] = {"aw", "kernel", "--pid", "11:"};
  CHECK(!aw::parse_args(4, empty).is_ok());
  const char *badpid[] = {"aw", "kernel", "--pid", ":claude"};
  CHECK(!aw::parse_args(4, badpid).is_ok());
}

TEST_CASE("--name sets the default agent label (D31)") {
  const char *argv[] = {"aw", "kernel", "--name", "my-agent", "--pid", "7"};
  auto o = parse_ok(6, argv);
  CHECK(o.name == "my-agent");
  CHECK(o.pid_names.empty());
}

TEST_CASE("--name and --telemetry are kernel-mode only (D31/D32)") {
  const char *name[] = {"aw", "scan", "f.jsonl", "--name", "x"};
  CHECK(!aw::parse_args(5, name).is_ok());
  const char *tele[] = {"aw", "scan", "f.jsonl", "--telemetry", "t.jsonl"};
  CHECK(!aw::parse_args(5, tele).is_ok());
  const char *ok[] = {"aw", "kernel", "--pid", "7", "--telemetry", "t.jsonl"};
  CHECK(aw::parse_args(6, ok).is_ok());
}

TEST_CASE("--block-cmd parses repeats and comma lists (D39)") {
  const char *argv[] = {"aw",    "kernel",      "--pid",       "7",        "--block-cmd",
                        "rm,dd", "--block-cmd", "mkfs,wipefs", "--verbose"};
  auto o = parse_ok(9, argv);
  REQUIRE(o.block_cmds.size() == 4);
  CHECK(o.block_cmds[0] == "rm");
  CHECK(o.block_cmds[1] == "dd");
  CHECK(o.block_cmds[2] == "mkfs");
  CHECK(o.block_cmds[3] == "wipefs");
  CHECK(o.verbose);
}

TEST_CASE("--block-cmd rejects paths, empties, and non-kernel modes (D39)") {
  const char *path[] = {"aw", "kernel", "--pid", "7", "--block-cmd", "/bin/rm"};
  CHECK(!aw::parse_args(6, path).is_ok());
  const char *gap[] = {"aw", "kernel", "--pid", "7", "--block-cmd", "a,,b"};
  CHECK(!aw::parse_args(6, gap).is_ok());
  const char *empty[] = {"aw", "kernel", "--pid", "7", "--block-cmd", ""};
  CHECK(!aw::parse_args(6, empty).is_ok());
  const char *missing[] = {"aw", "kernel", "--pid", "7", "--block-cmd"};
  CHECK(!aw::parse_args(5, missing).is_ok());
  const char *scan[] = {"aw", "scan", "f.jsonl", "--block-cmd", "rm"};
  CHECK(!aw::parse_args(5, scan).is_ok());
  const char *long_name[] = {
      "aw", "kernel",      "--pid",
      "7",  "--block-cmd", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"};
  CHECK(!aw::parse_args(6, long_name).is_ok()); // 65 chars: can never match a kernel key
}

TEST_CASE("--shim-dir parses and is kernel-mode only (D41)") {
  const char *argv[] = {"aw", "kernel", "--pid", "7", "--shim-dir", "/opt/aw-shims", "--verbose"};
  auto o = parse_ok(7, argv);
  CHECK(o.shim_dir == "/opt/aw-shims");
  CHECK(o.verbose);

  const char *missing[] = {"aw", "kernel", "--pid", "7", "--shim-dir"};
  CHECK(!aw::parse_args(5, missing).is_ok());
  const char *empty[] = {"aw", "kernel", "--pid", "7", "--shim-dir", ""};
  CHECK(!aw::parse_args(6, empty).is_ok());
  const char *scan[] = {"aw", "scan", "f.jsonl", "--shim-dir", "/opt/aw-shims"};
  CHECK(!aw::parse_args(5, scan).is_ok());
}
