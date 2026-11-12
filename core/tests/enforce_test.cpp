// D39: block-list helpers — file parsing, set merge, LSM detection, basenames.
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <doctest.h>

#include "sensor/enforce.hpp"

namespace fs = std::filesystem;

namespace {

fs::path write_file(const std::string &name, const std::string &content) {
  const auto dir = fs::temp_directory_path() / "aw-enforce-test";
  fs::create_directories(dir);
  std::ofstream f(dir / name);
  f << content;
  return dir;
}

} // namespace

TEST_CASE("load_blocked_commands: comments, blanks, trim, missing file") {
  const auto dir = write_file("blocked-commands", "# header comment\n"
                                                  "\n"
                                                  "  rm  \n"
                                                  "dd # trailing comment\n"
                                                  "\tmkfs\n"
                                                  "   \n"
                                                  "shutdown\n");
  const auto names = aw::sensor::load_blocked_commands(dir.string());
  REQUIRE(names.size() == 4);
  CHECK(names[0] == "rm");
  CHECK(names[1] == "dd");
  CHECK(names[2] == "mkfs");
  CHECK(names[3] == "shutdown");

  CHECK(aw::sensor::load_blocked_commands("/nonexistent-aw-dir").empty()); // CLI-only is valid
  fs::remove_all(dir);
}

TEST_CASE("blocked_set merges file and CLI names uniquely") {
  const auto s = aw::sensor::blocked_set({"rm", "dd"}, {"dd", "nc", "wget"});
  REQUIRE(s.size() == 4);
  CHECK(s.contains("rm"));
  CHECK(s.contains("dd"));
  CHECK(s.contains("nc"));
  CHECK(s.contains("wget"));
  CHECK(!s.contains("curl"));
}

TEST_CASE("lsm_bpf_active parses the sysfs list") {
  const auto dir = write_file("lsm", "lockdown,capability,landlock,yama,apparmor");
  const auto path = dir / "lsm";
  CHECK(!aw::sensor::lsm_bpf_active(path.string())); // current stock boot (bpf missing)
  {
    std::ofstream f(path);
    f << "lockdown,capability,landlock,yama,integrity,apparmor,bpf\n";
  }
  CHECK(aw::sensor::lsm_bpf_active(path.string()));
  CHECK(!aw::sensor::lsm_bpf_active((dir / "missing").string()));
  fs::remove_all(dir);
}

TEST_CASE("basename_of") {
  CHECK(aw::sensor::basename_of("/usr/bin/rm") == "rm");
  CHECK(aw::sensor::basename_of("rm") == "rm");
  CHECK(aw::sensor::basename_of("/bin/") == "");
  CHECK(aw::sensor::basename_of("a/b/c") == "c");
}
