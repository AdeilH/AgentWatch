// D39: block-list helpers — file parsing, set merge, LSM detection, basenames.
#include <filesystem>
#include <fstream>
#include <map>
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

TEST_CASE("shim_paths_for joins the shim dir with each blocked name (D41)") {
  const auto s = aw::sensor::shim_paths_for("/opt/aw-shims", {"rm", "dd", "wget"});
  REQUIRE(s.size() == 3);
  CHECK(s.contains("/opt/aw-shims/rm"));
  CHECK(s.contains("/opt/aw-shims/dd"));
  CHECK(s.contains("/opt/aw-shims/wget"));
}

TEST_CASE("shim_paths_for: empty dir is an empty set; joining is lexical (D41)") {
  CHECK(aw::sensor::shim_paths_for("", {"rm"}).empty());

  // Deliberately no canonicalization: bash execve's the literal PATH-entry
  // string, so relative dirs and symlinks must survive byte-for-byte.
  const auto rel = aw::sensor::shim_paths_for("rel-shims", {"rm"});
  REQUIRE(rel.size() == 1);
  CHECK(rel.contains("rel-shims/rm"));

  const auto slash = aw::sensor::shim_paths_for("/opt/shims/", {"rm"});
  REQUIRE(slash.size() == 1);
  CHECK(slash.contains("/opt/shims/rm")); // trailing slashes normalized

  const auto dot = aw::sensor::shim_paths_for("/a/b/../shims", {"rm"});
  REQUIRE(dot.size() == 1);
  CHECK(dot.contains("/a/b/../shims/rm")); // '..' kept: PATH-entry identity, not realpath
}

TEST_CASE("shim_paths_for skips names the deny map could never match (D41)") {
  const std::string too_long(64, 'x'); // AW_DENY_NAME_LEN incl. NUL: 64 is already too long
  const auto s = aw::sensor::shim_paths_for("/opt/aw-shims", {"rm", too_long});
  REQUIRE(s.size() == 1);
  CHECK(s.contains("/opt/aw-shims/rm"));
}

TEST_CASE("load_blocked_args: comments, blanks, trims, malformed, missing (D43)") {
  const auto dir = write_file("blocked-args", "# header comment\n"
                                              "\n"
                                              "python3: rmtree, os.remove , os.unlink\n"
                                              "  perl : unlink(  # trailing comment\n"
                                              "no-colon-line\n"
                                              "/bin/bad: pattern\n"
                                              "empty:\n"
                                              "   \n");
  const auto pats = aw::sensor::load_blocked_args(dir.string());
  REQUIRE(pats.size() == 2);
  REQUIRE(pats.count("python3") == 1);
  CHECK(pats.at("python3") == std::vector<std::string>{"rmtree", "os.remove", "os.unlink"});
  REQUIRE(pats.count("perl") == 1);
  CHECK(pats.at("perl") == std::vector<std::string>{"unlink("});
  CHECK(aw::sensor::load_blocked_args("/nonexistent-aw-dir").empty());
  fs::remove_all(dir);
}

TEST_CASE("arg_pattern_hit matches per basename inside joined argv (D43)") {
  const std::map<std::string, std::vector<std::string>> m = {{"python3", {"rmtree", "os.remove"}}};
  CHECK(*aw::sensor::arg_pattern_hit(m, "python3",
                                     "python3 -c import shutil; shutil.rmtree('/x')") == "rmtree");
  CHECK(*aw::sensor::arg_pattern_hit(m, "python3", "python3 -c import os; os.remove('/x')") ==
        "os.remove");
  CHECK(aw::sensor::arg_pattern_hit(m, "python3", "python3 -c print(1)") == nullptr);
  CHECK(aw::sensor::arg_pattern_hit(m, "python", "python3 anything rmtree") == nullptr);
  CHECK(aw::sensor::arg_pattern_hit(m, "ls", "ls -la rmtree") == nullptr);
}
