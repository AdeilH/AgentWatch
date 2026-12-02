// D42: the /proc descendant walk that closes the pre-attach subtree gap.
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <filesystem>
#include <string>
#include <vector>

#include <doctest.h>

#include "sensor/proctree.hpp"

namespace {

bool proc_alive(int pid) {
  return std::filesystem::exists("/proc/" + std::to_string(pid) + "/stat");
}

} // namespace

TEST_CASE("existing_descendants finds a live child tree (D42)") {
  if (!std::filesystem::exists("/proc"))
    return; // /proc-only helper; skip elsewhere

  const int child = ::fork();
  REQUIRE(child >= 0);
  if (child == 0) {
    ::setpgid(0, 0); // own process group so the parent can reap the whole tree
    const int grandchild = ::fork();
    if (grandchild == 0) {
      ::execl("/bin/sleep", "sleep", "30", static_cast<char *>(nullptr));
      _exit(127);
    }
    ::sleep(30);
    _exit(0);
  }
  ::setpgid(child, child); // race-free group setup (child does the same)
  ::sleep(1);              // let the child fork its own descendant
  REQUIRE(proc_alive(child));

  const auto descendants = aw::sensor::existing_descendants({::getpid()});
  bool found_child = false;
  bool found_grandchild = false;
  for (const auto pid : descendants) {
    found_child = found_child || pid == child;
    const auto ppid = aw::sensor::proc_ppid(pid);
    found_grandchild = found_grandchild || (ppid && *ppid == child);
  }
  CHECK(found_child);      // the direct child
  CHECK(found_grandchild); // and transitively, the child's forked descendant

  CHECK(aw::sensor::existing_descendants({}).empty());
  CHECK(aw::sensor::existing_descendants({-1}).empty()); // no such root

  ::kill(-child, SIGKILL); // reap the whole group: child + grandchild
  ::waitpid(child, nullptr, 0);
}
