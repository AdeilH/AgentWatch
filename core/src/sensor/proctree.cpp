#include "proctree.hpp"

#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <sstream>

namespace aw::sensor {

std::optional<std::int64_t> proc_ppid(std::int64_t pid) {
  std::ifstream f("/proc/" + std::to_string(pid) + "/stat");
  if (!f)
    return std::nullopt;
  const std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  const auto paren = data.rfind(')');
  if (paren == std::string::npos)
    return std::nullopt;
  std::istringstream ss(data.substr(paren + 1));
  std::string state;
  std::int64_t ppid = 0;
  if (!(ss >> state >> ppid) || ppid <= 0)
    return std::nullopt;
  return ppid;
}

std::vector<std::int64_t> existing_descendants(const std::vector<std::int64_t> &roots) {
  std::map<std::int64_t, std::vector<std::int64_t>> children; // ppid -> live pids
  std::error_code ec;
  for (std::filesystem::directory_iterator it("/proc", ec), end; it != end && !ec;
       it.increment(ec)) {
    const auto name = it->path().filename().string();
    if (name.empty() || name[0] < '0' || name[0] > '9')
      continue; // /proc also carries non-numeric entries
    const auto pid = std::stoll(name);
    auto ppid = proc_ppid(pid);
    if (ppid && *ppid > 0)
      children[*ppid].push_back(pid);
  }
  std::vector<std::int64_t> out;
  std::set<std::int64_t> seen;
  std::vector<std::int64_t> frontier(roots);
  while (!frontier.empty()) {
    const auto pid = frontier.back();
    frontier.pop_back();
    const auto it = children.find(pid);
    if (it == children.end())
      continue;
    for (const auto child : it->second) {
      if (seen.insert(child).second) {
        out.push_back(child);
        frontier.push_back(child);
      }
    }
  }
  return out;
}

} // namespace aw::sensor
