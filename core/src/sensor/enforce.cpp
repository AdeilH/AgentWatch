#include "enforce.hpp"

#include <cctype>
#include <fstream>

namespace aw::sensor {

std::vector<std::string> load_blocked_commands(const std::string &rules_dir) {
  std::vector<std::string> names;
  std::ifstream f(rules_dir + "/blocked-commands");
  std::string line;
  while (std::getline(f, line)) {
    const auto comment = line.find('#'); // '#' starts a comment, even mid-line
    if (comment != std::string::npos)
      line.resize(comment);
    while (!line.empty() && std::isspace(static_cast<unsigned char>(line.back())))
      line.pop_back();
    std::size_t start = 0;
    while (start < line.size() && std::isspace(static_cast<unsigned char>(line[start])))
      ++start;
    if (start < line.size())
      names.push_back(line.substr(start));
  }
  return names;
}

std::set<std::string> blocked_set(const std::vector<std::string> &file_names,
                                  const std::vector<std::string> &cli_names) {
  std::set<std::string> out;
  for (const auto &n : file_names)
    out.insert(n);
  for (const auto &n : cli_names)
    out.insert(n);
  return out;
}

bool lsm_bpf_active(const std::string &path) {
  std::ifstream f(path);
  std::string list;
  if (!std::getline(f, list))
    return false;
  std::size_t start = 0;
  while (start <= list.size()) {
    const std::size_t comma = list.find(',', start);
    const std::string tok =
        list.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
    if (tok == "bpf")
      return true;
    if (comma == std::string::npos)
      break;
    start = comma + 1;
  }
  return false;
}

std::string basename_of(std::string_view p) {
  const auto pos = p.find_last_of('/');
  return pos == std::string_view::npos ? std::string(p) : std::string(p.substr(pos + 1));
}

} // namespace aw::sensor
