#include "enforce.hpp"

#include <cctype>
#include <fstream>

namespace aw::sensor {

namespace {
std::string trim(std::string s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())))
    s.pop_back();
  std::size_t start = 0;
  while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start])))
    ++start;
  return s.substr(start);
}
} // namespace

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

std::map<std::string, std::vector<std::string>> load_blocked_args(const std::string &rules_dir) {
  std::map<std::string, std::vector<std::string>> out;
  std::ifstream f(rules_dir + "/blocked-args");
  std::string line;
  while (std::getline(f, line)) {
    const auto comment = line.find('#'); // '#' starts a comment, even mid-line
    if (comment != std::string::npos)
      line.resize(comment);
    const auto colon = line.find(':');
    if (colon == std::string::npos)
      continue; // malformed: no name/pattern separator
    const std::string name = trim(line.substr(0, colon));
    if (name.empty() || name.find('/') != std::string::npos)
      continue; // must be a basename, like the deny list
    std::vector<std::string> pats;
    std::size_t start = colon + 1;
    while (start <= line.size()) {
      const auto comma = line.find(',', start);
      auto pat =
          trim(line.substr(start, comma == std::string::npos ? std::string::npos : comma - start));
      if (!pat.empty())
        pats.push_back(pat);
      if (comma == std::string::npos)
        break;
      start = comma + 1;
    }
    if (!pats.empty())
      out[name] = pats;
  }
  return out;
}

const std::string *arg_pattern_hit(const std::map<std::string, std::vector<std::string>> &patterns,
                                   const std::string &basename, const std::string &joined) {
  const auto it = patterns.find(basename);
  if (it == patterns.end())
    return nullptr;
  for (const auto &pat : it->second)
    if (joined.find(pat) != std::string::npos)
      return &pat;
  return nullptr;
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

std::set<std::string> shim_paths_for(const std::string &shim_dir,
                                     const std::set<std::string> &blocked) {
  std::set<std::string> out;
  if (shim_dir.empty())
    return out;
  // Deliberately lexical (D41): bash execve's <PATH-entry>/<name> verbatim,
  // so the allow keys must be the same literal string, not a canonicalized
  // one (symlinked dirs would otherwise miss). Only trailing slashes are
  // normalized; the same dir string goes into --shim-dir and the agent PATH.
  std::string base = shim_dir;
  while (base.size() > 1 && base.back() == '/')
    base.pop_back();
  for (const auto &name : blocked) {
    if (name.size() >= 64) // AW_DENY_NAME_LEN incl. NUL: deny seeding skips these too
      continue;
    out.insert(base == "/" ? "/" + name : base + "/" + name);
  }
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
