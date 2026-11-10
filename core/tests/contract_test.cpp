// Contract test (spec §5.3): parse contracts/event_transcript.in.jsonl and
// compare each produced event against contracts/event_transcript.out.jsonl.
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include <doctest.h>

#include "event.hpp"
#include "parser.hpp"

static std::vector<std::string> read_lines(const std::string &path) {
  std::ifstream in{path};
  REQUIRE(in.good());
  std::vector<std::string> lines;
  std::string line;
  while (std::getline(in, line)) {
    if (!line.empty())
      lines.push_back(line);
  }
  return lines;
}

TEST_CASE("contract: transcript parsing") {
  const auto in = read_lines("contracts/event_transcript.in.jsonl");
  const auto expected = read_lines("contracts/event_transcript.out.jsonl");
  std::vector<std::string> actual;
  std::string err;
  for (const auto &line : in) {
    for (auto &e : aw::claude_line_to_events(line, err)) {
      actual.push_back(aw::event_to_json(e).dump());
    }
  }
  if (actual != expected) {
    for (const auto &a : actual)
      std::cerr << "actual:   " << a << "\n";
  }
  REQUIRE(actual.size() == expected.size());
  for (std::size_t i = 0; i < expected.size(); ++i) {
    CHECK(actual[i] == expected[i]);
  }
}
