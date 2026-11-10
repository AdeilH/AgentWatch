// libFuzzer target for the JSONL parsers (spec C7). Untrusted input by design.
#include <cstddef>
#include <cstdint>
#include <string>

#include "parser.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  const std::string line(reinterpret_cast<const char *>(data), size);
  std::string err;
  for (auto &e : aw::claude_line_to_events(line, err))
    (void)e;
  auto ev = aw::events_line_to_event(line, err);
  (void)ev;
  (void)aw::parse_iso8601(line);
  (void)aw::parse_json(line);
  return 0;
}
