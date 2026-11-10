// libFuzzer target for raw->event converters (spec C7, §12.9).
#include <cstddef>
#include <cstdint>
#include <string>

#include "sensor/raw_to_event.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  const std::string blob(reinterpret_cast<const char *>(data), size);
  const auto argv = aw::sensor::split_argv(blob);
  (void)aw::sensor::join_argv(argv);

  aw::sensor::WireEvent w;
  w.version = aw::sensor::kWireVersion;
  w.kind = static_cast<std::uint8_t>(size % 4);
  w.pid = 1;
  w.flags = static_cast<std::int64_t>(size);
  w.family = 2 + static_cast<std::uint32_t>(size % 20);
  w.port = static_cast<std::uint16_t>(size);
  w.dst.assign(size % 20, 1);
  w.path = blob.substr(0, 64);
  w.argv = argv;
  (void)aw::sensor::wire_to_event(w, "s", 0, blob.substr(0, 16));
  (void)aw::sensor::make_session(static_cast<std::int64_t>(size), size);
  return 0;
}
