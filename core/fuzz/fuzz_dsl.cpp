// libFuzzer target for the DSL lexer+parser (spec C7).
#include <cstddef>
#include <cstdint>
#include <string>

#include "dsl/parse.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  static const std::string kPath = "/tmp/aw_fuzz_rule.aw";
  {
    std::FILE *f = std::fopen(kPath.c_str(), "wb");
    if (f == nullptr)
      return 0;
    std::fwrite(data, 1, size, f);
    std::fclose(f);
  }
  auto rs = aw::dsl::compile_file(kPath);
  (void)rs;
  return 0;
}
