#pragma once
// Load-time validation (spec §6.5): field/tool matrix, pattern resolution,
// regex compilation, within bounds, required why.
#include <string>

#include "ast.hpp"

namespace aw::dsl {

struct LoadError {
  std::string file;
  int line = 0;
  int col = -1;
  std::string msg;
};

[[nodiscard]] std::string format_error(const LoadError &e);
[[nodiscard]] bool validate_file(FileAst &fa, const std::string &file, LoadError &err);
// Pattern names may not collide with field or operator words.
[[nodiscard]] bool is_reserved_word(std::string_view s);

} // namespace aw::dsl
