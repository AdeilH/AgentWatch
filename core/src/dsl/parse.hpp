#pragma once
// Recursive-descent parser + ruleset loading (spec §6.3, §6.6).
#include <string>
#include <string_view>
#include <vector>

#include "ast.hpp"
#include "result.hpp"
#include "validate.hpp"

namespace aw::dsl {

using LoadResult = Result<FileAst, LoadError>;

// Internal: parse one file's tokens into an unresolved FileAst.
// Public surface: compile_file (one .aw file) and load_ruleset (a directory).
[[nodiscard]] Result<RuleSet> compile_file(std::string_view path);
[[nodiscard]] Result<RuleSet> load_ruleset(std::string_view dir);

} // namespace aw::dsl
