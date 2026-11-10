#pragma once
// SPDX-License-Identifier: Unlicense
// Public-domain SHA-256 (Brad Conte style) — vendored for the audit hash chain (spec §9).
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace aw {

void sha256(const std::uint8_t *data, std::size_t len, std::uint8_t out[32]);
[[nodiscard]] std::string sha256_hex(std::string_view data);

}  // namespace aw
