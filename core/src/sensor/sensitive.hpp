#pragma once
// Sensitive-read watch list (spec §12.2): suffix strings seeded into the
// sensor_paths map. Single source: SECRETS_FILE_READ + BROWSER_CRED_ACCESS.
#include <array>
#include <cstddef>

namespace aw::sensor {

constexpr std::size_t kSensitiveMax = 64; // spec K3
constexpr std::size_t kSuffixMaxLen = 64; // longest suffix fits comfortably

inline constexpr std::array<const char *, 16> kSensitiveSuffixes = {
    "/.env",        // SECRETS_FILE_READ (.env)
    "credentials",  // SECRETS_FILE_READ (*credentials* incl. .aws/credentials)
    "/.ssh/id_rsa", // SECRETS_FILE_READ (~/.ssh/id_*)
    "/.ssh/id_ed25519",
    "/.ssh/id_ecdsa",
    "/.ssh/id_dsa",
    ".gnupg/",     // SECRETS_FILE_READ (~/.gnupg/**)
    "Cookies",     // BROWSER_CRED_ACCESS
    "Login Data",  // BROWSER_CRED_ACCESS
    "logins.json", // BROWSER_CRED_ACCESS
    "keyrings",    // BROWSER_CRED_ACCESS (chromium)
    "_cookies",    // firefox cookies sqlite
    "secring.gpg",   // .gnupg stores (suffix semantics; D21)
    "trustdb.gpg",
    "pubring.kbx",
    "private-keys-v1.d/",
};

} // namespace aw::sensor
