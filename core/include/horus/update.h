// Self-update, the portable part. The same four checks as the Android app: HTTPS, a GitHub host, the SHA-256 the release
// states, and the same signer as the running program. Until Horus ICT has a code-signing certificate there is no signer to
// compare with, so kSigner is empty and an update is never installed (the check still runs and says why).
#pragma once
#include <string>

namespace horus::update {

constexpr const char* kVersion = "1.0.0";
/** Where the newest release is described: {"version", "setup", "sha256"}. Redirects only to GitHub's own hosts. */
constexpr const char* kLatestUrl = "https://github.com/Horus-ICT/horus-desktop/releases/download/windows/latest.json";
/** SHA-256 of the release signer's certificate (Authenticode), uppercase hex. Empty: updates are not silently installed. */
constexpr const char* kSigner = "";

/** -1, 0, 1 for dotted versions ("0.10.0" > "0.9.3"); non-numbers count as 0. */
int compareVersions(const std::string& a, const std::string& b);

struct Offer {
    bool available = false;   // a newer version, well formed and from GitHub
    std::string version, url, sha256;
    std::string why;          // when not available
};

/** Reads latest.json: newer than [current], setup over HTTPS from github.com, a 64-hex SHA-256. */
Offer choose(const std::string& latestJson, const std::string& current);

/** True when the downloaded bytes have exactly the SHA-256 the release states. */
bool shaMatches(const std::string& bytes, const std::string& sha256Hex);

/** True only when a signer is pinned and the file's signer is that one. */
bool signerMatches(const std::string& fileSignerSha256);

}  // namespace horus::update
