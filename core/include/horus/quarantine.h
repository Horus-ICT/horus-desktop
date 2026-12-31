// The quarantine folder: a file is moved in so that it cannot run, and comes back byte for byte. Portable, so the steps are
// tested on every OS. The original is removed only after the copy was read back and is exactly the same, and a file that is
// already in the way is never overwritten.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include <cstdint>
#include <filesystem>
#include <string>

namespace horus::quarantine {

constexpr uint64_t kMaxSize = 512ull * 1024 * 1024;

struct Result {
    bool ok = false;
    std::string id;
    std::filesystem::path path;   // restore: where the file is now
    std::string zone;             // restore: Windows' "came from the internet" mark, to be put back
    std::string why;
};

/** Moves [file] into [dir]. [zone] is its Zone.Identifier text (may be empty). On any failure the file stays where it was. */
Result put(const std::filesystem::path& dir, const std::filesystem::path& file, const std::string& zone, const std::string& id);
/** Puts entry [id] back where it was, or in [fallback] when that folder is gone; next to a file with the same name, never over it. */
Result restore(const std::filesystem::path& dir, const std::string& id, const std::filesystem::path& fallback);
/** Deletes entry [id] for good. */
Result erase(const std::filesystem::path& dir, const std::string& id);

}  // namespace horus::quarantine
