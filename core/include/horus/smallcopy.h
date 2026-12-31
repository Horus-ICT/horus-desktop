// The small copy: a few of the person's documents kept inside Horus's folder, for the day a file is ruined or encrypted.
// Portable, so it is tested on every OS. A save never replaces an older good copy: up to three different versions of a file are
// kept, and a file that looks ruined or is gone keeps the copies it has. It lives on the same PC, so it is no backup.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace horus::smallcopy {

struct Limits {
    size_t maxFiles = 300;                         // different files kept
    uint64_t maxSize = 2ull * 1024 * 1024;         // each
    uint64_t maxTotal = 600ull * 1024 * 1024;      // all versions together
    int maxDepth = 6;                              // folders below each chosen one
    size_t versions = 3;                           // of one file
};
struct SaveResult {
    bool ok = false;        // the list was written and at least one file is kept
    int kept = 0;           // files in the copy now
    int added = 0;          // new or changed since the last save
    int damaged = 0;        // looked ruined: not saved, their older copies stay
    bool partial = false;   // a limit was reached: some files were not saved
    std::string why;
};
struct RestoreResult {
    int files = 0;          // the newest copy of each file
    int older = 0;          // older versions, in their own folder
    int failed = 0;         // a copy that could not be read back as it was saved
    std::filesystem::path dir;
};

/** True when a document's content does not fit its type any more: a wrong header, or a text file full of noise. */
bool looksDamaged(const std::string& name, const std::string& bytes);
/** Adds what is new under [roots] to the copy in [vault]. [now] is the local time as "2026-12-31 20.43.07". [skip] answers true for
 *  files and folders to leave alone (in the cloud only, or Horus's own restored files). */
SaveResult save(const std::filesystem::path& vault, const std::vector<std::filesystem::path>& roots, const std::string& now,
                const std::function<bool(const std::filesystem::path&)>& skip = {}, const Limits& lim = {});
/** Puts everything into a new folder named [now] under [out]; nothing that is already there is overwritten. */
RestoreResult restore(const std::filesystem::path& vault, const std::filesystem::path& out, const std::string& now);

}  // namespace horus::smallcopy
