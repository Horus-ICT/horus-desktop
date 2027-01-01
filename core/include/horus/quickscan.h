// The quick file scan: every file in the chosen folders is compared with the known malware list first; the signs in the file
// itself (av.h) come on top, and files inside ZIP files are looked at too. Portable, so the walk and the decision are tested on every OS. Reads only.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/filelook.h"
#include "horus/intel.h"
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace horus::av {

struct ScanLimits {
    int maxFiles = 5000;
    int maxDepth = 6;                              // folders below each chosen one
    uint64_t maxSize = 200ull * 1024 * 1024;       // a bigger file is counted as skipped
    std::chrono::seconds maxTime{120};
};

struct ScanHooks : FileHooks {
    std::function<bool(const std::filesystem::path&)> leave;   // true: not on this PC (a cloud file that reading would download)
};

/** [inside]: the file inside a ZIP file that the verdict is about. */
struct ScanHit { std::filesystem::path path; bool known = false; Verdict verdict; std::string inside; };

struct ScanResult {
    int scanned = 0;           // compared with the list and looked at
    int skipped = 0;           // too big, unreadable, or in the cloud only
    int locked = 0;            // ZIP files with a password: what is inside was not looked at
    int insideMissed = 0;      // files inside ZIP files that could not be looked at
    bool partial = false;      // a limit was reached: some files were not looked at
    bool listLoaded = false;   // the known malware list was there to compare with
    std::vector<ScanHit> hits;
};

ScanResult quickScan(const std::vector<std::filesystem::path>& roots, const intel::Pack& pack, const ScanHooks& os, const ScanLimits& lim = {});

}  // namespace horus::av
