// One look at one file, the same everywhere in Horus: the known malware list, the signs in the file (av.h), the file
// model for programs (filemodel.h), and, for a ZIP file,
// the same look at each file inside it. Used by the file check and the quick scan. Portable; runs nothing, changes nothing.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/av.h"
#include "horus/filemodel.h"
#include "horus/intel.h"

#include <filesystem>
#include <functional>
#include <string>

namespace horus::av {

/** What the operating system answers about a file. [hash] is the whole file's SHA-256 in hex, empty when it cannot be read. */
struct FileHooks {
    std::function<std::string(const std::filesystem::path&)> hash;
    std::function<bool(const std::filesystem::path&)> signedOk;
    std::function<bool(const std::filesystem::path&)> fromWeb;
    std::function<bool(const std::string&)> signedBytes;       // the same as signedOk, for a program found inside a ZIP file
    const pe::Model* model = nullptr;                          // the file model; without it only the signs in av.h count
};

struct LookLimits {
    size_t head = 4 * 1024 * 1024;                 // the part of a file its signs are looked for in
    int inside = 2000;                             // files looked at in one ZIP file
    uint64_t insideOne = 64ull * 1024 * 1024;      // one file unpacked
    uint64_t insideAll = 512ull * 1024 * 1024;     // all of them together
    uint64_t model = 64ull * 1024 * 1024;          // a bigger program is not read whole for the model, and that is said
    int layers = 3;                                // a ZIP file in a ZIP file
};

struct FileLook {
    bool read = false;             // false: the file could not be read, and nothing below counts
    std::string sha256;
    bool known = false;            // on the malware list (the file, or one inside it)
    Verdict verdict;
    double model = -1;             // what the file model gave the program the verdict is about, 0 to 1; -1: not asked
    bool modelSkipped = false;     // a program too big for the model
    std::string inside;            // the file inside the ZIP that the verdict is about, when it is not the ZIP itself
    bool zip = false;
    int insideChecked = 0;
    int insideMissed = 0;          // could not be looked at: too big, damaged, packed another way
    bool locked = false;           // needs a password: what is inside was not looked at
};

FileLook lookAt(const std::filesystem::path& file, const std::string& name, const intel::Pack& pack, const FileHooks& os, const LookLimits& lim = {});

}  // namespace horus::av
