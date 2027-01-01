// New files as they arrive in Downloads and on the Desktop: when one is finished, and what the guard says about it. Portable;
// core/win/arrivals_win.cpp listens to Windows and reads the file.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/filelook.h"
#include "horus/guard.h"

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace horus::arrivals {

/** A browser's or download program's unfinished file: it is renamed when it is whole, and looked at then. */
bool unfinished(const std::string& name);

/** Files that changed, until each has kept the same size for a while. Times are milliseconds. */
class Waiting {
public:
    /** False when too many files are waiting at once (a big archive being unpacked): the rest are left to the quick scan. */
    bool note(const std::string& path, uint64_t now);
    /** Files ready to be looked at. [size] gives a file's size, or -1 when it is gone or still held by the program writing it. */
    std::vector<std::string> ready(uint64_t now, const std::function<int64_t(const std::string&)>& size);
    size_t count() const { return files_.size(); }

private:
    struct File { uint64_t first = 0, since = 0; int64_t size = -2; };
    std::map<std::string, File> files_;
};

/** What to say about a file that arrived; nothing for a file without signs. */
std::optional<guard::Alert> alertFor(const std::string& path, const std::string& name, const av::FileLook& look);

}  // namespace horus::arrivals
