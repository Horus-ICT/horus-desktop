// Browser extensions, programs running from user folders and recently dropped executables (v0.7 risky-extensions, proc:,
// recent-unsigned), plus extensions forced by policy or loaded unpacked, and recent files against the pack's malware hashes.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/intel.h"

#include <string>
#include <vector>

namespace horus::files {

struct Extension {
    std::string browser, profile, id, name, version;
    std::vector<std::string> permissions;   // API and host permissions together
    int location = 1;                        // Chromium: 1 store/internal, 4 unpacked (developer mode), 5 component, 10 external component
    bool fromStore = true;
    bool builtIn = false;                    // shipped with the browser (Chromium component, Firefox system add-on)
};

struct ForcedExtension { std::string browser, id, updateUrl, source; };   // ExtensionInstallForcelist policy

struct RunningProgram { int pid = 0; std::string name, commandLine; FileInfo file; };

struct RecentFile { FileInfo file; std::string modified; };

/** v0.7: debugger or proxy, or cookies with webRequest: low. New: unpacked (developer mode) extensions: medium. */
std::vector<Finding> checkExtensions(const std::vector<Extension>& exts);
/** Extensions forced by policy: high and an indicator when the update URL is not the browser's store, medium otherwise. */
std::vector<Finding> checkForced(const std::vector<ForcedExtension>& forced);
/** Unsigned programs running from a folder any program can write to (not WindowsApps): medium each (v0.7 proc:). */
std::vector<Finding> checkRunning(const std::vector<RunningProgram>& procs);
/** Recent unsigned executables in user folders: low (v0.7); any whose SHA-256 is in the pack's malware list: critical, indicator. */
std::vector<Finding> checkRecent(const std::vector<RecentFile>& files, const horus::intel::Pack& pack);

}  // namespace horus::files
