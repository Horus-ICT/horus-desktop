// Horus Shield Local Adaptive Behavioral Engine & Zero-Day Process Lineage Evaluator.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/behavior.h"

#include <cctype>
#include <cstring>

namespace horus::behavior {

static std::string toLower(const std::string& s) {
    std::string out = s;
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

static bool inList(const std::string& low, const char* const* list, size_t n) {
    for (size_t i = 0; i < n; ++i)
        if (low == list[i]) return true;
    return false;
}

bool isProtectedSystemProcess(const std::string& exeName) {
    const std::string low = toLower(exeName);
    static const char* const kProtected[] = {
        "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
        "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe", "explorer.exe",
        "msmpeng.exe", "mpdefendercoreservice.exe", "securityhealthservice.exe",
        "horusshield.exe", "horus-guard.exe", "horus-scan.exe"
    };
    return inList(low, kProtected, sizeof(kProtected) / sizeof(kProtected[0]));
}

Verdict evaluate(const ProcessEvent& ev, const Baseline& base) {
    Verdict v;
    const std::string child = toLower(ev.name);
    const std::string parent = toLower(ev.parentName);
    const std::string path = toLower(ev.path);
    v.protectedProc = isProtectedSystemProcess(child);

    static const char* const kOfficeOrBrowser[] = {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
        "acrord32.exe", "acrobat.exe", "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe"
    };
    static const char* const kLolBins[] = {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "certutil.exe", "bitsadmin.exe", "rundll32.exe", "regsvr32.exe"
    };
    static const char* const kBackupDestroyers[] = {
        "vssadmin.exe", "wbadmin.exe", "bcdedit.exe"
    };

    const bool parentOfficeBrowser = inList(parent, kOfficeOrBrowser, sizeof(kOfficeOrBrowser) / sizeof(kOfficeOrBrowser[0]));
    const bool childLolBin = inList(child, kLolBins, sizeof(kLolBins) / sizeof(kLolBins[0]));
    const bool childBackupKill = inList(child, kBackupDestroyers, sizeof(kBackupDestroyers) / sizeof(kBackupDestroyers[0]));

    if (childBackupKill && !isProtectedSystemProcess(parent) && parent != "msiexec.exe" && parent != "tiworker.exe") {
        v.score += 85;
        v.reason = "anti-backup-tool-spawned:" + parent + "->" + child;
    } else if (parentOfficeBrowser && childLolBin) {
        v.score += 75;
        v.reason = "suspicious-lineage:" + parent + "->" + child;
    }

    const bool fromTemp = path.find("\\appdata\\local\\temp\\") != std::string::npos ||
                          path.find("\\windows\\temp\\") != std::string::npos;
    if (fromTemp && !v.protectedProc && base.knownApps.count(path) == 0) {
        v.score += 35;
        if (!v.reason.empty()) v.reason += "; ";
        v.reason += "unknown-temp-binary";
    }

    if (v.score > 100) v.score = 100;
    v.shouldFreeze = (v.score >= 60) && !v.protectedProc;
    return v;
}

void learn(Baseline& base, const ProcessEvent& ev) {
    const std::string child = toLower(ev.name);
    const std::string parent = toLower(ev.parentName);
    const std::string path = toLower(ev.path);
    if (base.knownApps.size() < 2000 && !path.empty()) {
        if (path.find("\\appdata\\local\\temp\\") == std::string::npos) {
            base.knownApps.insert(path);
        }
    }
    if (base.knownPairs.size() < 2000 && !parent.empty() && !child.empty()) {
        const auto v = evaluate(ev, base);
        if (v.score < 30) base.knownPairs.insert(parent + "->" + child);
    }
}

}  // namespace horus::behavior
