// Fixes with consent: what Horus can offer for a finding. Nothing here changes the computer. Most fixes only open the right
// Windows setting, so the person makes the change; the one change Horus itself makes, removing a program from a Run key,
// happens only when the person confirms it, is written to a journal first (so it can be undone) and, when Horus runs as
// administrator, gets a restore point (core/win/fix_win.cpp).
#pragma once
#include "horus/core.h"
#include <string>

namespace horus::fix {

enum class Kind { None, Settings, RemoveRun };

struct Where {
    std::string hive;    // "HKCU" or "HKLM"
    std::string subkey;  // Software\Microsoft\Windows\CurrentVersion\Run or ...\RunOnce, nothing else
    bool wow32 = false;  // the 32-bit view of HKLM
    bool ok = false;
};

struct Action {
    Kind kind = Kind::None;
    std::string uri;     // Settings: one of the fixed addresses below, never one read from a report
    Where where;         // RemoveRun
    std::string value;   // RemoveRun: the value's name
    bool admin = false;  // needs Windows' administrator prompt (HKLM)
    Text label;          // the button
    Text confirm;        // RemoveRun: what the person confirms
};

/** The finding's "Where: " evidence parsed; ok only for the Run and RunOnce keys of HKCU or HKLM. */
Where parseWhere(const std::string& where);

/** What Horus can offer for a finding (Kind::None when nothing). */
Action forFinding(const Finding& f);

/** True only for the settings addresses Horus itself uses (the app opens nothing else). */
bool knownUri(const std::string& uri);

}  // namespace horus::fix
