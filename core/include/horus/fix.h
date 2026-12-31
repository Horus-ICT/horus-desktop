// Fixes with consent: what Horus can offer for a finding. Nothing here changes the computer. Most fixes only open the right
// Windows setting, so the person makes the change; the changes Horus itself makes, removing a program from a Run key and the
// hardening settings listed here, happen only when the person confirms them, are written to a journal first (so they can be
// undone) and, when Horus runs as administrator, get a restore point (core/win/fix_win.cpp).
#pragma once
#include "horus/core.h"
#include <cstdint>
#include <string>
#include <vector>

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

/** One Windows hardening setting Horus can change after the person confirms it. Each has one value, so it can be put back. */
struct Hardening {
    const char* action;     // the name used by the app and by --harden
    const char* subkey;     // under HKLM, or empty for a Defender preference
    const char* value;      // the registry value, or the Set-MpPreference name
    uint32_t set;           // what Horus sets
    bool mayCreate;         // the key may be created (a policy key); false: only where Windows already has it
    Text effect;            // what may stop working, shown before the person confirms
};
/** The setting for [action], or null. Nothing outside this list is ever changed. */
const Hardening* hardening(const std::string& action);
const std::vector<Hardening>& hardenings();

}  // namespace horus::fix
