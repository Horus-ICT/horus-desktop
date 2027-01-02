// Fixes with consent on Windows: remove a program from a Run key after the person confirmed it, journal first, restore point
// when running as administrator; undo puts the value back exactly as it was. Nothing here runs on its own.
#pragma once
#include "horus/fix.h"
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace horus::win {

struct FixResult {
    bool ok = false;
    std::string id;            // the journal entry, for undo
    bool restorePoint = false; // a System Restore point was made first (administrator only, and when System Restore is on)
    std::string why;           // why it did not happen
};

/** Removes [value] from the Run key [where] (validated again here). Journal first: if the journal cannot be written, nothing changes. */
FixResult removeRun(const horus::fix::Where& where, const std::wstring& value);
/** Puts back what entry [id] removed or changed, exactly as it was; the entry is then marked undone. A hardening setting that
 *  something else changed since is left alone. */
FixResult undo(const std::string& id);
/** The journal as JSON text (an array; empty array if none). */
std::string journalJson();
/** Adds or removes Windows Firewall block rules for [exePath] (refuses critical Windows binaries). Requires administrator rights. */
FixResult blockAppFirewall(const std::wstring& exePath, bool block);
/** One of horus::dns's choices ("family", "security", "adblock", "adblock-family") for the active IPv4 adapters: what each had is
 *  remembered first (HKLM\SOFTWARE\HorusShield\DnsBefore). "restore" puts that back, and leaves alone an adapter the person has
 *  changed since; "dhcp" is Windows' automatic. Requires administrator rights. */
FixResult setSafeDns(const std::string& preset);
/** Changes one hardening setting from horus::fix::hardenings(): what it was goes to the journal first, a restore point is made,
 *  and the change is read back. Requires administrator rights. */
FixResult applyHardening(const std::string& action);
/** One hardening setting as it is now: whether the value is there, and the number. Nothing when it cannot be read here. */
struct SettingNow { bool has = false; uint32_t value = 0; };
std::optional<SettingNow> hardeningNow(const std::string& action);
/** Sets it without the journal, for Lockdown, which keeps its own. True when it reads back that way. */
bool hardeningSet(const std::string& action, const SettingNow& to);
/** True when every adapter whose DNS Horus changed has one of Horus's filters now (and there is one). */
bool dnsFiltered();
/** Read-only audit of 10 Windows 10/11 zero-day attack-surface mitigations and OS build/EOL state (returns JSON). */
std::string winPostureJson();
/** Safely suspends (freeze=true) or resumes (freeze=false) a non-system process PID via NtSuspendProcess/NtResumeProcess. */
FixResult suspendProcess(uint32_t pid, bool freeze);
/** Live behavioral process lineage audit + local-only baseline learning (saves behavior.json, returns JSON). */
std::string behaviorAuditJson();

}  // namespace horus::win
