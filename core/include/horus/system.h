// Accounts and the hidden places a program can make itself start (v0.7 extra-admins, winlogon-ifeo, wmi-persistence, plus
// SilentProcessExit, the user's own Winlogon key, the Guest account and accounts allowed an empty password). No Windows calls here.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/core.h"

#include <string>
#include <utility>
#include <vector>

namespace horus::sys {

struct Account {
    std::string name, sid;
    bool enabled = true, admin = false, passwordNotRequired = false;
};

/**
 * Other administrators besides the person scanning and the built-in Administrator (RID 500) or domain groups: medium.
 * The Guest account (RID 501) enabled: medium. An enabled account allowed an empty password: medium (high if an admin).
 */
std::vector<Finding> checkAccounts(const std::vector<Account>& accounts, const std::string& currentSid);

struct Hijacks {
    std::string winlogonShell, winlogonUserinit;   // HKLM
    std::string userShell;                          // HKCU Winlogon Shell (should not exist)
    std::string appInitDlls;                        // HKLM (64- and 32-bit joined); counts only with LoadAppInit_DLLs = 1
    bool loadAppInit = false;
    std::vector<std::pair<std::string, std::string>> ifeoDebuggers;   // image -> Debugger
    std::vector<std::pair<std::string, std::string>> silentExit;      // image -> MonitorProcess (SilentProcessExit)
};

/** Any change in these places: high, indicator (T1547.004, T1546.012, T1546.010). */
std::vector<Finding> checkHijacks(const Hijacks& h);

struct WmiConsumer { std::string cls, name, command; };

/** WMI event consumers that run commands or scripts, other than Windows' own "SCM Event Log Consumer": high, indicator. */
std::vector<Finding> checkWmi(const std::vector<WmiConsumer>& consumers);

}  // namespace horus::sys
