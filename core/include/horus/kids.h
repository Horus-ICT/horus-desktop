// Kids mode: on a child's PC, what lets a child around a content filter or into adult corners (v0.7's kids mode).
// Only judged when the person says the PC is a child's (--kids, or the app's switch). Read only.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/intel.h"

#include <string>
#include <vector>

namespace horus::kids {

/** A browser's own encrypted DNS setting (DNS over HTTPS), which goes around the family DNS of the router or Windows. */
struct BrowserDns {
    std::string browser;    // "Chrome", "Edge", "Firefox"
    std::string mode;       // Chromium "secure" / "automatic" / "off"; Firefox TRR "2" / "3" / "5"...
    std::string servers;    // the DoH templates or URI, if set
};

struct State {
    bool childIsAdmin = false;                 // the account being scanned is an administrator
    std::string childAccount;
    std::vector<std::string> dnsServers;       // Windows' DNS servers
    std::vector<horus::intel::InstalledApp> apps;
    std::vector<BrowserDns> browserDns;
};

/** True for the public family DNS services (CleanBrowsing Family/Adult, OpenDNS FamilyShield, Cloudflare for Families, AdGuard Family). */
bool familyDns(const std::string& ip);

/**
 * The child's account is an administrator (can remove any filter): high. VPN, proxy or Tor programs: high. No family
 * DNS on Windows: medium. A browser with its own encrypted DNS that is not a family service: medium.
 */
std::vector<Finding> check(const State& s);

}  // namespace horus::kids
