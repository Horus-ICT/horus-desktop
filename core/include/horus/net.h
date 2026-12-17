// This computer's network settings: v0.7's network-redirect, c2-contact, wifi-weak and root certificates. No Windows calls here.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/intel.h"

#include <optional>
#include <string>
#include <vector>

namespace horus::net {

struct Connection { std::string process, remote; int port = 0; };
struct WifiProfile { std::string name, auth, cipher, mode; };   // as netsh / WlanGetProfile name them
struct RootCert {
    std::string store, subject, issuer, thumbprint, notBefore, notAfter;   // thumbprint: SHA-1, uppercase hex
    std::optional<bool> inProgram;   // listed in Microsoft's Trusted Root Program (authroot CTL); unknown when the list is missing
    bool builtIn = false;            // one of the roots Windows itself ships (Microsoft's own)
};

struct State {
    std::vector<std::string> hosts;  // hosts file lines that are not comments or empty
    bool proxyEnable = false;
    std::string proxyServer, autoConfigUrl;
    std::vector<std::string> dnsServers, dnsCache;
    std::vector<Connection> connections;
    bool wifiAvailable = false;
    std::vector<WifiProfile> wifi;
    std::vector<RootCert> roots;
};

/** hosts entries other than localhost, a proxy switched on, or a PAC script: medium (v0.7). */
std::vector<Finding> checkRedirect(const State& s);
/** DNS cache names (and their parent domains) and established connections against the pack's C2 lists: critical, indicator (v0.7). */
std::vector<Finding> checkC2(const State& s, const horus::intel::Pack& pack);
/** Saved Wi-Fi networks joined automatically that are open, WEP, WPA1 or TKIP: medium (v0.7). */
std::vector<Finding> checkWifi(const State& s);
/**
 * Trusted root certificates that are not in Microsoft's Trusted Root Program, judged by thumbprint against the list Windows
 * keeps (v0.7 judged by name, which a fake "DigiCert" root passes). Self-signed: medium; a non-CA certificate in Root: low;
 * localhost and Egyptian e-signature roots: low. Without the list, v0.7's name rule is used and the finding says so.
 */
std::vector<Finding> checkRoots(const State& s);

}  // namespace horus::net
