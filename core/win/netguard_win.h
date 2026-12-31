// Windows collectors & actions for Home Wi-Fi & Network Protection v2:
// GetIpNetTable2 ARP table, Native Wi-Fi BSSID + scan list, GetAdaptersAddresses DHCP/DNS,
// 1-click UPnP DeletePortMapping, and reversible PC Stealth / LAN Isolation Firewall rules.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/netguard.h"

#include <string>
#include <vector>

namespace horus::win::netguard {

/** Collects active IPv4 ARP table entries (Reachable/Stale/Permanent) with default gateway flags. */
std::vector<horus::netguard::ArpEntry> collectArpTable();

/** Collects connected Wi-Fi SSID, BSSID, auth algorithm, and nearby same-SSID BSSIDs via Native Wi-Fi API. */
horus::netguard::WifiCurrent collectWifiCurrent(const std::string& gatewayMac);

/** Collects default gateway IP, DHCPv4 server IP, and configured DNS servers from active IPv4 adapters. */
horus::netguard::DhcpDnsSnapshot collectDhcpDns();

/** Collects active UPnP IGD static port mappings from the home router (bounded 15s timeout). */
std::vector<horus::home::PortMapping> collectUpnpMappings(bool* routerAnswered = nullptr);

/** Deletes a UPnP IGD static port mapping on the home router (standard UPnP DeletePortMapping). */
bool deleteUpnpPortMapping(const std::string& protocol, int externalPort, std::string* errOut = nullptr);

/** True if Horus Shield PC Stealth / LAN Isolation inbound firewall rules are currently active. */
bool isStealthModeEnabled();

/** Enables or disables reversible PC Stealth / LAN Isolation inbound firewall rules (keeps internet working). */
bool setStealthMode(bool enable, std::string* errOut = nullptr);

}  // namespace horus::win::netguard
