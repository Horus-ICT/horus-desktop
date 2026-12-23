// Devices on the home network and ports the router opens to the internet (v0.7 iot-cameras and upnp-forwards). No Windows calls.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/intel.h"

#include <string>
#include <vector>

namespace horus::home {

struct Device { std::string ip, mac; bool gateway = false; };
struct PortMapping { std::string protocol, externalPort, internalClient, internalPort, description; bool enabled = true; };
struct RouterInfo {
    std::string ip, mac, vendor;
    std::vector<int> openPorts;          // probed on the private gateway IP only (22, 23, 80, 443, 7547)
    std::vector<std::string> dns;        // active adapter DNS servers
    std::string wifiName, wifiAuth;      // connected Wi-Fi SSID & auth algorithm (if on Wi-Fi)
};

/** Normalizes a MAC address to uppercase colon-separated "AA:BB:CC:DD:EE:FF" (empty if fewer than 12 hex digits). */
std::string normalizeMac(const std::string& mac);

/** The maker of a MAC address from the pack's OUI list; a locally administered (random) MAC says so; empty when unknown. */
std::string vendor(const std::string& mac, const horus::intel::Pack& pack);

/** True if the vendor string matches common home camera / DVR / smart plug makers. */
bool isCameraVendor(const std::string& vendorName);

/** Cameras, recorders and smart plugs by maker (Hikvision, Dahua, Uniview, EZVIZ, Imou, Tuya, Reolink, Wyze, Xiongmai, TVT, Jovision): low. */
std::vector<Finding> checkDevices(const std::vector<Device>& devices, const horus::intel::Pack& pack);

/** Ports the router forwards from the internet: medium, high when one is remote desktop, file sharing, a database or a camera port. */
std::vector<Finding> checkPortMappings(const std::vector<PortMapping>& maps);

/** Audits the home router's exposed management ports (Telnet 23, TR-069 7547, SSH 22) and current Wi-Fi encryption. */
std::vector<Finding> auditRouter(const RouterInfo& r);

}  // namespace horus::home
