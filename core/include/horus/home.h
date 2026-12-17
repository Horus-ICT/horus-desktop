// Devices on the home network and ports the router opens to the internet (v0.7 iot-cameras and upnp-forwards). No Windows calls.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/intel.h"

#include <string>
#include <vector>

namespace horus::home {

struct Device { std::string ip, mac; bool gateway = false; };
struct PortMapping { std::string protocol, externalPort, internalClient, internalPort, description; bool enabled = true; };

/** The maker of a MAC address from the pack's OUI list; a locally administered (random) MAC says so; empty when unknown. */
std::string vendor(const std::string& mac, const horus::intel::Pack& pack);

/** Cameras, recorders and smart plugs by maker (Hikvision, Dahua, Uniview, EZVIZ, Imou, Tuya, Reolink, Wyze, Xiongmai, TVT, Jovision): low. */
std::vector<Finding> checkDevices(const std::vector<Device>& devices, const horus::intel::Pack& pack);

/** Ports the router forwards from the internet: medium, high when one is remote desktop, file sharing, a database or a camera port. */
std::vector<Finding> checkPortMappings(const std::vector<PortMapping>& maps);

}  // namespace horus::home
