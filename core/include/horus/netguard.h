// Home Wi-Fi & Network Protection v2: ARP Spoofing / MITM detector, Mesh-Aware Evil Twin & downgrade scoring,
// Rogue DHCP & DNS hijack audit, Zero-Panic device classifier, and Egyptian router hardening guides. No Windows calls.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/home.h"

#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace horus::netguard {

struct ArpEntry {
    std::string ip;
    std::string mac;
    bool gateway = false;
    bool reachableOrStale = true;
};

struct ArpWatchState {
    std::string lastSsid;
    std::string lastGatewayIp;
    std::string lastGatewayMac;
    std::vector<uint64_t> flipTimestamps;   // epoch seconds within 60s window
    std::string lastBssid;                  // the Wi-Fi access point, to know a walk to a repeater from an attack
    uint64_t roamedAt = 0;                  // when it last changed
    std::string takenBy;                    // the router's address moved to this MAC while another device was holding it
};

struct WifiPin {
    std::string ssid;
    std::string bssid;
    std::string gatewayMac;
    std::string auth;
};

struct WifiCurrent {
    std::string ssid;
    std::string bssid;
    std::string gatewayMac;
    std::string auth;
    std::vector<std::string> nearbySameSsidBssids;   // other BSSIDs broadcasting same SSID in current scan
};

struct EvilTwinResult {
    int score = 0;                 // 0..100+
    bool dualBandRoam = false;     // true when suppressed as natural dual-band / mesh roam
    std::vector<Finding> findings; // Crit if score >= 45, Med if score >= 30
};

struct DhcpDnsSnapshot {
    std::string gatewayIp;
    std::string dhcpServerIp;
    std::vector<std::string> dnsServers;
    std::set<std::string> trustedDhcpIps;
};

enum class DeviceClass { Gateway, Trusted, CameraIoT, RandomMacPhone, Unknown };

struct RouterGuide {
    std::string brandId;   // "zte", "huawei", "tplink", "generic"
    Text modelLabel;
    Text steps;
};

/** True if the MAC has the IEEE 802 locally-administered bit set (octet0 & 0x02), typical of iPhone/Android Private Wi-Fi. */
bool isRandomMac(const std::string& mac);

/** Encryption strength rank: 0=Open, 1=WEP, 2=WPA-TKIP/WPA-PSK, 3=WPA2, 4=WPA3. */
int authRank(const std::string& auth);

/** Last-octet distance |b5_a - b5_b| when OUI (0..2) and bytes 3..4 match; -1 (infinity) otherwise. */
int radioDelta(const std::string& bssidA, const std::string& bssidB);

/** True if the IPv4 address is a private LAN IP, well-known safe public resolver, or major Egyptian ISP DNS. */
bool isTrustedDns(const std::string& ip);

/**
 * Algorithm 1: ARP spoofing. Critical only when it is seen happening: the router's address moves, on the same access point, to
 * the MAC of one or two other devices, or moves twice in a minute. One or two devices that share the router's MAC from the
 * start are "arp-shared" (medium: usually a repeater or the router's second address). Three or more are a network whose router
 * answers for everyone (cloud and company networks, some repeaters): nothing. [bssid] is the Wi-Fi access point, empty on a cable;
 * a change of MAC within two minutes of a change of access point is a walk to a repeater, not an attack.
 */
std::vector<Finding> checkArpMitm(const std::vector<ArpEntry>& table,
                                  const std::string& ssid,
                                  uint64_t nowSec,
                                  ArpWatchState& state,
                                  const std::string& bssid = {});

/** Algorithm 2: Mesh-aware Evil Twin & encryption downgrade scoring (suppresses dual-band/mesh roams with delta <= 16). */
EvilTwinResult checkEvilTwin(const WifiPin& baseline, const WifiCurrent& current);

/** Algorithm 3: Detects Rogue DHCP servers and untrusted external DNS servers (DNS hijack). */
std::vector<Finding> checkDhcpAndDns(const DhcpDnsSnapshot& snap);

/** Algorithm 4: Zero-Panic home device classifier (distinguishes random-MAC phones from truly unknown devices). */
DeviceClass classifyDevice(const horus::home::Device& dev,
                           const std::string& vendorName,
                           const std::set<std::string>& trustedMacs);

/** Algorithm 5: Returns auto-detected Egyptian router hardening & MAC-blocking guide (WE ZTE, Huawei, TP-Link, Generic). */
RouterGuide routerGuideForVendor(const std::string& routerVendor, const std::string& routerIp);

}  // namespace horus::netguard
