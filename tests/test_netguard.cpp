// Unit tests for horus::netguard (ARP Spoofing/MITM, Mesh-Aware Evil Twin, Rogue DHCP/DNS, Device Classifier, Router Guides).
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/netguard.h"

#undef NDEBUG   // the checks must run in Release builds too (CI builds Release)
#include <cassert>
#include <iostream>

int main() {
    using namespace horus::netguard;

    // 1. Random MAC bit (IEEE 802 locally-administered bit 0x02)
    assert(isRandomMac("DA:A1:19:11:22:33") == true);   // 0xDA & 0x02 == 0x02
    assert(isRandomMac("02:11:22:33:44:55") == true);   // 0x02 & 0x02 == 0x02
    assert(isRandomMac("00:1A:2B:3C:4D:5E") == false);  // 0x00 & 0x02 == 0
    assert(isRandomMac("B4:2E:99:10:20:30") == false);  // 0xB4 & 0x02 == 0

    // 2. Auth rank & radioDelta
    assert(authRank("Open") == 0);
    assert(authRank("WEP") == 1);
    assert(authRank("WPA-PSK") == 2);
    assert(authRank("WPA2-Personal") == 3);
    assert(authRank("WPA3-SAE") == 4);
    assert(radioDelta("AA:BB:CC:DD:EE:10", "AA:BB:CC:DD:EE:14") == 4);
    assert(radioDelta("AA:BB:CC:DD:EE:10", "AA:BB:CC:DD:EF:10") == -1);
    assert(radioDelta("AA:BB:CC:DD:EE:10", "11:22:33:DD:EE:10") == -1);

    // 3. Algorithm 1: ARP Spoofing / MITM — clean network
    {
        ArpWatchState st;
        std::vector<ArpEntry> clean = {
            {"192.168.1.1", "AA:BB:CC:11:22:33", true, true},
            {"192.168.1.10", "00:11:22:33:44:55", false, true}
        };
        assert(checkArpMitm(clean, "HomeWiFi", 1000, st).empty());
        assert(checkArpMitm(clean, "HomeWiFi", 1005, st).empty());
    }

    // 4. Spoofing seen happening: the router's address moves to the MAC of another device. Critical, and it stays while it lasts
    {
        ArpWatchState st;
        const std::vector<ArpEntry> before = {{"192.168.1.1", "AA:BB:CC:11:22:33", true, true}, {"192.168.1.55", "00:11:22:33:44:55", false, true}};
        const std::vector<ArpEntry> spoofed = {{"192.168.1.1", "00:11:22:33:44:55", true, true}, {"192.168.1.55", "00:11:22:33:44:55", false, true}};
        assert(checkArpMitm(before, "HomeWiFi", 1000, st, "10:00:00:00:00:01").empty());
        auto f = checkArpMitm(spoofed, "HomeWiFi", 1005, st, "10:00:00:00:00:01");
        assert(f.size() == 1 && f[0].key == "arp-mitm" && f[0].sev == horus::Sev::Crit && f[0].evidence.size() == 2);
        assert(f[0].todo.eg.find("التخفي") == std::string::npos);   // stealth mode does not stop this attack: do not promise it
        f = checkArpMitm(spoofed, "HomeWiFi", 1100, st, "10:00:00:00:00:01");
        assert(f.size() == 1 && f[0].key == "arp-mitm");
        assert(checkArpMitm(before, "HomeWiFi", 1300, st, "10:00:00:00:00:01").front().key == "arp-gw-flip");   // it went back
        assert(checkArpMitm(before, "HomeWiFi", 1305, st, "10:00:00:00:00:01").empty());
    }

    // 4b. Sharing from the start is a question, not an attack; a router that answers for everyone is nothing (1.4.1 cried wolf)
    {
        ArpWatchState st;
        std::vector<ArpEntry> t = {{"192.168.1.1", "AA:BB:CC:11:22:33", true, true}, {"192.168.1.55", "AA:BB:CC:11:22:33", false, true}};
        auto f = checkArpMitm(t, "HomeWiFi", 1000, st);
        assert(f.size() == 1 && f[0].key == "arp-shared" && f[0].sev == horus::Sev::Med && f[0].evidence.size() == 1);
        for (int i = 2; i < 250; ++i) t.push_back({"10.1.0." + std::to_string(i), "AA:BB:CC:11:22:33", false, true});
        assert(checkArpMitm(t, "HomeWiFi", 1005, st).empty());
        ArpWatchState fresh;
        assert(checkArpMitm(t, "", 1000, fresh).empty() && checkArpMitm(t, "", 1005, fresh).empty());
    }

    // 4c. Walking to a repeater: the access point changes, and the router then answers with the repeater's MAC. Not an attack
    {
        ArpWatchState st;
        const std::vector<ArpEntry> router = {{"192.168.1.1", "AA:BB:CC:11:22:33", true, true}, {"192.168.1.2", "CC:2D:21:00:00:09", false, true}};
        const std::vector<ArpEntry> repeater = {{"192.168.1.1", "CC:2D:21:00:00:09", true, true}, {"192.168.1.2", "CC:2D:21:00:00:09", false, true}};
        assert(checkArpMitm(router, "HomeWiFi", 1000, st, "10:00:00:00:00:01").empty());
        assert(checkArpMitm(router, "HomeWiFi", 1005, st, "20:00:00:00:00:02").empty());
        for (const auto& f : checkArpMitm(repeater, "HomeWiFi", 1030, st, "20:00:00:00:00:02")) assert(f.sev != horus::Sev::Crit);
        for (const auto& f : checkArpMitm(repeater, "HomeWiFi", 1400, st, "20:00:00:00:00:02")) assert(f.key == "arp-shared");
    }

    // 5. Algorithm 1: ARP Spoofing — gateway MAC churn >= 2 within 60s
    {
        ArpWatchState st;
        assert(checkArpMitm({{"192.168.1.1", "AA:BB:CC:00:00:01", true, true}}, "HomeWiFi", 100, st).empty());
        const auto f1 = checkArpMitm({{"192.168.1.1", "DE:AD:BE:EF:00:01", true, true}}, "HomeWiFi", 110, st);
        assert(f1.size() == 1 && f1[0].key == "arp-gw-flip" && f1[0].sev == horus::Sev::Med);
        const auto f2 = checkArpMitm({{"192.168.1.1", "AA:BB:CC:00:00:01", true, true}}, "HomeWiFi", 120, st);
        assert(f2.size() == 1 && f2[0].key == "arp-mitm" && f2[0].sev == horus::Sev::Crit);
    }

    // 6. Algorithm 2: Mesh-Aware Evil Twin — Dual-Band 2.4GHz <-> 5GHz roam = ZERO false alarms!
    {
        WifiPin base{"WE_Home", "CC:2D:21:44:55:10", "CC:2D:21:44:55:01", "WPA2-Personal"};
        WifiCurrent roam{"WE_Home", "CC:2D:21:44:55:14", "CC:2D:21:44:55:01", "WPA2-Personal", {}};
        const auto r = checkEvilTwin(base, roam);
        assert(r.score == 0 && r.dualBandRoam == true && r.findings.empty());
    }

    // 7. Algorithm 2: Evil Twin — encryption downgrade + different OUI = Crit
    {
        WifiPin base{"WE_Home", "CC:2D:21:44:55:10", "CC:2D:21:44:55:01", "WPA2-Personal"};
        WifiCurrent evil{"WE_Home", "12:34:56:78:9A:BC", "12:34:56:78:9A:01", "Open", {}};
        const auto r = checkEvilTwin(base, evil);
        assert(r.score == 140 && r.dualBandRoam == false && r.findings.size() == 1 && r.findings[0].sev == horus::Sev::Crit);
    }

    // 8. Algorithm 3: Rogue DHCP & DNS Hijack
    {
        DhcpDnsSnapshot ok{"192.168.1.1", "192.168.1.1", {"192.168.1.1", "94.140.14.14", "163.121.128.134"}, {}};
        assert(checkDhcpAndDns(ok).empty());

        DhcpDnsSnapshot bad{"192.168.1.1", "192.168.1.99", {"185.99.88.77"}, {}};
        const auto f = checkDhcpAndDns(bad);
        assert(f.size() == 2);
        assert(f[0].key == "rogue-dhcp" && f[1].key == "dns-hijack");
        assert(f[0].sev == horus::Sev::Med && f[1].sev == horus::Sev::Med);   // possible, not certain: no red alarm
    }

    // 9. Algorithm 4: Zero-Panic Device Classifier
    {
        std::set<std::string> trusted = {"00:11:22:33:44:55"};
        assert(classifyDevice({"192.168.1.1", "AA:BB:CC:11:22:33", true}, "ZTE", trusted) == DeviceClass::Gateway);
        assert(classifyDevice({"192.168.1.5", "00:11:22:33:44:55", false}, "Dell", trusted) == DeviceClass::Trusted);
        assert(classifyDevice({"192.168.1.8", "00:12:12:00:00:01", false}, "Hikvision", trusted) == DeviceClass::CameraIoT);
        assert(classifyDevice({"192.168.1.9", "DA:A1:19:00:00:01", false}, "Random MAC (usually a phone)", trusted) == DeviceClass::RandomMacPhone);
        assert(classifyDevice({"192.168.1.12", "B4:2E:99:10:20:30", false}, "Realtek", trusted) == DeviceClass::Unknown);
    }

    // 10. Algorithm 5: Egyptian Router Guides
    {
        assert(routerGuideForVendor("ZTE Corporation", "192.168.1.1").brandId == "zte");
        assert(routerGuideForVendor("Huawei Technologies", "192.168.1.1").brandId == "huawei");
        assert(routerGuideForVendor("TP-Link Technologies", "192.168.0.1").brandId == "tplink");
        assert(routerGuideForVendor("UnknownMaker", "192.168.1.1").brandId == "generic");
    }

    std::cout << "test_netguard OK\n";
    return 0;
}
