// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/netguard.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <set>

namespace horus::netguard {

namespace {

bool parseMacBytes(const std::string& mac, std::array<uint8_t, 6>& out) {
    std::string h;
    h.reserve(12);
    for (char c : mac) {
        if (std::isxdigit(static_cast<unsigned char>(c)))
            h += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    if (h.size() < 12) return false;
    for (size_t i = 0; i < 6; ++i) {
        out[i] = static_cast<uint8_t>(std::strtoul(h.substr(i * 2, 2).c_str(), nullptr, 16));
    }
    return true;
}

std::string lowerStr(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool parseIpv4(const std::string& ip, std::array<int, 4>& o) {
    int idx = 0;
    size_t start = 0;
    while (idx < 4) {
        const size_t dot = ip.find('.', start);
        const std::string part = dot == std::string::npos ? ip.substr(start) : ip.substr(start, dot - start);
        if (part.empty() || part.size() > 3) return false;
        for (char c : part) if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        const int v = std::atoi(part.c_str());
        if (v < 0 || v > 255) return false;
        o[idx++] = v;
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    return idx == 4 && ip.find('.', start) == std::string::npos;
}

}  // namespace

bool isRandomMac(const std::string& mac) {
    std::array<uint8_t, 6> b{};
    if (!parseMacBytes(mac, b)) return false;
    return (b[0] & 0x02u) != 0;
}

int authRank(const std::string& auth) {
    const std::string a = lowerStr(auth);
    if (a.empty()) return 3;   // unknown -> don't assume downgrade
    if (a.find("wpa3") != std::string::npos || a.find("sae") != std::string::npos) return 4;
    if (a.find("wpa2") != std::string::npos || a.find("rsna") != std::string::npos || a.find("aes") != std::string::npos) return 3;
    if (a.find("wpa") != std::string::npos || a.find("tkip") != std::string::npos) return 2;
    if (a.find("wep") != std::string::npos || a.find("shared") != std::string::npos) return 1;
    if (a.find("open") != std::string::npos || a.find("none") != std::string::npos) return 0;
    return 3;
}

int radioDelta(const std::string& bssidA, const std::string& bssidB) {
    std::array<uint8_t, 6> a{}, b{};
    if (!parseMacBytes(bssidA, a) || !parseMacBytes(bssidB, b)) return -1;
    for (size_t i = 0; i < 5; ++i) {
        if (a[i] != b[i]) return -1;
    }
    return std::abs(static_cast<int>(a[5]) - static_cast<int>(b[5]));
}

bool isTrustedDns(const std::string& ip) {
    if (ip.empty()) return true;
    // IPv6 loopback / link-local / ULA or well-known IPv6 resolvers
    if (ip.find(':') != std::string::npos) {
        const std::string l = lowerStr(ip);
        if (l == "::1" || l.rfind("fe80:", 0) == 0 || l.rfind("fc", 0) == 0 || l.rfind("fd", 0) == 0) return true;
        if (l.rfind("2606:4700:4700::", 0) == 0 || l.rfind("2620:fe::", 0) == 0 ||
            l.rfind("2001:4860:4860::", 0) == 0 || l.rfind("2a10:50c0::", 0) == 0 ||
            l.rfind("2620:119:", 0) == 0) return true;
        return false;
    }
    std::array<int, 4> o{};
    if (!parseIpv4(ip, o)) return false;
    // Private LAN / loopback / carrier-grade NAT local router DNS
    if (o[0] == 10 || o[0] == 127) return true;
    if (o[0] == 192 && o[1] == 168) return true;
    if (o[0] == 172 && o[1] >= 16 && o[1] <= 31) return true;
    if (o[0] == 100 && o[1] >= 64 && o[1] <= 127) return true;

    static const std::set<std::string> known = {
        // Cloudflare (Standard, Malware, Family)
        "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
        // Quad9
        "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11",
        // AdGuard (Default & Family)
        "94.140.14.14", "94.140.15.15", "94.140.14.15", "94.140.15.16",
        // Google Public DNS
        "8.8.8.8", "8.8.4.4",
        // OpenDNS / Cisco Umbrella
        "208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123",
        // CleanBrowsing
        "185.228.168.9", "185.228.169.9", "185.228.168.168", "185.228.169.168",
        // Major Egyptian ISPs (WE / TE Data, Vodafone EG, Orange EG, Etisalat EG)
        "163.121.128.134", "163.121.128.135", "62.240.110.197", "62.240.110.198",
        "212.103.160.18", "212.103.160.19",
        "213.131.65.20", "213.131.66.246",
        "197.199.253.253", "197.199.253.243"
    };
    return known.count(ip) > 0;
}

std::vector<Finding> checkArpMitm(const std::vector<ArpEntry>& table,
                                  const std::string& ssid,
                                  uint64_t nowSec,
                                  ArpWatchState& state,
                                  const std::string& bssid) {
    std::vector<Finding> out;
    std::string gwIp, gwMac;
    for (const auto& e : table) {
        if (e.gateway && e.reachableOrStale) {
            gwIp = e.ip;
            gwMac = horus::home::normalizeMac(e.mac);
            if (!gwMac.empty()) break;
        }
    }
    if (gwIp.empty() || gwMac.empty()) return out;

    std::vector<std::string> sharing;   // other addresses that answer with the router's MAC
    for (const auto& e : table) {
        if (e.reachableOrStale && e.ip != gwIp && horus::home::normalizeMac(e.mac) == gwMac) sharing.push_back(e.ip);
    }
    const bool answersForMany = sharing.size() >= 3;

    if (state.lastBssid != bssid) {
        if (!state.lastBssid.empty() && !bssid.empty()) state.roamedAt = nowSec;
        state.lastBssid = bssid;
    }
    const bool roaming = state.roamedAt != 0 && nowSec >= state.roamedAt && nowSec - state.roamedAt <= 120;

    const bool sameNet = state.lastSsid == ssid && state.lastGatewayIp == gwIp && !state.lastGatewayMac.empty();
    const std::string prevMac = state.lastGatewayMac;
    bool flipped = false;
    if (!sameNet || roaming) {
        state.flipTimestamps.clear();
        state.takenBy.clear();
    } else if (prevMac != gwMac) {
        flipped = true;
        state.flipTimestamps.push_back(nowSec);
        state.takenBy = (!sharing.empty() && !answersForMany) ? gwMac : std::string();
    }
    state.lastSsid = ssid;
    state.lastGatewayIp = gwIp;
    state.lastGatewayMac = gwMac;
    state.flipTimestamps.erase(
        std::remove_if(state.flipTimestamps.begin(), state.flipTimestamps.end(),
                       [nowSec](uint64_t ts) { return nowSec > ts && (nowSec - ts) > 60; }),
        state.flipTimestamps.end());
    const size_t churnRate = state.flipTimestamps.size();

    std::vector<std::string> sharedEvidence;
    if (!answersForMany)
        for (const auto& ip : sharing) sharedEvidence.push_back("Gateway " + gwIp + " & Host " + ip + " share MAC " + gwMac);

    if (state.takenBy == gwMac || churnRate >= 2) {
        Finding f;
        f.key = "arp-mitm";
        f.sev = Sev::Crit;
        f.title = {"علامات قوية إن جهاز على الشبكة بيتنصّت على اتصالك", "علامات قوية على أن جهازًا في الشبكة يتنصّت على اتصالك",
                   "Strong signs that a device on this network is intercepting your connection"};
        f.why = {"عنوان الراوتر اتنقل فجأة لجهاز تاني وإنت على نفس الشبكة. ده اللي بيحصل لما حد يعدّي اتصالك من عنده (ARP spoofing).",
                 "انتقل عنوان الراوتر فجأة إلى جهاز آخر وأنت على الشبكة نفسها. وهذا ما يحدث عندما يمرّر أحد اتصالك عبر جهازه (ARP spoofing).",
                 "The router's address suddenly moved to another device while you stayed on the same network. That is what happens when someone passes your connection through theirs (ARP spoofing)."};
        f.todo = {"افصل من الشبكة دي وكمّل على نت الموبايل، وماتكتبش باسوردات ولا بيانات بنك عليها. لو دي شبكة بيتك، غيّر باسورد الواي فاي وشوف الأجهزة المتصلة من صفحة الراوتر.",
                  "افصل من هذه الشبكة وأكمل عبر إنترنت الهاتف، ولا تكتب عليها كلمات مرور أو بيانات بنكية. وإذا كانت شبكة منزلك، فغيّر كلمة مرور الواي فاي وراجع الأجهزة المتصلة من صفحة الراوتر.",
                  "Leave this network and use mobile data, and type no passwords or bank details on it. If it is your home network, change the Wi-Fi password and look at the connected devices on the router's page."};
        f.evidence = sharedEvidence;
        if (flipped) f.evidence.push_back("Gateway " + gwIp + ": " + prevMac + " -> " + gwMac);
        if (churnRate >= 2) f.evidence.push_back("Gateway " + gwIp + " MAC changed " + std::to_string(churnRate) + " times in 60 s");
        f.attack = {"T1557.002"};
        out.push_back(std::move(f));
    } else if (flipped) {
        Finding f;
        f.key = "arp-gw-flip";
        f.sev = Sev::Med;
        f.title = {"عنوان الراوتر (MAC) اتغيّر", "تغيّر عنوان الراوتر (MAC)", "The router's MAC address changed"};
        f.why = {"غالبًا الراوتر اتغيّر أو عمل ريستارت. ولو محدش لمسه، ممكن تكون بداية محاولة تنصّت.",
                 "غالبًا استُبدل الراوتر أو أُعيد تشغيله. وإذا لم يلمسه أحد فقد تكون بداية محاولة تنصّت.",
                 "Usually the router was replaced or restarted. If nobody touched it, it can be the start of an interception attempt."};
        f.todo = {"لو محدش لمس الراوتر، افصل من الشبكة وادخل تاني، ومتفتحش حساب البنك لحد ما تتأكد.",
                  "إذا لم يلمس أحد الراوتر، فافصل من الشبكة ثم اتصل بها مجددًا، ولا تفتح حساب البنك حتى تتأكد.",
                  "If nobody touched the router, leave the network and join again, and don't open your bank until you are sure."};
        f.evidence = {"Gateway " + gwIp + ": " + prevMac + " -> " + gwMac};
        f.attack = {"T1557.002"};
        out.push_back(std::move(f));
    } else if (!sharedEvidence.empty() && !roaming) {
        Finding f;
        f.key = "arp-shared";
        f.sev = Sev::Med;
        f.title = {"فيه جهاز بيرد بنفس عنوان الراوتر", "يوجد جهاز يرد بعنوان الراوتر نفسه", "Another address answers with the router's MAC"};
        f.why = {"ده طبيعي لو عندك مقوّي إشارة، أو راوتر ليه أكتر من عنوان. ولو مش عندك، ممكن يكون حد بيمرّر اتصالك من جهازه.",
                 "هذا طبيعي إذا كان لديك مقوّي إشارة أو راوتر له أكثر من عنوان. وإذا لم يكن لديك، فقد يكون أحد يمرّر اتصالك عبر جهازه.",
                 "That is normal with a Wi-Fi repeater or a router with more than one address. If you have neither, someone may be passing your connection through their device."};
        f.todo = {"لو معندكش مقوّي إشارة، افتح صفحة الراوتر وشوف الجهاز صاحب العنوان ده.", "إذا لم يكن لديك مقوّي إشارة، فافتح صفحة الراوتر وابحث عن الجهاز صاحب هذا العنوان.",
                  "If you have no repeater, open the router's page and see which device has this address."};
        f.evidence = sharedEvidence;
        f.attack = {"T1557.002"};
        out.push_back(std::move(f));
    }
    return out;
}

EvilTwinResult checkEvilTwin(const WifiPin& baseline, const WifiCurrent& current) {
    EvilTwinResult res;
    if (baseline.ssid.empty() || current.ssid.empty() || baseline.ssid != current.ssid) return res;

    const std::string baseBssid = horus::home::normalizeMac(baseline.bssid);
    const std::string curBssid = horus::home::normalizeMac(current.bssid);
    const std::string baseGw = horus::home::normalizeMac(baseline.gatewayMac);
    const std::string curGw = horus::home::normalizeMac(current.gatewayMac);

    const int rank0 = authRank(baseline.auth);
    const int rankT = authRank(current.auth);
    const bool downgrade = rankT < rank0;

    const bool ouiDiff = (!baseBssid.empty() && !curBssid.empty() && baseBssid.substr(0, 8) != curBssid.substr(0, 8));
    const bool gwDiff = (!baseGw.empty() && !curGw.empty() && baseGw != curGw);

    bool twinDiffOuiInScan = false;
    std::string twinEvidence;
    for (const auto& nb : current.nearbySameSsidBssids) {
        const std::string norm = horus::home::normalizeMac(nb);
        if (norm.empty() || norm == curBssid || norm == baseBssid) continue;
        if (!baseBssid.empty() && norm.substr(0, 8) != baseBssid.substr(0, 8)) {
            twinDiffOuiInScan = true;
            twinEvidence = norm;
            break;
        }
    }

    // Dual-band / Mesh roam suppression: delta <= 16, same/stronger encryption, same gateway MAC, no foreign twin in scan
    const int delta = radioDelta(baseBssid, curBssid);
    if (!downgrade && !ouiDiff && !gwDiff && !twinDiffOuiInScan && delta >= 0 && delta <= 16) {
        res.score = 0;
        res.dualBandRoam = (delta > 0);
        return res;
    }

    int score = 0;
    std::vector<std::string> ev;
    if (downgrade) {
        score += 55;
        ev.push_back("Encryption downgraded: " + baseline.auth + " -> " + current.auth);
    }
    if (ouiDiff) {
        score += 45;
        ev.push_back("BSSID manufacturer changed: " + baseBssid + " -> " + curBssid);
    }
    if (gwDiff) {
        score += 40;
        ev.push_back("Gateway MAC changed: " + baseGw + " -> " + curGw);
    }
    if (twinDiffOuiInScan) {
        score += 30;
        ev.push_back("Foreign AP broadcasting same SSID \"" + current.ssid + "\": " + twinEvidence);
    }
    res.score = score;

    if (score >= 45) {
        Finding f;
        f.key = "wifi-evil-twin";
        f.sev = Sev::Crit;
        f.title = {"تحذير حرج: شبكة واي فاي مزيفة (Evil Twin) أو خفض تشفير!",
                   "تحذير حرج: شبكة واي فاي مزيفة (Evil Twin) أو خفض تشفير!",
                   "Critical: Possible Evil Twin Wi-Fi or encryption downgrade!"};
        f.why = {"الشبكة اللي أنت متصل بيها ليها نفس اسم واي فاي البيت لكن بهاردوير مختلف أو تشفير أضعف من المعتاد — ده أسلوب معروف لسرقة باسورد الواي فاي والتنصّت.",
                 "الشبكة المتصل بها تحمل اسم واي فاي المنزل نفسه لكن بعتاد مختلف أو تشفير أضعف من المعتاد — وهو أسلوب معروف لسرقة كلمة المرور والتنصّت.",
                 "This network shares your home Wi-Fi name but has a different hardware vendor, gateway MAC, or weaker encryption — a classic Evil Twin attack."};
        f.todo = {"افصل الواي فاي فوراً، وتأكد إنك متصل براوترك الحقيقي، وفعّل «عزل اللابتوب» لو مضطر تفضل متصل.",
                  "افصل الواي فاي فورًا، وتأكد من اتصالك بالراوتر الحقيقي، وفعّل «عزل الحاسوب» إن اضطررت للبقاء متصلًا.",
                  "Disconnect from this Wi-Fi immediately, verify your real router, and keep PC Stealth Mode enabled."};
        f.evidence = ev;
        f.attack = {"T1557"};
        res.findings.push_back(std::move(f));
    } else if (score >= 30) {
        Finding f;
        f.key = "wifi-twin-nearby";
        f.sev = Sev::Med;
        f.title = {"رصد شبكة قريبة بنفس اسم واي فاي البيت من جهاز مختلف",
                   "رصد شبكة قريبة باسم واي فاي المنزل نفسه من جهاز مختلف",
                   "Nearby access point shares your Wi-Fi name from a different vendor"};
        f.why = {"فيه نقطة وصول قريبة بتبث نفس اسم شبكتك بنوع هاردوير مختلف. لو مش مقوّي إشارة (Repeater) من عندك، ممكن تكون محاولة Evil Twin.",
                 "توجد نقطة وصول قريبة تبث اسم شبكتك نفسه بعتاد مختلف. إذا لم تكن مكرر إشارة (Repeater) خاصًا بك فقد تكون محاولة Evil Twin.",
                 "A nearby access point is broadcasting your SSID with a different vendor OUI. If it is not your own repeater, treat it with caution."};
        f.todo = {"تأكد إن مفيش مقوّي إشارة جديد في البيت، وخلي شبكتك على WPA2-AES أو WPA3.",
                  "تأكد من عدم وجود مكرر إشارة جديد في المنزل، وحافظ على تشفير WPA2-AES أو WPA3.",
                  "Confirm whether you own a Wi-Fi repeater with this SSID, and keep WPA2-AES or WPA3 enforced."};
        f.evidence = ev;
        f.attack = {"T1557"};
        res.findings.push_back(std::move(f));
    }
    return res;
}

std::vector<Finding> checkDhcpAndDns(const DhcpDnsSnapshot& snap) {
    std::vector<Finding> out;
    if (!snap.dhcpServerIp.empty() && !snap.gatewayIp.empty() &&
        snap.dhcpServerIp != snap.gatewayIp && snap.trustedDhcpIps.count(snap.dhcpServerIp) == 0) {
        Finding f;
        f.key = "rogue-dhcp";
        f.sev = Sev::Med;
        f.title = {"اللي بيوزّع العناوين على الشبكة مش الراوتر",
                   "الجهاز الذي يوزّع العناوين على الشبكة ليس الراوتر",
                   "Something other than the router hands out addresses on this network"};
        f.why = {"العنوان اللي بيوزّع الـ IP على الشبكة (" + snap.dhcpServerIp + ") مش هو الراوتر (" + snap.gatewayIp + "). ده طبيعي مع مقوّي إشارة أو شبكة شركة، وفي مرات قليلة بيكون حد بيحوّل الاتصالات عنده.",
                 "الجهاز الذي يوزّع عناوين IP (" + snap.dhcpServerIp + ") يختلف عن الراوتر (" + snap.gatewayIp + "). وهذا طبيعي مع مقوّي إشارة أو شبكة شركة، ونادرًا ما يكون أحد يحوّل الاتصالات إليه.",
                 "The device assigning IP addresses (" + snap.dhcpServerIp + ") is not your router (" + snap.gatewayIp + "). That is normal with a repeater or on a company network; rarely, someone is redirecting traffic."};
        f.todo = {"لو معندكش سيرفر DHCP مخصص في البيت (زي Pi-hole)، افحص الأجهزة المتصلة وافصل الجهاز الغريب من الراوتر.",
                  "إذا لم يكن لديك خادم DHCP مخصص (مثل Pi-hole)، فافحص الأجهزة المتصلة واحظر الجهاز الغريب من الراوتر.",
                  "Unless you intentionally run a separate DHCP server (like Pi-hole), inspect connected devices and disconnect the rogue host."};
        f.evidence = {"Gateway: " + snap.gatewayIp, "DHCP Server: " + snap.dhcpServerIp};
        f.attack = {"T1557"};
        out.push_back(std::move(f));
    }

    std::vector<std::string> badDns;
    for (const auto& d : snap.dnsServers) {
        if (!d.empty() && !isTrustedDns(d)) badDns.push_back(d);
    }
    if (!badDns.empty()) {
        Finding f;
        f.key = "dns-hijack";
        f.sev = Sev::Med;
        f.title = {"الجهاز بيستخدم DNS مش من اللي Horus يعرفهم",
                   "يستخدم الجهاز خادم DNS لا يعرفه Horus",
                   "This PC uses a DNS server Horus does not know"};
        f.why = {"ممكن يكون تبع شركة النت أو شغلك، وده عادي. ولو حد غيره من غير ما تعرف، يقدر يحوّلك لمواقع مزيفة.",
                 "قد يكون تابعًا لمزوّد الإنترنت أو لجهة عملك، وهذا عادي. وإذا غيّره أحد دون علمك فيمكنه توجيهك إلى مواقع مزيفة.",
                 "It may belong to your internet provider or your work, which is fine. If someone changed it without you knowing, they can send you to fake sites."};
        f.todo = {"اسأل شركة النت على العنوان ده. ولو مش بتاعهم، اختار DNS الحماية من نفس الصفحة.",
                  "اسأل مزوّد الإنترنت عن هذا العنوان. وإذا لم يكن تابعًا له، فاختر DNS الحماية من الصفحة نفسها.",
                  "Ask your internet provider about this address. If it is not theirs, choose the security DNS on this page."};
        f.evidence = badDns;
        f.attack = {"T1584.002"};
        out.push_back(std::move(f));
    }
    return out;
}

DeviceClass classifyDevice(const horus::home::Device& dev,
                           const std::string& vendorName,
                           const std::set<std::string>& trustedMacs) {
    if (dev.gateway) return DeviceClass::Gateway;
    const std::string norm = horus::home::normalizeMac(dev.mac);
    if (!norm.empty() && (trustedMacs.count(norm) > 0 || trustedMacs.count(dev.mac) > 0))
        return DeviceClass::Trusted;
    if (horus::home::isCameraVendor(vendorName))
        return DeviceClass::CameraIoT;
    if (isRandomMac(dev.mac))
        return DeviceClass::RandomMacPhone;
    return DeviceClass::Unknown;
}

RouterGuide routerGuideForVendor(const std::string& routerVendor, const std::string& routerIp) {
    const std::string v = lowerStr(routerVendor);
    const std::string ip = routerIp.empty() ? "192.168.1.1" : routerIp;

    if (v.find("zte") != std::string::npos) {
        return {
            "zte",
            {"راوتر WE / ZTE (H168N / H188A / F660)", "راوتر WE / ZTE (H168N / H188A / F660)", "WE / ZTE Router (H168N / H188A / F660)"},
            {"1) افتح http://" + ip + " وسجّل دخولك ببيانات ضهر الراوتر.\n"
             "2) لحظر جهاز غريب: Local Network ← WLAN ← Access Control ← ضيف الـ MAC واعمله Block (Blacklist).\n"
             "3) لتأمين الواي فاي: Local Network ← WLAN ← WLAN Basic ← اختار WPA2-PSK-AES واقفل WPS.\n"
             "4) لإغلاق الإدارة عن بُعد: Management & Diagnosis ← TR-069 / Remote Access ← اقفلها وغيّر باسورد الأدمن.",
             "1) افتح http://" + ip + " وسجّل الدخول ببيانات ظهر الراوتر.\n"
             "2) لحظر جهاز غريب: Local Network ← WLAN ← Access Control ← أضف عنوان MAC واختر Block.\n"
             "3) لتأمين الواي فاي: Local Network ← WLAN ← WLAN Basic ← اختر WPA2-PSK-AES وأوقف WPS.\n"
             "4) لإغلاق الإدارة عن بُعد: Management & Diagnosis ← أوقف Remote Access وغيّر كلمة مرور المسؤول.",
             "1) Open http://" + ip + " and sign in with the admin credentials on the router sticker.\n"
             "2) Block an unknown device: Local Network -> WLAN -> Access Control -> Add MAC (Blacklist/Block).\n"
             "3) Harden Wi-Fi: Local Network -> WLAN -> WLAN Basic -> Set WPA2-PSK-AES and disable WPS.\n"
             "4) Close remote access: Management & Diagnosis -> Disable Remote Management / Telnet and change admin password."}
        };
    }
    if (v.find("huawei") != std::string::npos) {
        return {
            "huawei",
            {"راوتر Huawei (HG630 / HG633 / DG8045)", "راوتر Huawei (HG630 / HG633 / DG8045)", "Huawei Router (HG630 / HG633 / DG8045)"},
            {"1) افتح http://" + ip + " وسجّل دخولك.\n"
             "2) لحظر جهاز غريب: Home Network ← WLAN Access ← WLAN Filtering ← اختار Blacklist وضيف الـ MAC.\n"
             "3) لتأمين الواي فاي: Home Network ← WLAN Settings ← اختار WPA2-PSK (AES) واقفل WPS.\n"
             "4) لإغلاق الثغرات: Maintain ← Device / Remote Access ← اقفل Telnet وRemote Management وغيّر باسورد الأدمن.",
             "1) افتح http://" + ip + " وسجّل الدخول.\n"
             "2) لحظر جهاز غريب: Home Network ← WLAN Access ← WLAN Filtering ← اختر Blacklist وأضف عنوان MAC.\n"
             "3) لتأمين الواي فاي: Home Network ← WLAN Settings ← اختر WPA2-PSK (AES) وأوقف WPS.\n"
             "4) لإغلاق الثغرات: Maintain ← أوقف Telnet والإدارة عن بُعد وغيّر كلمة مرور المسؤول.",
             "1) Open http://" + ip + " and sign in.\n"
             "2) Block an unknown device: Home Network -> WLAN Access -> WLAN Filtering -> Blacklist -> Add MAC.\n"
             "3) Harden Wi-Fi: Home Network -> WLAN Settings -> Use WPA2-PSK (AES) and turn WPS off.\n"
             "4) Close management ports: Maintain -> Disable Telnet & Remote Access and change the admin password."}
        };
    }
    if (v.find("tp-link") != std::string::npos || v.find("tplink") != std::string::npos) {
        return {
            "tplink",
            {"راوتر TP-Link (Archer / TD-W8961N)", "راوتر TP-Link (Archer / TD-W8961N)", "TP-Link Router (Archer / TD-W8961N)"},
            {"1) افتح http://" + ip + " وسجّل دخولك.\n"
             "2) لحظر جهاز غريب: Advanced ← Security ← Access Control ← فعّل Blacklist وضيف الـ MAC.\n"
             "3) لتأمين الواي فاي: Wireless ← Wireless Security ← اختار WPA2-PSK (AES) أو WPA3 واقفل WPS.\n"
             "4) لإغلاق الثغرات: Advanced ← NAT Forwarding ← UPnP ← اقفل UPnP لو مش محتاجه، واقفل Remote Management.",
             "1) افتح http://" + ip + " وسجّل الدخول.\n"
             "2) لحظر جهاز غريب: Advanced ← Security ← Access Control ← فعّل Blacklist وأضف عنوان MAC.\n"
             "3) لتأمين الواي فاي: Wireless ← Wireless Security ← اختر WPA2-PSK (AES) أو WPA3 وأوقف WPS.\n"
             "4) لإغلاق الثغرات: Advanced ← NAT Forwarding ← أوقف UPnP غير الضروري وأوقف Remote Management.",
             "1) Open http://" + ip + " and sign in.\n"
             "2) Block an unknown device: Advanced -> Security -> Access Control -> Enable Blacklist -> Add MAC.\n"
             "3) Harden Wi-Fi: Wireless -> Wireless Security -> Select WPA2-PSK (AES) or WPA3 and disable WPS.\n"
             "4) Close exposure: Advanced -> NAT Forwarding -> Disable unused UPnP and turn off Remote Management."}
        };
    }
    return {
        "generic",
        {"دليل تأمين راوتر البيت (" + ip + ")", "دليل تأمين راوتر المنزل (" + ip + ")", "Home Router Hardening Guide (" + ip + ")"},
        {"1) افتح http://" + ip + " وسجّل دخولك ببيانات الأدمن.\n"
         "2) لحظر جهاز غريب: افتح Wireless / Access Control / MAC Filtering ← ضيف الـ MAC في قائمة الحظر (Blacklist).\n"
         "3) لتأمين الواي فاي: اختار WPA2-AES أو WPA3 واقفل WPS.\n"
         "4) اقفل Remote Management وTelnet وUPnP لو مش محتاجهم، وغيّر باسورد الأدمن.",
         "1) افتح http://" + ip + " وسجّل الدخول ببيانات المسؤول.\n"
         "2) لحظر جهاز غريب: افتح Wireless / Access Control / MAC Filtering ← أضف عنوان MAC إلى قائمة الحظر.\n"
         "3) لتأمين الواي فاي: اختر WPA2-AES أو WPA3 وأوقف WPS.\n"
         "4) أوقف الإدارة عن بُعد وTelnet وUPnP غير الضروري، وغيّر كلمة مرور المسؤول.",
         "1) Open http://" + ip + " and sign in as admin.\n"
         "2) Block an unknown device: Wireless / Access Control / MAC Filtering -> Add the MAC to Blacklist.\n"
         "3) Harden Wi-Fi: Enforce WPA2-AES or WPA3 and disable WPS.\n"
         "4) Disable Remote Management, Telnet, and unused UPnP, and change the admin password."}
    };
}

}  // namespace horus::netguard
