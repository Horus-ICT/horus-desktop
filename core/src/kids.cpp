// Kids mode rules. Copyright (c) 2026 Horus ICT. All rights reserved.
#include "horus/kids.h"

#include <algorithm>
#include <regex>

namespace horus::kids {

namespace {
std::string lower(std::string s) {
    for (auto& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return s;
}
const std::vector<std::string> familyIps = {
    "185.228.168.168", "185.228.169.168", "185.228.168.10", "185.228.169.11",   // CleanBrowsing Family, Adult
    "2a0d:2a00:1::", "2a0d:2a00:2::", "2a0d:2a00:1::1", "2a0d:2a00:2::1",
    "208.67.222.123", "208.67.220.123",                                          // OpenDNS FamilyShield
    "1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003",          // Cloudflare for Families
    "94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"};  // AdGuard Family
const std::vector<std::string> familyDoh = {"cleanbrowsing.org/doh/family", "cleanbrowsing.org/doh/adult", "family.cloudflare-dns.com", "family.adguard-dns.com",
                                            "doh.familyshield.opendns.com"};
}  // namespace

bool familyDns(const std::string& ip) { return std::find(familyIps.begin(), familyIps.end(), lower(ip)) != familyIps.end(); }

std::vector<Finding> check(const State& s) {
    std::vector<Finding> out;
    if (s.childIsAdmin) {
        Finding f;
        f.key = "kids-admin";
        f.sev = Sev::High;
        f.title = Text{"حساب الطفل ليه صلاحيات Administrator: ", "حساب الطفل له صلاحيات المسؤول: ", "The child's account is an administrator: "} + s.childAccount;
        f.why = {"بصلاحيات Administrator الطفل يقدر يشيل أي فلتر أو برنامج رقابة، ويسطّب أي حاجة.", "بصلاحيات المسؤول يستطيع الطفل إزالة أي فلتر أو برنامج رقابة، وتثبيت أي شيء.",
                 "As an administrator the child can remove any filter or parental-control program, and install anything."};
        f.todo = {"اعمل للطفل حساب عادي (Standard) من الإعدادات > الحسابات > العائلة، وخلّي حساب الأدمن بباسورد معاك إنت بس.",
                  "أنشئ للطفل حسابًا عاديًا (Standard) من الإعدادات > الحسابات > العائلة، واحتفظ بحساب المسؤول بكلمة مرور تعرفها أنت فقط.",
                  "Give the child a Standard account (Settings > Accounts > Family), and keep the administrator account behind a password only you know."};
        out.push_back(f);
    }
    // VPN, proxy and Tor programs: a way around any filter
    static const std::regex bypass(R"(\btor browser\b|psiphon|ultrasurf|hotspot shield|protonvpn|proton vpn|nordvpn|expressvpn|windscribe|tunnelbear|hola\b|urban vpn|turbo vpn|cyberghost|surfshark|betternet|hide\.me|privadovpn|planet vpn|x-vpn|vpn proxy|thunder vpn|lantern|freegate|outline client|v2ray|clash for windows|clash verge|nekoray|shadowsocks)", std::regex::icase);
    std::vector<std::string> found;
    for (const auto& a : s.apps)
        if (std::regex_search(a.name, bypass)) found.push_back(a.name + (a.version.empty() ? "" : " " + a.version));
    if (!found.empty()) {
        Finding f;
        f.key = "kids-bypass-apps";
        f.sev = Sev::High;
        f.title = Text{"برامج VPN أو بروكسي أو Tor متسطبة على جهاز الطفل (", "برامج VPN أو وكيل أو Tor مثبّتة على جهاز الطفل (", "VPN, proxy or Tor programs on the child's PC ("} +
                  std::to_string(found.size()) + ")";
        f.why = {"البرامج دي بتعدّي من أي فلتر محتوى في الراوتر أو Windows، وTor بيفتح مواقع مش بتظهر في أي فلتر.",
                 "تتجاوز هذه البرامج أي فلتر محتوى في الراوتر أو Windows، ويفتح Tor مواقع لا يظهر أي منها في أي فلتر.",
                 "These programs go around any content filter in the router or in Windows, and Tor opens sites no filter sees."};
        f.todo = {"اتكلم مع الطفل الأول، وبعدين شيلها من الإعدادات > التطبيقات لو مش محتاجها.", "تحدّث مع الطفل أولًا، ثم أزلها من الإعدادات > التطبيقات إن لم يكن هناك داعٍ لها.",
                  "Talk with the child first, then remove them in Settings > Apps if there is no need for them."};
        f.evidence = found;
        out.push_back(f);
    }
    // family DNS on Windows
    const bool family = std::any_of(s.dnsServers.begin(), s.dnsServers.end(), familyDns);
    if (!s.dnsServers.empty() && !family) {
        Finding f;
        f.key = "kids-no-family-dns";
        f.sev = Sev::Med;
        f.title = {"مفيش فلتر محتوى على الـ DNS بتاع الجهاز", "لا يوجد فلتر محتوى في خوادم DNS للجهاز", "No content filter on this PC's DNS"};
        f.why = {"الـ DNS العائلي بيقفل مواقع الكبار والقمار والبرامج الضارة لكل البرامج مرة واحدة، ومن غير ما تسطّب حاجة.",
                 "يحجب نظام DNS العائلي مواقع البالغين والقمار والبرامج الضارة لكل البرامج دفعة واحدة، ودون تثبيت أي شيء.",
                 "A family DNS blocks adult, gambling and malware sites for every program at once, with nothing to install."};
        f.todo = {"حط DNS عائلي، زي CleanBrowsing Family (185.228.168.168 و185.228.169.168)، في الراوتر علشان كل أجهزة البيت، أو من الإعدادات > الشبكة > تعديل DNS.",
                  "اضبط DNS عائليًا، مثل CleanBrowsing Family (185.228.168.168 و185.228.169.168)، في الراوتر ليشمل كل أجهزة المنزل، أو من الإعدادات > الشبكة > تعديل DNS.",
                  "Set a family DNS such as CleanBrowsing Family (185.228.168.168 and 185.228.169.168) in the router for every device at home, or in Settings > Network > DNS."};
        f.evidence = {"DNS: " + [&] { std::string j; for (const auto& d : s.dnsServers) j += (j.empty() ? "" : ", ") + d; return j; }()};
        out.push_back(f);
    }
    // a browser's own encrypted DNS goes around the family DNS
    std::vector<std::string> doh;
    for (const auto& b : s.browserDns) {
        const std::string m = lower(b.mode), sv = lower(b.servers);
        const bool on = m == "secure" || m == "automatic" || m == "2" || m == "3";
        const bool fam = std::any_of(familyDoh.begin(), familyDoh.end(), [&](const std::string& d) { return sv.find(d) != std::string::npos; });
        if (on && !fam) doh.push_back(b.browser + ": " + b.mode + (b.servers.empty() ? "" : " (" + b.servers + ")"));
    }
    if (!doh.empty()) {
        Finding f;
        f.key = "kids-browser-dns";
        f.sev = Sev::Med;
        f.title = {"المتصفح بيستخدم DNS خاص بيه بيعدّي من فلتر البيت", "المتصفح يستخدم DNS خاصًا به يتجاوز فلتر المنزل", "The browser uses its own DNS that goes around the home filter"};
        f.why = {"خاصية «DNS آمن» في المتصفح بتبعت أسماء المواقع لشركة تانية، فالفلتر اللي في الراوتر أو Windows مش بيشوفها.",
                 "ترسل ميزة «DNS الآمن» في المتصفح أسماء المواقع إلى جهة أخرى، فلا يراها الفلتر الموجود في الراوتر أو Windows.",
                 "The browser's \"secure DNS\" sends site names to another company, so the filter in the router or Windows never sees them."};
        f.todo = {"من إعدادات المتصفح > الخصوصية والأمان > استخدام DNS آمن: اختار مزوّد عائلي (CleanBrowsing Family) أو اقفلها.",
                  "من إعدادات المتصفح > الخصوصية والأمان > استخدام DNS آمن: اختر مزوّدًا عائليًا (CleanBrowsing Family) أو أوقفها.",
                  "In the browser's Settings > Privacy and security > Use secure DNS: pick a family provider (CleanBrowsing Family) or turn it off."};
        f.evidence = doh;
        out.push_back(f);
    }
    return out;
}

}  // namespace horus::kids
