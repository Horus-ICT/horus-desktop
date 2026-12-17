// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/intel.h"

#include <nlohmann/json.hpp>
#include <algorithm>
#include <regex>
#include <stdexcept>

namespace horus::intel {

const char* const kModulus =
    "m7EzVTWSees5FaYnwPvpC0eAz0Rebm/zrxKy1IEVxqgYkXE+CYn59P6Oa+cjvRuwVTIgpReazDskMU9eaHIwuhP1LcPVR74LRkMOMyF1zUWKVDaB6aY4vRFfem4cWxYABecMbx5ox6jO"
    "7W/wx25WRwArKJxNfrbUctf18DAwxCbJcHOpuhC6ytAv4cwzq4F7cobkaaLDEcxT2Ot9dkpa1FUSXv31KRO4IdPYTo/zG2J+cOGjaGOS+6EIOGnx4wYtLj8cznil90bqwsrN4bmIB1Yh"
    "gapUC46JBH2dyw3fo8vH8yhXM3Xi/Lyyh0OzVf8YfjPS/0sBptuO6teUh42NG8iyakTxjs5uB2lontMi2jJy44rM3tq9bIXhPeGOC7TgcYMezPnnJUaRg7FofhgAov9/4BYwpVFBB1Rc"
    "Lz7IJSnKg/j8tP+VuBZaadLDNKfVl8u+4nVyDCxL49DVtEzGguPk7I8Lyo422isHx3aUnZOeHWlDv0/3STNtZT+wDh8f";
const char* const kExponent = "AQAB";

const char* const kBases[2] = {
    "https://github.com/Horus-ICT/horus-intel/releases/download/intel/",
    "https://github.com/medhatsaif010/horus-intel/releases/download/intel/",
};

bool allowedHost(const std::string& hostIn) {
    const std::string h = lower(hostIn);
    return h == "github.com" || h == "objects.githubusercontent.com" || h == "release-assets.githubusercontent.com";
}

std::string base64Decode(const std::string& in) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::string out;
    int bits = 0, acc = 0;
    bool pad = false;
    for (char c : in) {
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
        if (c == '=') { pad = true; continue; }
        const int v = val(c);
        if (v < 0 || pad) throw std::invalid_argument("bad base64");
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) { bits -= 8; out.push_back(static_cast<char>((acc >> bits) & 0xFF)); }
    }
    return out;
}

bool newerOrSame(const std::string& cand, const std::string& cur) { return cur.empty() || (!cand.empty() && cand >= cur); }

Pack parse(const std::string& text) {
    const auto j = nlohmann::json::parse(text);
    if (j.value("schema", 0) != 1) throw std::runtime_error("unknown intel schema");
    Pack p;
    p.generatedAt = j.value("generatedAt", std::string());
    if (j.contains("malware") && j["malware"].contains("sha256"))
        for (const auto& h : j["malware"]["sha256"])
            if (h.is_string()) p.malwareSha256.insert(lower(h.get<std::string>()));
    if (j.contains("drivers") && j["drivers"].is_array())
        for (const auto& d : j["drivers"])
            if (d.contains("sha256") && d["sha256"].is_string())
                p.drivers[lower(d["sha256"].get<std::string>())] = {d.value("name", std::string()), d.value("category", std::string()), d.value("id", std::string())};
    if (j.contains("kev") && j["kev"].is_object()) {
        const auto& k = j["kev"];
        p.kevCatalog = k.value("catalogVersion", std::string());
        if (k.contains("apps") && k["apps"].is_array())
            for (const auto& a : k["apps"]) {
                KevApp app;
                app.name = a.value("name", std::string());
                app.match = a.value("match", std::string());
                if (a.contains("ranges") && a["ranges"].is_array())
                    for (const auto& r : a["ranges"]) {
                        KevRange x;
                        auto str = [&](const char* key) { return r.contains(key) && r[key].is_string() ? r[key].get<std::string>() : std::string(); };
                        x.startIncluding = str("versionStartIncluding");
                        x.startExcluding = str("versionStartExcluding");
                        x.endExcluding = str("versionEndExcluding");
                        x.endIncluding = str("versionEndIncluding");
                        x.exact = str("exact");
                        x.cve = str("cve");
                        x.dateAdded = str("dateAdded");
                        x.desc = str("desc");
                        x.ransomware = r.value("ransomware", false);
                        x.epss = r.contains("epss") && r["epss"].is_number() ? r["epss"].get<double>() : -1;
                        app.ranges.push_back(x);
                    }
                if (!app.name.empty() && !app.match.empty()) p.kevApps.push_back(app);
            }
    }
    p.loaded = true;
    return p;
}

std::vector<Finding> checkDrivers(const std::vector<DriverItem>& drivers, const Pack& pack, const KernelProtection& kp) {
    std::vector<Finding> out;
    bool vulnerablePresent = false;
    for (const auto& d : drivers) {
        const std::string h = lower(d.file.sha256);
        const auto hit = pack.loaded && !h.empty() ? pack.drivers.find(h) : pack.drivers.end();
        if (pack.loaded && hit != pack.drivers.end()) {
            const bool mal = hit->second.category == "malicious";
            vulnerablePresent = vulnerablePresent || !mal;
            Finding f;
            f.key = "lol-driver:" + d.name;
            f.sev = mal ? Sev::Crit : Sev::High;
            f.ioc = mal;
            f.title = mal ? "درايفر ضار معروف على الجهاز: " + d.name : "درايفر فيه ثغرة معروفة بيستخدمها المهاجمين لقفل الحماية: " + d.name;
            f.why = mal ? "الدرايفر ده متسجل في LOLDrivers كدرايفر ضار."
                        : "المهاجمين بيجيبوا الدرايفر ده معاهم أو بيلاقوه على الجهاز، ويستغلوا الثغرة اللي فيه علشان يوصلوا لقلب النظام ويقفلوا برامج "
                          "الحماية. الأسلوب ده اسمه BYOVD، وبرامج الفدية بتستخدمه كتير.";
            f.todo = mal ? "اعتبر الجهاز مخترق: ماتدخلش على حساباتك منه، واطلب متخصص."
                         : "شوف البرنامج اللي سطّب الدرايفر ده (غالبًا برنامج قديم لكارت الشاشة أو المروحة أو اللعب) وحدّثه أو امسحه. وفعّل "
                           "«قايمة حظر الدرايفرات اللي فيها ثغرات» من أمن Windows > أمان الجهاز > عزل النواة.";
            f.evidence = {"Driver: " + d.name + (d.running ? " (running)" : " (not running)"), "Path: " + d.file.path, "Signer: " + d.file.signer,
                          "SHA256: " + h, "LOLDrivers: " + hit->second.name + " (" + hit->second.category + ")" +
                                              (hit->second.id.empty() ? "" : " https://www.loldrivers.io/drivers/" + hit->second.id)};
            f.attack = {"T1068", "T1562.001", "T1014"};
            out.push_back(f);
            continue;
        }
        if (d.file.exists && !d.file.signature.empty() && d.file.signature != "Valid") {
            Finding f;
            f.key = "driver:" + d.name;
            f.sev = Sev::High;
            f.ioc = true;
            f.title = "درايفر مش موقّع: " + d.name + (userWritable(d.file.path) ? " من فولدر أي حد يقدر يكتب فيه" : "");
            f.why = "الدرايفرات بتشتغل في قلب النظام، وWindows الحديث مش بيقبل درايفر مش موقّع غير لو حد قفل الحماية دي. ده شكل الـ rootkit.";
            f.todo = "دوّر على الـ SHA256 في VirusTotal واطلب متخصص قبل ما تمسحه.";
            f.evidence = {"Driver: " + d.name + (d.running ? " (running)" : " (not running)"), "Path: " + d.file.path, "Signature: " + d.file.signature,
                          "SHA256: " + d.file.sha256};
            f.attack = {"T1014", "T1543.003"};
            out.push_back(f);
        }
    }
    if (kp.blocklist.has_value() && !*kp.blocklist) {
        Finding f;
        f.key = "driver-blocklist-off";
        f.sev = vulnerablePresent ? Sev::High : Sev::Med;
        f.title = "قايمة مايكروسوفت لحظر الدرايفرات اللي فيها ثغرات مقفولة";
        f.why = "القايمة دي بتمنع Windows إنه يشغّل الدرايفرات اللي المهاجمين بيستغلوها لقفل برامج الحماية.";
        f.todo = "فعّلها من أمن Windows > أمان الجهاز > عزل النواة > «قايمة حظر برامج التشغيل المعرّضة للخطر من Microsoft».";
        f.evidence = {"VulnerableDriverBlocklistEnable = 0", std::string("Memory integrity: ") + (!kp.hvci.has_value() ? "unknown" : *kp.hvci ? "on" : "off")};
        f.attack = {"T1068"};
        out.push_back(f);
    }
    return out;
}

/** The numeric parts of the first dotted number in [v] ("24.09 (x64)" is 24.9, not 24.9.64). */
static std::vector<long long> numbers(const std::string& v) {
    std::vector<long long> out;
    size_t i = 0;
    while (i < v.size() && !(v[i] >= '0' && v[i] <= '9')) ++i;
    long long cur = -1;
    for (; i < v.size(); ++i) {
        const char c = v[i];
        if (c >= '0' && c <= '9') { cur = (cur < 0 ? 0 : cur) * 10 + (c - '0'); if (cur > 1'000'000'000'000LL) cur = 1'000'000'000'000LL; }
        else if (c == '.' && cur >= 0 && i + 1 < v.size() && v[i + 1] >= '0' && v[i + 1] <= '9') { out.push_back(cur); cur = -1; }
        else break;
    }
    if (cur >= 0) out.push_back(cur);
    return out;
}

int compareVersion(const std::string& a, const std::string& b) {
    const auto x = numbers(a), y = numbers(b);
    for (size_t i = 0; i < std::max(x.size(), y.size()); ++i) {
        const long long xi = i < x.size() ? x[i] : 0, yi = i < y.size() ? y[i] : 0;
        if (xi != yi) return xi < yi ? -1 : 1;
    }
    return 0;
}

bool inRange(const std::string& v, const KevRange& r) {
    if (!r.exact.empty()) return compareVersion(v, r.exact) == 0;
    if (!r.startIncluding.empty() && compareVersion(v, r.startIncluding) < 0) return false;
    if (!r.startExcluding.empty() && compareVersion(v, r.startExcluding) <= 0) return false;
    if (!r.endExcluding.empty()) return compareVersion(v, r.endExcluding) < 0;
    if (!r.endIncluding.empty()) return compareVersion(v, r.endIncluding) <= 0;
    return false;
}

std::vector<Finding> checkKev(const std::vector<InstalledApp>& apps, const Pack& pack) {
    std::vector<Finding> out;
    if (!pack.loaded) return out;
    static const std::regex verInName(R"(\d+(\.\d+)+)");
    for (const auto& app : pack.kevApps) {
        std::regex rx;
        try { rx = std::regex(app.match, std::regex::icase | std::regex::ECMAScript); } catch (...) { continue; }
        for (const auto& s : apps) {
            if (!std::regex_search(s.name, rx)) continue;
            std::string ver = s.version;
            if (ver.empty()) { std::smatch m; if (std::regex_search(s.name, m, verInName)) ver = m[0].str(); }
            if (ver.empty() || numbers(ver).empty()) continue;
            std::vector<const KevRange*> hit;
            for (const auto& r : app.ranges) if (inRange(ver, r)) hit.push_back(&r);
            if (hit.empty()) continue;
            // one line per CVE, newest first
            std::sort(hit.begin(), hit.end(), [](const KevRange* a, const KevRange* b) { return a->dateAdded > b->dateAdded; });
            std::vector<const KevRange*> cves;
            for (const auto* r : hit) {
                bool seen = false;
                for (const auto* c : cves) seen = seen || c->cve == r->cve;
                if (!seen) cves.push_back(r);
            }
            bool ransom = false;
            std::string fix;
            for (const auto* r : cves) ransom = ransom || r->ransomware;
            for (const auto* r : hit) if (!r->endExcluding.empty() && (fix.empty() || compareVersion(r->endExcluding, fix) > 0)) fix = r->endExcluding;
            Finding f;
            f.key = "kev:" + app.name;
            f.sev = ransom ? Sev::Crit : Sev::High;
            f.title = app.name + " (" + ver + ") فيه ثغرات بتتستغل في هجمات حقيقية دلوقتي (" + std::to_string(cves.size()) + ")" +
                      (ransom ? "، منها ثغرات بتستخدمها عصابات الفدية" : "");
            f.why = "الثغرات دي في كتالوج CISA للثغرات اللي اتأكد إنها بتتستغل فعلًا، يعني مش احتمال نظري. أي ملف أو صفحة مجهزة ممكن تشغّل كود على جهازك.";
            f.todo = "حدّث " + app.name + " لآخر نسخة دلوقتي" + (fix.empty() ? "" : " (على الأقل " + fix + ")") + ".";
            f.evidence = {"Installed: " + s.name + " " + ver};
            for (size_t i = 0; i < cves.size() && i < 6; ++i) {
                const auto* r = cves[i];
                std::string line = r->cve + ": " + r->desc + "  [CISA KEV " + r->dateAdded + "]";
                if (r->ransomware) line += " [ransomware]";
                if (r->epss >= 0) line += " [EPSS " + std::to_string(static_cast<int>(r->epss * 100 + 0.5)) + "%]";
                f.evidence.push_back(line);
            }
            if (cves.size() > 6) f.evidence.push_back("+ " + std::to_string(cves.size() - 6) + " CVE تانيين");
            if (!fix.empty()) f.evidence.push_back("Fixed in: " + fix + " or later");
            f.attack = {"T1203", "T1190"};
            out.push_back(f);
        }
    }
    return out;
}

std::vector<Finding> checkKnownMalware(const std::vector<Autostart>& items, const Pack& pack) {
    std::vector<Finding> out;
    if (!pack.loaded) return out;
    for (const auto& it : items) {
        const std::string h = lower(it.file.sha256);
        if (h.empty() || !pack.malwareSha256.count(h)) continue;
        Finding f;
        f.key = "known-malware:" + h;
        f.sev = Sev::Crit;
        f.ioc = true;
        f.title = "ملف معروف إنه برنامج ضار بيشتغل مع الجهاز: «" + it.name + "»";
        f.why = "البصمة (SHA-256) بتاعة الملف ده موجودة في قوايم البرامج الضارة اللي حورس بيجمعها (MalwareBazaar وThreatFox وغيرهم).";
        f.todo = "ماتفتحش أي حساب مهم من الجهاز ده لحد ما يتنضف. اعمل فحص كامل من أمن Windows، وغيّر باسورداتك من جهاز تاني، واطلب متخصص لو الملف رجع.";
        f.evidence = {"Name: " + it.name, "Where: " + it.where, "Path: " + it.file.path, "SHA256: " + h, "Intel: " + pack.generatedAt};
        f.attack = {"T1204"};
        out.push_back(f);
    }
    return out;
}

}  // namespace horus::intel
