// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/intel.h"

#include <nlohmann/json.hpp>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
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
    if (j.contains("malware") && j["malware"].contains("short") && j["malware"]["short"].is_object()) {
        const auto& s = j["malware"]["short"];
        if (s.value("bytes", 0) == 8 && s.contains("b64") && s["b64"].is_string()) {
            const std::string raw = base64Decode(s["b64"].get<std::string>());
            if (raw.size() % 8 == 0) {
                p.malwareShort.reserve(raw.size() / 8);
                for (size_t i = 0; i < raw.size(); i += 8) {
                    uint64_t v = 0;
                    for (size_t b = 0; b < 8; ++b) v = (v << 8) | static_cast<unsigned char>(raw[i + b]);
                    p.malwareShort.insert(v);
                }
            }
        }
    }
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
    auto str = [](const nlohmann::json& o, const char* key) { return o.contains(key) && o[key].is_string() ? o[key].get<std::string>() : std::string(); };
    if (j.contains("vuln_apps") && j["vuln_apps"].is_array())
        for (const auto& a : j["vuln_apps"]) {
            VulnApp app;
            app.name = str(a, "name");
            app.match = str(a, "match");
            if (a.contains("ranges") && a["ranges"].is_array())
                for (const auto& r : a["ranges"]) {
                    VulnRange x;
                    x.range.startIncluding = str(r, "start");
                    x.range.endExcluding = str(r, "end");
                    x.range.endIncluding = str(r, "endInc");
                    x.count = r.value("n", 0);
                    x.worst = str(r, "cve");
                    x.cvss = r.contains("cvss") && r["cvss"].is_number() ? r["cvss"].get<double>() : 0;
                    if (r.contains("used") && r["used"].is_array())
                        for (const auto& c : r["used"]) if (c.is_string()) x.used.push_back(c.get<std::string>());
                    if (x.count > 0) app.ranges.push_back(x);
                }
            if (!app.name.empty() && !app.match.empty()) p.vulnApps.push_back(app);
        }
    if (j.contains("eol") && j["eol"].is_object()) {
        const auto& e = j["eol"];
        if (e.contains("products") && e["products"].is_array())
            for (const auto& x : e["products"]) {
                EolProduct p2;
                p2.label = str(x, "label");
                p2.match = str(x, "match");
                p2.from = str(x, "from");
                p2.parts = x.contains("parts") && x["parts"].is_number_integer() ? x["parts"].get<int>() : 1;
                if (x.contains("cycles") && x["cycles"].is_array())
                    for (const auto& c : x["cycles"]) {
                        std::string cyc = c.contains("cycle") ? (c["cycle"].is_string() ? c["cycle"].get<std::string>() : c["cycle"].dump()) : "";
                        p2.cycles.emplace_back(cyc, str(c, "eol"));
                    }
                if (!p2.match.empty()) p.eolProducts.push_back(p2);
            }
        if (e.contains("static") && e["static"].is_array())
            for (const auto& x : e["static"]) p.eolStatic.push_back({str(x, "label"), str(x, "match"), str(x, "eol")});
    }
    if (j.contains("windows") && j["windows"].is_object()) {
        const auto& w = j["windows"];
        if (w.contains("cycles") && w["cycles"].is_array())
            for (const auto& x : w["cycles"])
                p.winCycles.push_back({str(x, "cycle"), str(x, "label"), str(x, "edition"), str(x, "eol"), x.value("build", 0)});
        if (w.contains("builds") && w["builds"].is_object())
            for (const auto& [b, list] : w["builds"].items()) {
                const int build = std::atoi(b.c_str());
                if (build <= 0 || !list.is_array()) continue;
                for (const auto& x : list) p.winBuilds[build].push_back({x.value("ubr", 0), str(x, "date"), str(x, "kb")});
            }
    }
    if (j.contains("windows") && j["windows"].is_object() && j["windows"].contains("used") && j["windows"]["used"].is_object())
        for (const auto& [b, list] : j["windows"]["used"].items()) {
            const int build = std::atoi(b.c_str());
            if (build <= 0 || !list.is_array()) continue;
            for (const auto& x : list) if (x.value("ubr", 0) > 0) p.winUsed[build].push_back({str(x, "cve"), x.value("ubr", 0)});
        }
    if (j.contains("c2") && j["c2"].is_object()) {
        const auto& c = j["c2"];
        auto label = [&](const nlohmann::json& x) { return str(x, "tag") + ", " + str(x, "src"); };
        if (c.contains("domains") && c["domains"].is_array())
            for (const auto& x : c["domains"]) if (!str(x, "d").empty()) p.c2Domains[lower(str(x, "d"))] = label(x);
        if (c.contains("ips") && c["ips"].is_array())
            for (const auto& x : c["ips"]) if (!str(x, "ip").empty()) p.c2Ips[str(x, "ip")] = label(x);
    }
    if (j.contains("c2") && j["c2"].is_object()) {
        const auto& c = j["c2"];
        if (c.contains("domains") && c["domains"].is_array())
            for (const auto& x : c["domains"]) if (!str(x, "d").empty()) p.c2DomainTags[lower(str(x, "d"))] = x.value("tag", std::string("malware"));
        if (c.contains("ips") && c["ips"].is_array())
            for (const auto& x : c["ips"]) if (!str(x, "ip").empty()) p.c2IpTags[str(x, "ip")] = x.value("tag", std::string("malware"));
    }
    if (j.contains("malware") && j["malware"].is_object() && j["malware"].contains("urls") && j["malware"]["urls"].is_array())
        for (const auto& u : j["malware"]["urls"]) if (u.is_string()) p.malwareUrls.insert(lower(u.get<std::string>()));
    if (j.contains("community") && j["community"].is_object() && j["community"].contains("domains") && j["community"]["domains"].is_array())
        for (const auto& x : j["community"]["domains"]) {
            const std::string d = lower(str(x, "d"));
            if (d.find('.') != std::string::npos) p.communityDomains.insert(d);
        }
    auto bloom = [&](const char* key, Bloom& b) {
        if (!j.contains(key) || !j[key].is_object() || !j[key].contains("bits")) return;
        try {
            const auto& o = j[key];
            b.m = o.value("m", uint64_t{0});
            b.k = o.value("k", 0);
            b.bits = base64Decode(o["bits"].get<std::string>());
        } catch (...) { b = Bloom{}; }
    };
    bloom("phishing", p.phishing);
    bloom("popular", p.popular);
    if (j.contains("popularFile") && j["popularFile"].is_object()) {
        const auto& f = j["popularFile"];
        p.popularFileSha256 = lower(str(f, "sha256"));
        p.popularFileM = f.value("m", uint64_t{0});
        p.popularFileK = f.value("k", 0);
    }
    if (j.contains("oui") && j["oui"].is_object())
        for (const auto& [k, v] : j["oui"].items())
            if (v.is_string() && k.size() == 6) p.oui[k] = v.get<std::string>();
    p.loaded = true;
    return p;
}

bool Pack::knownMalware(const std::string& hex) const {
    const std::string h = lower(hex);
    if (h.empty()) return false;
    if (malwareSha256.count(h)) return true;
    if (h.size() != 64 || h.find_first_not_of("0123456789abcdef") != std::string::npos) return false;
    return malwareShort.count(std::strtoull(h.substr(0, 16).c_str(), nullptr, 16)) > 0;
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
            f.title = (mal ? Text{"درايفر ضار معروف على الجهاز: ", "برنامج تشغيل (درايفر) ضار معروف على الجهاز: ", "Known malicious driver on the computer: "}
                           : Text{"درايفر فيه ثغرة معروفة بيستخدمها المهاجمين لقفل الحماية: ", "برنامج تشغيل (درايفر) فيه ثغرة معروفة يستخدمها المهاجمون لإيقاف الحماية: ",
                                  "Driver with a known flaw attackers use to switch protection off: "}) + d.name;
            f.why = mal ? Text{"الدرايفر ده متسجل في LOLDrivers كدرايفر ضار.", "هذا الدرايفر مسجّل في LOLDrivers بوصفه درايفرًا ضارًا.",
                               "LOLDrivers lists this driver as malicious."}
                        : Text{"المهاجمين بيجيبوا الدرايفر ده معاهم أو بيلاقوه على الجهاز، ويستغلوا الثغرة اللي فيه علشان يوصلوا لقلب النظام ويقفلوا برامج "
                               "الحماية. الأسلوب ده اسمه BYOVD، وبرامج الفدية بتستخدمه كتير.",
                               "يجلب المهاجمون هذا الدرايفر معهم أو يجدونه على الجهاز، ويستغلون ثغرته للوصول إلى قلب النظام وإيقاف برامج "
                               "الحماية. ويُسمّى هذا الأسلوب BYOVD، وتستخدمه برامج الفدية كثيرًا.",
                               "Attackers bring this driver along or find it on the computer, and use its flaw to reach the core of the system and switch "
                               "security software off. The technique is called BYOVD, and ransomware uses it a lot."};
            f.todo = mal ? Text{"اعتبر الجهاز مخترق: ماتدخلش على حساباتك منه، واطلب متخصص.", "اعتبر الجهاز مخترقًا: لا تدخل إلى حساباتك منه، واطلب مختصًا.",
                                "Treat the computer as compromised: don't sign in to your accounts on it, and get an expert."}
                         : Text{"شوف البرنامج اللي سطّب الدرايفر ده (غالبًا برنامج قديم لكارت الشاشة أو المروحة أو اللعب) وحدّثه أو امسحه. وفعّل "
                                "«قايمة حظر الدرايفرات اللي فيها ثغرات» من أمن Windows > أمان الجهاز > عزل النواة.",
                                "اعرف البرنامج الذي ثبّت هذا الدرايفر (غالبًا برنامج قديم لبطاقة الرسومات أو المروحة أو الألعاب) وحدّثه أو احذفه. وفعّل "
                                "«قائمة حظر برامج التشغيل المعرّضة للخطر من Microsoft» من أمن Windows > أمان الجهاز > عزل النواة.",
                                "Find the program that installed this driver (often an old graphics card, fan or gaming tool) and update or remove it. Then turn on "
                                "\"Microsoft Vulnerable Driver Blocklist\" in Windows Security > Device security > Core isolation."};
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
            f.title = Text{"درايفر مش موقّع: ", "برنامج تشغيل (درايفر) غير موقّع: ", "Unsigned driver: "} + d.name +
                      (userWritable(d.file.path) ? Text{" من فولدر أي حد يقدر يكتب فيه", " من مجلد يستطيع أي أحد الكتابة فيه", " from a folder anyone can write to"} : Text{});
            f.why = {"الدرايفرات بتشتغل في قلب النظام، وWindows الحديث مش بيقبل درايفر مش موقّع غير لو حد قفل الحماية دي. ده شكل الـ rootkit.",
                     "تعمل الدرايفرات في قلب النظام، ولا يقبل Windows الحديث درايفرًا غير موقّع إلا إذا أوقف أحد هذه الحماية. وهذا شكل الـ rootkit.",
                     "Drivers run in the core of the system, and modern Windows refuses unsigned ones unless someone switched that protection off. This is what a rootkit looks like."};
            f.todo = {"دوّر على الـ SHA256 في VirusTotal واطلب متخصص قبل ما تمسحه.", "ابحث عن قيمة SHA256 في VirusTotal واطلب مختصًا قبل حذفه.",
                      "Look up the SHA256 on VirusTotal and ask an expert before removing it."};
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
        f.title = {"قايمة مايكروسوفت لحظر الدرايفرات اللي فيها ثغرات مقفولة", "قائمة Microsoft لحظر برامج التشغيل المعرّضة للخطر متوقفة",
                   "Microsoft's vulnerable driver blocklist is off"};
        f.why = {"القايمة دي بتمنع Windows إنه يشغّل الدرايفرات اللي المهاجمين بيستغلوها لقفل برامج الحماية.",
                 "تمنع هذه القائمة Windows من تشغيل الدرايفرات التي يستغلها المهاجمون لإيقاف برامج الحماية.",
                 "The list stops Windows from loading the drivers attackers use to switch security software off."};
        f.todo = {"فعّلها من أمن Windows > أمان الجهاز > عزل النواة > «قايمة حظر برامج التشغيل المعرّضة للخطر من Microsoft».",
                  "فعّلها من أمن Windows > أمان الجهاز > عزل النواة > «قائمة حظر برامج التشغيل المعرّضة للخطر من Microsoft».",
                  "Turn it on in Windows Security > Device security > Core isolation > \"Microsoft Vulnerable Driver Blocklist\"."};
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
            const std::string n = std::to_string(cves.size());
            f.title = Text{app.name + " (" + ver + ") فيه ثغرات بتتستغل في هجمات حقيقية دلوقتي (" + n + ")",
                           app.name + " (" + ver + ") فيه ثغرات تُستغل في هجمات حقيقية الآن (" + n + ")",
                           app.name + " (" + ver + ") has flaws being exploited in real attacks now (" + n + ")"} +
                      (ransom ? Text{"، منها ثغرات بتستخدمها عصابات الفدية", "، منها ثغرات تستخدمها عصابات الفدية", ", some used by ransomware gangs"} : Text{});
            f.why = {"الثغرات دي في كتالوج CISA للثغرات اللي اتأكد إنها بتتستغل فعلًا، يعني مش احتمال نظري. أي ملف أو صفحة مجهزة ممكن تشغّل كود على جهازك.",
                     "هذه الثغرات مدرجة في كتالوج CISA للثغرات التي ثبت استغلالها فعلًا، أي أنها ليست احتمالًا نظريًا. ويمكن لأي ملف أو صفحة معدّة أن تشغّل شيفرة على جهازك.",
                     "These flaws are in CISA's catalogue of vulnerabilities confirmed to be exploited, so this is not a theoretical risk. A crafted file or page can run code on your computer."};
            f.todo = Text{"حدّث " + app.name + " لآخر نسخة دلوقتي", "حدّث " + app.name + " إلى أحدث إصدار الآن", "Update " + app.name + " to the latest version now"} +
                     (fix.empty() ? Text{} : Text{" (على الأقل " + fix + ")", " (على الأقل " + fix + ")", " (at least " + fix + ")"}) + ".";
            f.evidence = {"Installed: " + s.name + " " + ver};
            for (size_t i = 0; i < cves.size() && i < 6; ++i) {
                const auto* r = cves[i];
                std::string line = r->cve + ": " + r->desc + "  [CISA KEV " + r->dateAdded + "]";
                if (r->ransomware) line += " [ransomware]";
                if (r->epss >= 0) line += " [EPSS " + std::to_string(static_cast<int>(r->epss * 100 + 0.5)) + "%]";
                f.evidence.push_back(line);
            }
            if (cves.size() > 6) f.evidence.push_back("+ " + std::to_string(cves.size() - 6) + " more CVEs");
            if (!fix.empty()) f.evidence.push_back("Fixed in: " + fix + " or later");
            f.attack = {"T1203", "T1190"};
            out.push_back(f);
        }
    }
    return out;
}

std::vector<Finding> checkVulns(const std::vector<InstalledApp>& apps, const Pack& pack, const std::vector<Finding>& kev) {
    std::vector<Finding> out;
    if (!pack.loaded) return out;
    static const std::regex verInName(R"(\d+(\.\d+)+)");
    std::vector<std::string> lines;
    std::set<std::string> seen;
    size_t programs = 0;
    bool used = false;
    for (const auto& app : pack.vulnApps) {
        bool reported = false;
        for (const auto& f : kev) reported = reported || f.key == "kev:" + app.name;
        if (reported) continue;
        std::regex rx;
        try { rx = std::regex(app.match, std::regex::icase | std::regex::ECMAScript); } catch (...) { continue; }
        for (const auto& s : apps) {
            if (!std::regex_search(s.name, rx)) continue;
            std::string ver = s.version;
            if (ver.empty()) { std::smatch m; if (std::regex_search(s.name, m, verInName)) ver = m[0].str(); }
            if (ver.empty() || numbers(ver).empty() || !seen.insert(app.name + "|" + ver).second) continue;
            int n = 0;
            const VulnRange* worst = nullptr;
            std::string fix;
            std::vector<std::string> attacks;
            for (const auto& r : app.ranges) {
                if (!inRange(ver, r.range)) continue;
                n += r.count;
                if (!worst || r.cvss > worst->cvss) worst = &r;
                if (!r.range.endExcluding.empty() && (fix.empty() || compareVersion(r.range.endExcluding, fix) > 0)) fix = r.range.endExcluding;
                attacks.insert(attacks.end(), r.used.begin(), r.used.end());
            }
            if (!worst) continue;
            ++programs;
            used = used || !attacks.empty();
            char score[16];
            std::snprintf(score, sizeof score, "%.1f", worst->cvss);
            std::string line = app.name + " " + ver + ": " + std::to_string(n) + (n == 1 ? " serious flaw" : " serious flaws") + ", worst " + worst->worst + " (CVSS " + score + ")";
            if (!fix.empty()) line += ", fixed in " + fix;
            if (!attacks.empty()) line += " [used in attacks: " + attacks.front() + (attacks.size() > 1 ? " +" + std::to_string(attacks.size() - 1) : "") + "]";
            lines.push_back(line);
        }
    }
    if (!programs) return out;
    Finding f;
    f.key = "old-apps";
    f.sev = used ? Sev::High : Sev::Med;
    const std::string n = std::to_string(programs);
    f.title = Text{"برامج قديمة فيها ثغرات خطيرة اتصلحت في نسخة أحدث (" + n + ")", "برامج قديمة فيها ثغرات خطيرة أُصلحت في إصدار أحدث (" + n + ")",
                   "Old programs with serious flaws that a newer version fixes (" + n + ")"} +
              (used ? Text{"، منها ثغرات اتستخدمت في هجمات حقيقية", "، منها ثغرات استُخدمت في هجمات حقيقية", ", some used in real attacks"} : Text{});
    f.why = {"الثغرات دي منشورة للكل، يعني أي حد يقدر يعرفها. ملف أو صفحة متجهزة ممكن تستغلها. ده معناه إن الباب مفتوح، مش إن حد دخل.",
             "هذه الثغرات منشورة للجميع، أي أن بإمكان أي شخص معرفتها. ويمكن لملف أو صفحة معدّة استغلالها. وهذا يعني أن الباب مفتوح، لا أن أحدًا دخل.",
             "These flaws are public, so anyone can learn them. A crafted file or page can use them. It means the door is open, not that anyone came in."};
    f.todo = {"افتح كل برنامج من القايمة ودوّر على «تحديث»، أو نزّل آخر نسخة من موقعه الرسمي. والبرنامج اللي مش بتستخدمه، امسحه.",
              "افتح كل برنامج في القائمة وابحث عن «تحديث»، أو نزّل أحدث إصدار من موقعه الرسمي. واحذف البرنامج الذي لا تستخدمه.",
              "Open each program on the list and look for \"update\", or get the newest version from its official site. Remove the ones you do not use."};
    for (size_t i = 0; i < lines.size() && i < 12; ++i) f.evidence.push_back(lines[i]);
    if (lines.size() > 12) f.evidence.push_back("+ " + std::to_string(lines.size() - 12) + " more");
    f.attack = {"T1203"};
    out.push_back(f);
    return out;
}

std::vector<Finding> checkEol(const std::vector<InstalledApp>& apps, const Pack& pack, const std::string& today) {
    std::vector<Finding> out;
    if (!pack.loaded) return out;
    std::vector<std::string> lines;
    auto add = [&](const std::string& l) { if (std::find(lines.begin(), lines.end(), l) == lines.end()) lines.push_back(l); };
    static const std::regex digits(R"(\d+)");
    for (const auto& pr : pack.eolProducts) {
        std::regex rx;
        try { rx = std::regex(pr.match, std::regex::icase | std::regex::ECMAScript); } catch (...) { continue; }
        for (const auto& s : apps) {
            std::smatch m;
            if (!std::regex_search(s.name, m, rx)) continue;
            std::string cyc;
            if (pr.from == "name") {
                for (size_t g = 1; g < m.size(); ++g)
                    if (m[g].matched && m[g].length()) cyc += (cyc.empty() ? "" : ".") + m[g].str();
            } else {
                int n = 0;
                for (std::sregex_iterator i(s.version.begin(), s.version.end(), digits), e; i != e && n < pr.parts; ++i, ++n)
                    cyc += (cyc.empty() ? "" : ".") + i->str();
            }
            if (cyc.empty()) continue;
            for (const auto& [c, eol] : pr.cycles) {
                if (c != cyc) continue;
                if (!eol.empty() && eol < today) add(pr.label + " " + cyc + ": " + s.name + " " + s.version + "  (support ended " + eol + ")");
                break;
            }
        }
    }
    for (const auto& st : pack.eolStatic) {
        std::regex rx;
        try { rx = std::regex(st.match, std::regex::icase | std::regex::ECMAScript); } catch (...) { continue; }
        for (const auto& s : apps)
            if (std::regex_search(s.name, rx)) { add(st.label + ": " + s.name + " " + s.version + "  (support ended " + st.eol + ")"); break; }
    }
    if (lines.empty()) return out;
    Finding f;
    f.key = "eol-apps";
    f.sev = Sev::Med;
    f.title = Text{"برامج الشركة بطّلت تطلّعلها تحديثات أمنية (", "برامج توقفت شركاتها عن إصدار تحديثات أمنية لها (",
                   "Programs no longer getting security updates from their makers ("} + std::to_string(lines.size()) + ")";
    f.why = {"أي ثغرة تتكشف في البرامج دي هتفضل مفتوحة على طول، لأن مفيش تحديث جاي.", "أي ثغرة تُكتشف في هذه البرامج ستبقى مفتوحة دائمًا، لأنه لا تحديث قادم.",
             "Any flaw found in these programs will stay open for good, because no update is coming."};
    f.todo = {"شيلها لو مش محتاجها، أو رقّيها لنسخة مدعومة.", "أزلها إذا لم تكن تحتاجها، أو رقّها إلى إصدار مدعوم.",
              "Remove them if you don't need them, or upgrade to a supported version."};
    f.evidence = lines;
    f.attack = {"T1203"};
    out.push_back(f);
    return out;
}

const WinCycle* windowsCycle(const OsInfo& os, const Pack& pack) {
    const std::string ed = lower(os.editionId);
    const std::string edition = ed.find("iot") != std::string::npos ? "iot"
                                : (ed.find("enterprise") != std::string::npos || ed.find("education") != std::string::npos) ? "e" : "w";
    // LTSC editions end in "S" (EnterpriseS, IoTEnterpriseS); their cycles are marked -lts
    const bool lts = !ed.empty() && ed.back() == 's' && ed.find("enterprise") != std::string::npos;
    const WinCycle* any = nullptr;
    for (const auto& c : pack.winCycles) {
        if (c.build != os.build || c.edition != edition) continue;
        const bool cl = c.cycle.find("lts") != std::string::npos;
        if (cl == lts) return &c;
        if (!any) any = &c;
    }
    return any;
}

static long days(const std::string& ymd) {   // days since 1970-01-01 for YYYY-MM-DD, -1 if malformed
    if (ymd.size() < 10) return -1;
    long y = std::atol(ymd.substr(0, 4).c_str()), m = std::atol(ymd.substr(5, 2).c_str()), d = std::atol(ymd.substr(8, 2).c_str());
    if (y < 1970 || m < 1 || m > 12 || d < 1 || d > 31) return -1;
    y -= m <= 2;
    const long era = y / 400, yoe = y - era * 400, doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

std::vector<Finding> checkWindows(const OsInfo& os, const Pack& pack, const std::string& today) {
    std::vector<Finding> out;
    if (!pack.loaded || os.build <= 0 || os.insider || lower(os.installationType) == "server") return out;
    const auto bl = pack.winBuilds.find(os.build);
    const WinBuild* latest = nullptr;
    const WinBuild* mine = nullptr;
    if (bl != pack.winBuilds.end())
        for (const auto& b : bl->second) {
            if (!latest || b.ubr > latest->ubr) latest = &b;
            if (b.ubr <= os.ubr && (!mine || b.ubr > mine->ubr)) mine = &b;
        }
    const std::string ver = std::to_string(os.build) + "." + std::to_string(os.ubr);

    if (const WinCycle* wc = windowsCycle(os, pack); wc && !wc->eol.empty() && wc->eol < today) {
        const bool stillUpdated = mine && mine->date > wc->eol;
        Finding f;
        f.key = "os-eol";
        f.sev = stillUpdated ? Sev::Med : Sev::High;
        f.title = Text{"نسخة Windows دي (" + wc->label + ") بطّلت تاخد تحديثات أمنية من " + wc->eol,
                       "إصدار Windows هذا (" + wc->label + ") توقف عن تلقي التحديثات الأمنية منذ " + wc->eol,
                       "This version of Windows (" + wc->label + ") stopped getting security updates on " + wc->eol} +
                  (stillUpdated ? Text{"، والجهاز لسه بياخد تحديثات غالبًا عن طريق اشتراك ESU", "، وما زال الجهاز يتلقى تحديثات غالبًا عبر اشتراك ESU",
                                       ", and the computer still gets updates, probably through an ESU subscription"}
                                : Text{});
        f.why = stillUpdated ? Text{"الجهاز لسه بيوصله تحديثات بعد ما الدعم العادي خلص، وده بيحصل باشتراك التحديثات الإضافية (ESU). لما الاشتراك يخلص، أي ثغرة جديدة هتفضل مفتوحة.",
                                    "ما زالت التحديثات تصل إلى الجهاز بعد انتهاء الدعم العادي، وهذا يحدث باشتراك التحديثات الأمنية الموسّعة (ESU). وعند انتهاء الاشتراك ستبقى أي ثغرة جديدة مفتوحة.",
                                    "Updates still arrive after normal support ended, which happens with an Extended Security Updates (ESU) subscription. When it runs out, every new flaw will stay open."}
                             : Text{"أي ثغرة جديدة في النظام هتفضل مفتوحة. ده أخطر من أي برنامج قديم، لأنه النظام كله.",
                                    "ستبقى أي ثغرة جديدة في النظام مفتوحة. وهذا أخطر من أي برنامج قديم، لأنه النظام بأكمله.",
                                    "Every new flaw in the system will stay open. That is worse than any old program, because it is the whole system."};
        f.todo = {"حدّث Windows لآخر إصدار من Windows Update، أو رقّي لـ Windows 11 لو الجهاز Windows 10.",
                  "حدّث Windows إلى أحدث إصدار من Windows Update، أو رقّه إلى Windows 11 إذا كان الجهاز يعمل بنظام Windows 10.",
                  "Update Windows to the latest version through Windows Update, or upgrade to Windows 11 if this is Windows 10."};
        f.evidence = {"OS: " + os.productName + " " + os.displayVersion + " " + ver, "Edition: " + os.editionId, "Support ended: " + wc->eol};
        if (mine) f.evidence.push_back("Last update installed: " + mine->kb + " (" + mine->date + ")");
        f.attack = {"T1203"};
        out.push_back(f);
    }
    if (latest && os.ubr > 0 && os.ubr < latest->ubr) {
        const long gap = mine ? days(latest->date) - days(mine->date) : 999;
        if (gap > 20) {
            int missing = 0;
            for (const auto& b : bl->second) missing += b.ubr > os.ubr;
            Finding f;
            f.key = "os-patches";
            // flaws used in real attacks that this update number does not have yet (newest first in the pack)
            std::vector<std::string> open;
            if (const auto u = pack.winUsed.find(os.build); u != pack.winUsed.end())
                for (const auto& x : u->second) if (x.ubr > os.ubr) open.push_back(x.cve);
            f.sev = gap > 45 || !open.empty() ? Sev::High : Sev::Low;
            f.title = mine ? Text{"Windows ناقصه تحديثات أمنية، آخر تحديث عليه من " + mine->date, "تنقص Windows تحديثات أمنية، وآخر تحديث مثبّت بتاريخ " + mine->date,
                                  "Windows is missing security updates; the last one installed is from " + mine->date}
                           : Text{"Windows ناقصه تحديثات أمنية، آخر تحديث عليه من أكتر من سنة", "تنقص Windows تحديثات أمنية، وآخر تحديث مثبّت منذ أكثر من عام",
                                  "Windows is missing security updates; the last one installed is more than a year old"};
            f.why = {"كل تحديث شهري بيقفل ثغرات، وكتير منها بيتستغل بعد ما التحديث ينزل بأيام.", "كل تحديث شهري يسد ثغرات، ويُستغل كثير منها بعد صدور التحديث بأيام.",
                     "Every monthly update closes flaws, and many are exploited within days of the update coming out."};
            f.todo = {"افتح الإعدادات > Windows Update ونزّل كل التحديثات وأعد التشغيل.", "افتح الإعدادات > Windows Update وثبّت كل التحديثات ثم أعد التشغيل.",
                      "Open Settings > Windows Update, install every update and restart."};
            f.evidence = {"Installed: " + ver, "Latest: " + std::to_string(os.build) + "." + std::to_string(latest->ubr) + " (" + latest->kb + ", " + latest->date + ")",
                          "Updates released since: " + std::to_string(missing)};
            if (!open.empty()) {
                const std::string k = std::to_string(open.size());
                f.title = f.title + Text{"، ومنها إصلاح ثغرات اتستخدمت في هجمات حقيقية (" + k + ")", "، ومنها إصلاح ثغرات استُخدمت في هجمات حقيقية (" + k + ")",
                                         ", including fixes for flaws used in real attacks (" + k + ")"};
                std::string list;
                for (size_t i = 0; i < open.size() && i < 6; ++i) list += (i ? ", " : "") + open[i];
                f.evidence.push_back("Used in attacks, still open (CISA KEV): " + list + (open.size() > 6 ? " + " + std::to_string(open.size() - 6) + " more" : ""));
            }
            f.attack = {"T1203", "T1068"};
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
        if (!pack.knownMalware(h)) continue;
        Finding f;
        f.key = "known-malware:" + h;
        f.sev = Sev::Crit;
        f.ioc = true;
        f.title = Text{"ملف معروف إنه برنامج ضار بيشتغل مع الجهاز: ", "ملف معروف بأنه برنامج ضار يعمل مع الجهاز: ", "Known malware starts with the computer: "} +
                  quoted(it.name);
        f.why = {"البصمة (SHA-256) بتاعة الملف ده موجودة في قوايم البرامج الضارة اللي Horus بيجمعها (MalwareBazaar وThreatFox وغيرهم).",
                 "بصمة هذا الملف (SHA-256) موجودة في قوائم البرامج الضارة التي يجمعها Horus (MalwareBazaar وThreatFox وغيرهما).",
                 "This file's fingerprint (SHA-256) is on the malware lists Horus collects (MalwareBazaar, ThreatFox and others)."};
        f.todo = {"ماتفتحش أي حساب مهم من الجهاز ده لحد ما يتنضف. اعمل فحص كامل من أمن Windows، وغيّر باسورداتك من جهاز تاني، واطلب متخصص لو الملف رجع.",
                  "لا تفتح أي حساب مهم من هذا الجهاز حتى يُنظَّف. أجرِ فحصًا كاملًا من أمن Windows، وغيّر كلمات المرور من جهاز آخر، واطلب مختصًا إذا عاد الملف.",
                  "Don't open any important account on this computer until it is clean. Run a full scan in Windows Security, change your passwords from another device, and get an expert if the file comes back."};
        f.evidence = {"Name: " + it.name, "Where: " + it.where, "Path: " + it.file.path, "SHA256: " + h, "Intel: " + pack.generatedAt};
        f.attack = {"T1204"};
        out.push_back(f);
    }
    return out;
}

}  // namespace horus::intel
