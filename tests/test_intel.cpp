// Portable intel tests: parsing, base64, rollback rule, host list, known-malware findings, and the pinned public key.
#include "lang.h"
#include "horus/intel.h"

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;

static std::string slurp(const std::string& p) { std::ifstream f(p, std::ios::binary); std::ostringstream s; s << f.rdbuf(); return s.str(); }

int main() {
    const std::string dir = FIXTURES;
    // the pinned key is the Horus key (RSA-3072, e = 65537), byte for byte the one in horus-intel/keys and the Android app
    const std::string mod = intel::base64Decode(intel::kModulus);
    CHECK(mod.size() == 384 && static_cast<unsigned char>(mod[0]) == 0x9b);
    CHECK(intel::base64Decode(intel::kExponent) == std::string("\x01\x00\x01", 3));

    CHECK(intel::base64Decode("aGVsbG8=") == "hello");
    CHECK(intel::base64Decode("aGVs\nbG8") == "hello");
    bool threw = false;
    try { intel::base64Decode("a$b"); } catch (...) { threw = true; }
    CHECK(threw);

    // downloads may only reach GitHub's own hosts
    CHECK(intel::allowedHost("github.com") && intel::allowedHost("release-assets.githubusercontent.com") && intel::allowedHost("objects.githubusercontent.com"));
    CHECK(!intel::allowedHost("github.com.evil.example") && !intel::allowedHost("raw.githubusercontent.com") && !intel::allowedHost("evil.example"));
    CHECK(std::string(intel::kBases[0]).rfind("https://github.com/Horus-ICT/horus-intel/", 0) == 0);

    // no rollback to an older pack
    CHECK(intel::newerOrSame("2026-12-17T12:00:00Z", "2026-12-16T00:00:00Z"));
    CHECK(intel::newerOrSame("2026-12-17T12:00:00Z", "2026-12-17T12:00:00Z"));
    CHECK(!intel::newerOrSame("2026-12-01T00:00:00Z", "2026-12-17T12:00:00Z"));
    CHECK(!intel::newerOrSame("", "2026-12-17T12:00:00Z"));
    CHECK(intel::newerOrSame("2026-12-01T00:00:00Z", ""));

    auto pack = intel::parse(slurp(dir + "/intel-test.json"));
    CHECK(pack.loaded && pack.generatedAt == "2026-12-17T12:00:00Z");
    CHECK(pack.malwareSha256.size() == 2 && pack.malwareSha256.count("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    CHECK(pack.drivers.count("314a51fcf6e37eb8550a826df085d5c88c43eb1438682f3a6c33632d36956136") &&
          pack.drivers.begin()->second.category == "vulnerable");
    threw = false;
    try { intel::parse(R"({"schema":2})"); } catch (...) { threw = true; }
    CHECK(threw);

    FileInfo bad; bad.path = "C:\\Users\\x\\AppData\\Roaming\\u.exe"; bad.exists = true; bad.sha256 = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    FileInfo good = bad; good.sha256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    std::vector<Autostart> items = {{"run", "U", "HKCU\\...\\Run", bad.path, "Current user", bad}, {"run", "G", "HKCU\\...\\Run", good.path, "Current user", good}};
    auto f = intel::checkKnownMalware(items, pack);
    CHECK(threeLanguages(f));
    CHECK(f.size() == 1 && f[0].sev == Sev::Crit && f[0].ioc && f[0].key == "known-malware:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    CHECK(intel::checkKnownMalware(items, intel::Pack{}).empty());

    // drivers: LOLDrivers matches (fixture: iobios64.sys is "vulnerable"), unsigned drivers, the blocklist
    {
        FileInfo vul; vul.path = "C:\\Windows\\System32\\drivers\\iobios64.sys"; vul.exists = true; vul.signature = "Valid";
        vul.sha256 = "314A51FCF6E37EB8550A826DF085D5C88C43EB1438682F3A6C33632D36956136";
        FileInfo ok = vul; ok.path = "C:\\Windows\\System32\\drivers\\acpi.sys"; ok.sha256 = "ab";
        FileInfo uns = ok; uns.path = "C:\\ProgramData\\x\\r.sys"; uns.signature = "NotSigned"; uns.sha256 = "cd";
        FileInfo gone = ok; gone.exists = false; gone.signature = ""; gone.path = "C:\\Windows\\System32\\drivers\\old.sys";
        std::vector<intel::DriverItem> d = {{"IOBIOS", false, vul}, {"ACPI", true, ok}, {"rk", true, uns}, {"old", false, gone}};
        intel::KernelProtection kp; kp.blocklist = false; kp.hvci = false;
        auto f = intel::checkDrivers(d, pack, kp);
        CHECK(threeLanguages(f));
        CHECK(f.size() == 3);
        if (f.size() == 3) {
            CHECK(f[0].key == "lol-driver:IOBIOS" && f[0].sev == Sev::High && !f[0].ioc);
            CHECK(f[1].key == "driver:rk" && f[1].sev == Sev::High && f[1].ioc);
            CHECK(f[2].key == "driver-blocklist-off" && f[2].sev == Sev::High);   // high because a vulnerable driver is there
        }
        // a malicious entry is critical
        auto mal = pack; mal.drivers.begin()->second.category = "malicious";
        auto m = intel::checkDrivers({d[0]}, mal, {});
        CHECK(threeLanguages(m));
        CHECK(m.size() == 1 && m[0].sev == Sev::Crit && m[0].ioc);
        // no pack: only the signature rule; blocklist unknown or on: nothing
        CHECK(intel::checkDrivers(d, intel::Pack{}, {}).size() == 1);
        intel::KernelProtection on; on.blocklist = true;
        CHECK(intel::checkDrivers({d[1]}, pack, on).empty());
        intel::KernelProtection offOnly; offOnly.blocklist = false;
        auto b = intel::checkDrivers({d[1]}, pack, offOnly);
        CHECK(threeLanguages(b));
        CHECK(b.size() == 1 && b[0].sev == Sev::Med);
    }

    // versions and KEV ranges (v0.7's Compare-HorusVersion and Test-HorusInRange)
    {
        CHECK(intel::compareVersion("7.01.0", "7.12") < 0);           // WinRAR 7.01 is older than 7.12
        CHECK(intel::compareVersion("7.12", "7.12.0.0") == 0);
        CHECK(intel::compareVersion("10.0", "9.9") > 0);
        CHECK(intel::compareVersion("24.09 (x64)", "24.09") == 0);
        intel::KevRange endEx; endEx.endExcluding = "7.12";
        CHECK(intel::inRange("7.11", endEx) && !intel::inRange("7.12", endEx) && !intel::inRange("7.13", endEx));
        intel::KevRange band; band.startIncluding = "128.1.0"; band.endExcluding = "128.3.1";
        CHECK(intel::inRange("128.1.0", band) && intel::inRange("128.3.0", band) && !intel::inRange("128.0.9", band) && !intel::inRange("131.0", band));
        intel::KevRange endIn; endIn.endIncluding = "14.7.1965";
        CHECK(intel::inRange("14.7.1965", endIn) && !intel::inRange("15.0", endIn));
        intel::KevRange ex; ex.exact = "116.0.1938.98";
        CHECK(intel::inRange("116.0.1938.98", ex) && !intel::inRange("116.0.1938.99", ex));
        intel::KevRange none;
        CHECK(!intel::inRange("1.0", none));

        auto kp = intel::parse(R"({"schema":1,"generatedAt":"x","kev":{"catalogVersion":"2026.12.16","apps":[
            {"name":"WinRAR","match":"^WinRAR","ranges":[
              {"versionEndExcluding":"7.12","cve":"CVE-2025-6218","dateAdded":"2025-12-09","ransomware":false,"desc":"Path Traversal","epss":0.98},
              {"versionEndExcluding":"6.23","cve":"CVE-2023-38831","dateAdded":"2023-08-24","ransomware":true,"desc":"Code Execution","epss":0.99}]},
            {"name":"Google Chrome","match":"^Google Chrome$","ranges":[{"versionEndExcluding":"123.0","cve":"CVE-1","dateAdded":"2024-01-01","ransomware":false,"desc":"x"}]},
            {"name":"Bad","match":"([","ranges":[{"versionEndExcluding":"9"}]}]}})");
        CHECK(kp.kevApps.size() == 3 && kp.kevCatalog == "2026.12.16");
        std::vector<intel::InstalledApp> apps = {
            {"WinRAR 6.02 (64-bit)", "6.02.0", "win.rar GmbH", ""},     // both flaws, one used by ransomware: critical
            {"winrar 7.01 (64-bit)", "", "win.rar GmbH", ""},           // version from the name, case-insensitive match: high
            {"WinRAR 7.13 (64-bit)", "7.13.0", "", ""},                 // fixed
            {"Google Chrome", "143.0.7499.110", "Google LLC", ""},       // fixed
            {"Google Chrome Beta", "100.0", "", ""},                    // the match is anchored: not this one
        };
        auto k = intel::checkKev(apps, kp);
        CHECK(threeLanguages(k));
        CHECK(k.size() == 2);
        if (k.size() == 2) {
            CHECK(k[0].key == "kev:WinRAR" && k[0].sev == Sev::Crit && k[0].evidence.size() == 4 && k[0].evidence[1].rfind("CVE-2025-6218", 0) == 0);
            CHECK(k[0].evidence.back() == "Fixed in: 7.12 or later");
            CHECK(k[1].sev == Sev::High && k[1].evidence[0] == "Installed: winrar 7.01 (64-bit) 7.01");
        }
        CHECK(intel::checkKev(apps, intel::Pack{}).empty());
    }

    // end of support: programs and Windows (values copied from the real pack of 2026-12-17)
    {
        auto ep = intel::parse(R"PACK({"schema":1,"generatedAt":"x",
          "eol":{"products":[
            {"label":"Microsoft Office","match":"^Microsoft Office .*?\\b(2010|2013|2016|2019|2021|2024)\\b","from":"name","cycles":[{"cycle":"2024","eol":"2029-10-09"},{"cycle":"2021","eol":"2026-10-13"},{"cycle":"2016","eol":"2025-10-14"}]},
            {"label":"Python","match":"^Python (\\d+)\\.(\\d+)\\.\\d+","from":"name","cycles":[{"cycle":"3.13","eol":"2029-10-31"},{"cycle":"3.8","eol":"2024-10-07"}]},
            {"label":"Node.js","match":"^Node\\.js","from":"version","parts":1,"cycles":[{"cycle":"22","eol":"2027-04-30"},{"cycle":"18","eol":"2025-04-30"}]}],
           "static":[{"label":"Adobe Flash Player","match":"Adobe Flash Player","eol":"2020-12-31"}]},
          "windows":{"cycles":[
            {"cycle":"11-25h2-w","label":"11 25H2 (W)","build":26200,"edition":"w","eol":"2027-10-12"},
            {"cycle":"11-24h2-e-lts","label":"11 24H2 (E)","build":26100,"edition":"e","eol":"2029-10-09"},
            {"cycle":"11-24h2-e","label":"11 24H2 (E)","build":26100,"edition":"e","eol":"2027-10-12"},
            {"cycle":"11-24h2-w","label":"11 24H2 (W)","build":26100,"edition":"w","eol":"2026-10-13"},
            {"cycle":"11-23h2-w","label":"11 23H2 (W)","build":22631,"edition":"w","eol":"2025-11-11"},
            {"cycle":"10-22h2","label":"10 22H2","build":19045,"edition":"w","eol":"2025-10-14"}],
           "builds":{
            "26200":[{"ubr":10253,"date":"2026-12-11","kb":"KB5143899"},{"ubr":10100,"date":"2026-11-11","kb":"KB5"},{"ubr":9900,"date":"2026-10-14","kb":"KB4"}],
            "19045":[{"ubr":7943,"date":"2026-12-10","kb":"KB5143583"},{"ubr":6456,"date":"2025-10-14","kb":"KB1"}]}}})PACK");
        CHECK(ep.eolProducts.size() == 3 && ep.eolStatic.size() == 1 && ep.winCycles.size() == 6 && ep.winBuilds.size() == 2);
        const std::string today = "2026-12-17";
        std::vector<intel::InstalledApp> apps = {
            {"Microsoft Office Professional Plus 2021 - en-us", "16.0.14332.20000", "", ""},   // ended 2026-10-13
            {"Microsoft Office Home and Business 2024 - en-us", "16.0.17932", "", ""},        // supported
            {"Python 3.8.10 (64-bit)", "3.8.10150.0", "", ""},                                 // ended
            {"Python 3.13.1 (64-bit)", "3.13.1150.0", "", ""},                                 // supported
            {"Node.js", "18.20.4", "", ""},                                                    // ended (version parts)
            {"Adobe Flash Player 32 NPAPI", "32.0.0.465", "", ""},                             // static
        };
        auto e = intel::checkEol(apps, ep, today);
        CHECK(threeLanguages(e));
        CHECK(e.size() == 1 && e[0].key == "eol-apps" && e[0].sev == Sev::Med && e[0].evidence.size() == 4);
        if (e.size() == 1 && e[0].evidence.size() == 4) {
            CHECK(e[0].evidence[0].rfind("Microsoft Office 2021: ", 0) == 0);
            CHECK(e[0].evidence[1].rfind("Python 3.8: ", 0) == 0);
            CHECK(e[0].evidence[2].rfind("Node.js 18: ", 0) == 0);
            CHECK(e[0].evidence[3].rfind("Adobe Flash Player: ", 0) == 0);
        }
        CHECK(intel::checkEol({apps[1], apps[3]}, ep, today).empty());

        auto keys = [](const std::vector<Finding>& v) { std::string k; for (const auto& f : v) k += f.key + ":" + std::to_string(static_cast<int>(f.sev)) + "|"; return k; };
        intel::OsInfo w11; w11.build = 26200; w11.ubr = 10253; w11.editionId = "Professional"; w11.productName = "Windows 10 Pro";
        CHECK(intel::checkWindows(w11, ep, today).empty());                                  // 25H2, current
        intel::OsInfo behind = w11; behind.ubr = 9900;
        CHECK(keys(intel::checkWindows(behind, ep, today)) == "os-patches:2|");              // two months behind: high
        intel::OsInfo month = w11; month.ubr = 10100;
        CHECK(keys(intel::checkWindows(month, ep, today)) == "os-patches:0|");               // one month behind (30 days > 20): low
        intel::OsInfo w24 = w11; w24.build = 26100; w24.ubr = 7000;
        CHECK(keys(intel::checkWindows(w24, ep, today)) == "os-eol:2|");                     // 24H2 Home/Pro ended 2026-10-13
        intel::OsInfo ent = w24; ent.editionId = "Enterprise";
        CHECK(intel::windowsCycle(ent, ep) && intel::windowsCycle(ent, ep)->cycle == "11-24h2-e");   // not the LTSC cycle
        intel::OsInfo ltsc = w24; ltsc.editionId = "EnterpriseS";
        CHECK(intel::windowsCycle(ltsc, ep) && intel::windowsCycle(ltsc, ep)->cycle == "11-24h2-e-lts");
        CHECK(intel::checkWindows(ent, ep, today).empty());
        intel::OsInfo w10 = w11; w10.build = 19045; w10.ubr = 7943; w10.editionId = "Core";
        CHECK(keys(intel::checkWindows(w10, ep, today)) == "os-eol:1|");                     // past end, still updated (ESU): medium
        intel::OsInfo w10old = w10; w10old.ubr = 6456;
        CHECK(keys(intel::checkWindows(w10old, ep, today)) == "os-eol:2|os-patches:2|");
        CHECK(threeLanguages(intel::checkWindows(w10old, ep, today)) && threeLanguages(intel::checkWindows(w10, ep, today)));      // past end, no updates since: high
        intel::OsInfo srv = w10old; srv.installationType = "Server";
        CHECK(intel::checkWindows(srv, ep, today).empty());
        intel::OsInfo ins = w10old; ins.insider = true;
        CHECK(intel::checkWindows(ins, ep, today).empty());
        intel::OsInfo w23 = w11; w23.build = 22631; w23.ubr = 6000;
        CHECK(keys(intel::checkWindows(w23, ep, today)) == "os-eol:2|");                     // 23H2 Home/Pro ended 2025-11-11
    }

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
