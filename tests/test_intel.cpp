// Portable intel tests: parsing, base64, rollback rule, host list, known-malware findings, and the pinned public key.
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
        CHECK(f.size() == 3);
        if (f.size() == 3) {
            CHECK(f[0].key == "lol-driver:IOBIOS" && f[0].sev == Sev::High && !f[0].ioc);
            CHECK(f[1].key == "driver:rk" && f[1].sev == Sev::High && f[1].ioc);
            CHECK(f[2].key == "driver-blocklist-off" && f[2].sev == Sev::High);   // high because a vulnerable driver is there
        }
        // a malicious entry is critical
        auto mal = pack; mal.drivers.begin()->second.category = "malicious";
        auto m = intel::checkDrivers({d[0]}, mal, {});
        CHECK(m.size() == 1 && m[0].sev == Sev::Crit && m[0].ioc);
        // no pack: only the signature rule; blocklist unknown or on: nothing
        CHECK(intel::checkDrivers(d, intel::Pack{}, {}).size() == 1);
        intel::KernelProtection on; on.blocklist = true;
        CHECK(intel::checkDrivers({d[1]}, pack, on).empty());
        intel::KernelProtection offOnly; offOnly.blocklist = false;
        auto b = intel::checkDrivers({d[1]}, pack, offOnly);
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
        CHECK(k.size() == 2);
        if (k.size() == 2) {
            CHECK(k[0].key == "kev:WinRAR" && k[0].sev == Sev::Crit && k[0].evidence.size() == 4 && k[0].evidence[1].rfind("CVE-2025-6218", 0) == 0);
            CHECK(k[0].evidence.back() == "Fixed in: 7.12 or later");
            CHECK(k[1].sev == Sev::High && k[1].evidence[0] == "Installed: winrar 7.01 (64-bit) 7.01");
        }
        CHECK(intel::checkKev(apps, intel::Pack{}).empty());
    }

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
