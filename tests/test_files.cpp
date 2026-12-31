// Extensions (risky, unpacked, forced by policy), running programs from user folders, recent files.
#include "lang.h"
#include "horus/files.h"

#include <cstdio>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;
using namespace horus::files;

int main() {
    std::vector<Extension> normal = {
        {"Chrome", "Default", "cjpalhdlnbpafiamejdnhcphjbkeiagm", "uBlock Origin", "1.60", {"storage", "tabs", "<all_urls>"}, 1, true, false},
        {"Chrome", "Default", "nmmhkkegccagdldgiimedpiccmgmieda", "Chrome Web Store Payments", "1.0", {"identity", "webRequest", "cookies"}, 10, false, true},
        {"Firefox", "x.default", "screenshots@mozilla.org", "Firefox Screenshots", "1", {"debugger"}, 1, false, true},
    };
    CHECK(checkExtensions(normal).empty());
    auto bad = normal;
    bad.push_back({"Chrome", "Profile 1", "abcdefghijklmnopabcdefghijklmnop", "Google Docs Offline", "1.2", {"cookies", "webRequest", "<all_urls>"}, 4, false, false});
    bad.push_back({"Edge", "Default", "pppppppppppppppppppppppppppppppp", "PDF Helper", "3.1", {"proxy"}, 1, true, false});
    auto e = checkExtensions(bad);
    CHECK(threeLanguages(e));
    CHECK(e.size() == 2);
    if (e.size() == 2) {
        CHECK(e[0].key == "extensions-unpacked" && e[0].sev == Sev::Med && e[0].evidence.size() == 1);
        CHECK(e[1].key == "risky-extensions" && e[1].sev == Sev::Low && e[1].evidence.size() == 2);
    }

    CHECK(checkForced({}).empty());
    auto store = checkForced({{"Chrome", "cjpalhdlnbpafiamejdnhcphjbkeiagm", "https://clients2.google.com/service/update2/crx", "HKLM"}});
    CHECK(threeLanguages(store));
    CHECK(store.size() == 1 && store[0].sev == Sev::Med && !store[0].ioc);
    auto evil = checkForced({{"Chrome", "cjpalhdlnbpafiamejdnhcphjbkeiagm", "https://clients2.google.com/service/update2/crx", "HKLM"},
                             {"Edge", "abcdefghijklmnopabcdefghijklmnop", "https://cdn.evil.example/u.xml", "HKCU"}});
    CHECK(threeLanguages(evil));
    CHECK(evil.size() == 1 && evil[0].sev == Sev::High && evil[0].ioc && evil[0].evidence[1].find("[not the store]") != std::string::npos);

    FileInfo signedApp; signedApp.path = "C:\\Users\\x\\AppData\\Local\\Programs\\Code\\Code.exe"; signedApp.exists = true; signedApp.signature = "Valid";
    FileInfo store1 = signedApp; store1.path = "C:\\Program Files\\WindowsApps\\X\\x.exe"; store1.signature = "NotSigned";
    FileInfo bad1 = signedApp; bad1.path = "C:\\Users\\x\\AppData\\Roaming\\upd\\upd.exe"; bad1.signature = "NotSigned"; bad1.sha256 = "ab";
    FileInfo pf = bad1; pf.path = "C:\\Program Files\\Tool\\t.exe";
    auto r = checkRunning({{100, "Code.exe", "", signedApp}, {101, "x.exe", "", store1}, {102, "upd.exe", "upd.exe -silent", bad1}, {103, "upd.exe", "", bad1}, {104, "t.exe", "", pf}});
    CHECK(threeLanguages(r));
    CHECK(r.size() == 1 && r[0].key == "proc:C:\\Users\\x\\AppData\\Roaming\\upd\\upd.exe" && r[0].sev == Sev::Med);

    FileInfo self = bad1; self.path = "C:\\Users\\x\\AppData\\Local\\Programs\\HorusShield\\horus-scan.exe"; self.own = true;
    CHECK(checkRunning({{105, "horus-scan.exe", "", self}}).empty());

    auto pack = intel::parse(R"({"schema":1,"generatedAt":"2026-12-17","malware":{"sha256":["0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"]}})");
    FileInfo setup = bad1; setup.path = "C:\\Users\\x\\Downloads\\setup.exe"; setup.sha256 = "ff";
    FileInfo mal = bad1; mal.path = "C:\\Users\\x\\Downloads\\invoice.pdf.exe"; mal.sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; mal.signature = "Valid";
    auto rc = checkRecent({{setup, "2026-12-10"}, {mal, "2026-12-16"}, {signedApp, "2026-12-01"}}, pack);
    CHECK(threeLanguages(rc));
    FileInfo ownBad = mal; ownBad.own = true;   // a known malware hash wins over "it is ours"
    CHECK(checkRecent({{ownBad, "2026-12-16"}}, pack).size() == 1 && checkRecent({{self, "2026-12-16"}}, pack).empty());
    CHECK(rc.size() == 2);
    if (rc.size() == 2) {
        CHECK(rc[0].key.rfind("known-malware:", 0) == 0 && rc[0].sev == Sev::Crit && rc[0].ioc);   // even though it is signed
        CHECK(rc[1].key == "recent-unsigned" && rc[1].evidence.size() == 1);
    }
    CHECK(checkRecent({{signedApp, ""}}, pack).empty());

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
