// Fixes with consent: which fix fits which finding. The one change Horus makes (removing a Run value) must be offered only
// for the Run and RunOnce keys, and the app may open only Horus's own settings addresses, never one read from a report.
#include "horus/fix.h"
#include "lang.h"

#include <cstdio>
#include <string>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;

static Finding finding(const std::string& key, const std::string& where = "") {
    Finding f;
    f.key = key;
    f.evidence = {"Name: x"};
    if (!where.empty()) f.evidence.push_back("Where: " + where);
    return f;
}

int main() {
    // the Run keys of the person and of all users, both views
    {
        const auto w = fix::parseWhere("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run");
        CHECK(w.ok && w.hive == "HKCU" && !w.wow32);
        const auto o = fix::parseWhere("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce (32-bit)");
        CHECK(o.ok && o.hive == "HKLM" && o.wow32);
    }
    // nothing else: another key, another hive, a look-alike, a path trick, the 32-bit view of HKCU
    CHECK(!fix::parseWhere("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunServices").ok);
    CHECK(!fix::parseWhere("HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon").ok);
    CHECK(!fix::parseWhere("HKU\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Run").ok);
    CHECK(!fix::parseWhere("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\..\\Policies").ok);
    CHECK(!fix::parseWhere("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run (32-bit)").ok);
    CHECK(!fix::parseWhere("C:\\Users\\x\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup").ok);

    // an unsigned program in the person's Run key: removed from startup after they confirm, no administrator prompt
    {
        const auto a = fix::forFinding(finding("run-unsigned:Updater", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"));
        CHECK(a.kind == fix::Kind::RemoveRun && a.value == "Updater" && !a.admin && a.where.hive == "HKCU");
        CHECK(threeLanguages(a.label, "remove label") && threeLanguages(a.confirm, "remove confirm"));
        CHECK(a.confirm.en.find("\"Updater\"") != std::string::npos && a.confirm.en.find("undo") != std::string::npos);
    }
    // all users' Run key: the same, behind Windows' administrator prompt; a missing file and a script host too
    {
        const auto a = fix::forFinding(finding("run-missing:Old", "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run (32-bit)"));
        CHECK(a.kind == fix::Kind::RemoveRun && a.admin && a.where.wow32 && a.value == "Old");
        CHECK(a.confirm.en.find("permission") != std::string::npos);
        const auto s = fix::forFinding(finding("script-host:run:Ps", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"));
        CHECK(s.kind == fix::Kind::RemoveRun && s.value == "Ps");
    }
    // a "run" finding whose Where is not a Run key, or has none: never removed by Horus, only the startup settings
    {
        const auto a = fix::forFinding(finding("run-unsigned:Evil", "HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"));
        CHECK(a.kind == fix::Kind::Settings && a.uri == "ms-settings:startupapps");
        CHECK(fix::forFinding(finding("run-unsigned:NoWhere")).kind == fix::Kind::Settings);
    }
    // settings: each finding family opens its own page, from the fixed list only
    {
        CHECK(fix::forFinding(finding("defender-off")).uri == "windowsdefender://threat");
        CHECK(fix::forFinding(finding("tamper-off")).uri == "windowsdefender://threatsettings");
        CHECK(fix::forFinding(finding("firewall-off:Public")).uri == "windowsdefender://network");
        CHECK(fix::forFinding(finding("guest-enabled")).uri == "ms-settings:otherusers");
        CHECK(fix::forFinding(finding("wifi-weak")).uri == "ms-settings:network-wifi");
        CHECK(fix::forFinding(finding("network-redirect")).uri == "ms-settings:network-proxy");
        CHECK(fix::forFinding(finding("startup-unsigned:a.lnk")).uri == "ms-settings:startupapps");
        CHECK(fix::forFinding(finding("task-unsigned:\\T")).uri == "taskschd.msc");
        for (const char* k : {"defender-off", "tamper-off", "firewall-broad", "extra-admins", "wifi-weak", "network-redirect", "startup-missing:x", "task-missing:x"}) {
            const auto a = fix::forFinding(finding(k));
            CHECK(a.kind == fix::Kind::Settings && fix::knownUri(a.uri) && threeLanguages(a.label, k));
        }
    }
    // no fix for indicators Horus cannot judge alone, and nothing outside the list is a known address
    CHECK(fix::forFinding(finding("c2-contact")).kind == fix::Kind::None);
    CHECK(fix::forFinding(finding("rat:anydesk")).kind == fix::Kind::None);
    CHECK(!fix::knownUri("https://example.com") && !fix::knownUri("cmd.exe") && !fix::knownUri("ms-settings:otherusers ") && !fix::knownUri(""));

    // hardening: only the listed settings, one value each, and what may stop working is said in three languages
    using horus::fix::hardening;
    using horus::fix::hardenings;
    CHECK(hardenings().size() == 10);
    for (const auto& h : hardenings()) {
        CHECK(hardening(h.action) == &h && *h.value);
        CHECK(!h.effect.eg.empty() && !h.effect.ar.empty() && !h.effect.en.empty());
        const std::string sub = h.subkey;
        CHECK(sub.empty() || sub.rfind("SYSTEM\\CurrentControlSet\\", 0) == 0 || sub.rfind("SOFTWARE\\Policies\\Microsoft\\", 0) == 0 || sub.rfind("SOFTWARE\\Microsoft\\Windows Script Host\\", 0) == 0);
        if (sub.find("\\Services\\") != std::string::npos) CHECK(!h.mayCreate);   // a service key is never made up
    }
    CHECK(!hardening("") && !hardening("disable-defender") && !hardening("enable-rdp"));

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
