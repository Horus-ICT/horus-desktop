// horus-scan: runs the Windows collectors and the core rules, prints the report (verdict, score, findings) as JSON. Read only:
// the only things written are the report history in %LOCALAPPDATA%\HorusShield\reports and the verified intel cache.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/qr.h"
#include "../core/win/image_win.h"
#include "horus/core.h"
#include "../core/win/collect.h"
#include "../core/win/intel_win.h"
#include "../core/win/net_win.h"
#include "../core/win/events_win.h"
#include "horus/report.h"
#include "horus/msg.h"
#include "horus/url.h"
#include "horus/usb.h"
#include "../core/win/usb_win.h"

#include <algorithm>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <nlohmann/json.hpp>

#include <cstdio>
#include <cstring>
#include <string>
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace stdfs = std::filesystem;

static std::string slurp(const stdfs::path& p) {
    std::ifstream f(p, std::ios::binary);
    std::ostringstream s;
    s << f.rdbuf();
    return s.str();
}

/** %LOCALAPPDATA%\HorusShield (the intel cache's parent). */
static stdfs::path appDir() { return stdfs::path(horus::win::intel::cacheDir()).parent_path(); }

/** The score of the newest saved report, or -1. */
static int previousScore(const stdfs::path& dir) {
    std::error_code ec;
    std::vector<stdfs::path> files;
    for (const auto& e : stdfs::directory_iterator(dir, ec)) if (e.path().extension() == ".json") files.push_back(e.path());
    std::sort(files.begin(), files.end());
    for (auto it = files.rbegin(); it != files.rend(); ++it) {
        try { return nlohmann::json::parse(slurp(*it))["score"]["value"].get<int>(); } catch (...) {}
    }
    return -1;
}

/** Saves the report and keeps the newest 12. */
static void saveReport(const stdfs::path& dir, const std::string& stamp, const std::string& json) {
    std::error_code ec;
    stdfs::create_directories(dir, ec);
    { std::ofstream o(dir / (stamp + ".json"), std::ios::binary | std::ios::trunc); o << json; }
    std::vector<stdfs::path> files;
    for (const auto& e : stdfs::directory_iterator(dir, ec)) if (e.path().extension() == ".json") files.push_back(e.path());
    std::sort(files.begin(), files.end());
    for (size_t i = 0; i + 12 < files.size(); ++i) stdfs::remove(files[i], ec);
}

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);
    bool inventory = false, updateIntel = false, noSave = false;
    std::string checkLink, usbRoot, checkQr;
    bool online = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--inventory") == 0) inventory = true;
        else if (std::strcmp(argv[i], "--update-intel") == 0) updateIntel = true;   // the only internet call: GET the public pack, nothing sent
        else if (std::strcmp(argv[i], "--no-save") == 0) noSave = true;
        else if (std::strcmp(argv[i], "--usb-root") == 0 && i + 1 < argc) usbRoot = argv[++i];   // CI: a folder judged as if it were a flash drive
        else if (std::strcmp(argv[i], "--check-link") == 0 && i + 1 < argc) checkLink = argv[++i];   // judged offline, nothing opened or sent
        else if (std::strcmp(argv[i], "--check-qr") == 0 && i + 1 < argc) checkQr = argv[++i];   // a picture file: the code is read on the PC, nothing inside is opened
        else if (std::strcmp(argv[i], "--online") == 0) online = true;   // with --check-link: header requests to the link, its domain to rdap.org, the page as text
        else if (std::strcmp(argv[i], "--check-message") == 0 && i + 1 < argc) {
            // a pasted message, read from a UTF-8 file: judged on the computer, nothing scanned, nothing sent
            std::ifstream in(argv[i + 1], std::ios::binary);
            if (!in) { std::fprintf(stderr, "cannot read %s\n", argv[i + 1]); return 2; }
            std::stringstream text;
            text << in.rdbuf();
            std::string t = text.str();
            if (t.compare(0, 3, "\xEF\xBB\xBF") == 0) t = t.substr(3);   // a byte-order mark from Notepad
            std::printf("%s\n", horus::msg::toJson(horus::msg::check(t)).c_str());
            return 0;
        }
    }
    std::string intelWhy;
    const auto pack = updateIntel ? horus::win::intel::update(&intelWhy) : horus::win::intel::loadCached(&intelWhy);
    if (!checkQr.empty()) {
        // a QR code from a picture: read here, sorted, and a link inside goes through the same link check (offline unless
        // --online); words go through the message check; Wi-Fi, phone and app codes are only shown
        std::vector<uint8_t> grey;
        int w = 0, h = 0;
        const int wn = MultiByteToWideChar(CP_UTF8, 0, checkQr.c_str(), -1, nullptr, 0);
        std::wstring wpath(wn > 0 ? wn - 1 : 0, L'\0');
        if (wn > 1) MultiByteToWideChar(CP_UTF8, 0, checkQr.c_str(), -1, wpath.data(), wn);
        if (!horus::win::loadGrey(wpath, grey, w, h)) { std::fprintf(stderr, "cannot read the picture %s\n", checkQr.c_str()); return 2; }
        nlohmann::ordered_json j;
        const std::string raw = horus::qr::decode(grey, w, h);
        j["found"] = !raw.empty();
        if (!raw.empty()) {
            const auto p = horus::qr::classify(raw);
            j["kind"] = horus::qr::kindName(p.kind);
            j["text"] = p.text;
            if (p.kind == horus::qr::Kind::Wifi) { j["wifiName"] = p.wifiName; j["wifiOpen"] = p.wifiOpen; }
            if (p.kind == horus::qr::Kind::App) j["scheme"] = p.scheme;
            if (p.kind == horus::qr::Kind::Link) {
                const horus::win::WinNet net;
                j["link"] = nlohmann::ordered_json::parse(horus::url::toJson(horus::url::check(p.link, pack, online ? &net : nullptr)));
            } else if (p.kind == horus::qr::Kind::Text || p.kind == horus::qr::Kind::Sms) {
                j["message"] = nlohmann::ordered_json::parse(horus::msg::toJson(horus::msg::check(p.text)));
            }
        }
        std::printf("%s\n", j.dump(2).c_str());
        return 0;
    }
    if (!checkLink.empty()) {
        // the link is never opened: the address alone against the phone's lists and the verified pack
        const horus::win::WinNet net;
        std::printf("%s\n", horus::url::toJson(horus::url::check(checkLink, pack, online ? &net : nullptr)).c_str());
        return 0;
    }
    auto items = horus::win::runKeysAndStartup();
    auto svc = horus::win::services();
    items.insert(items.end(), svc.begin(), svc.end());
    auto tasks = horus::win::scheduledTasks();
    items.insert(items.end(), tasks.begin(), tasks.end());
    const auto av = horus::win::antivirus();
    std::vector<horus::FirewallProfile> fwp;
    std::vector<horus::FirewallRule> fwr;
    horus::win::firewall(fwp, fwr);
    const auto drv = horus::win::drivers();
    const auto kp = horus::win::kernelProtection();
    const auto apps = horus::win::installedApps();
    const auto os = horus::win::osInfo();
    const std::string day = horus::win::today();
    const auto logs = horus::win::eventLogs(14);
    std::string mySid;
    const auto accts = horus::win::accounts(&mySid);
    const auto hj = horus::win::hijacks();
    const auto wmi = horus::win::wmiConsumers();
    const auto net = horus::win::netState();
    const auto devices = horus::win::homeDevices();
    bool routerAnswered = false, upnpTimeout = false;
    const auto upnp = horus::win::portMappings(&routerAnswered, &upnpTimeout);
    const auto exts = horus::win::extensions();
    const auto forced = horus::win::forcedExtensions();
    const auto procs = horus::win::runningPrograms();
    const auto recent = horus::win::recentFiles(30);
    if (inventory) {
        size_t drvRunning = 0, drvUnsigned = 0;
        for (const auto& d : drv) { drvRunning += d.running; drvUnsigned += d.file.exists && d.file.signature != "Valid"; }
        std::printf("drivers\tcount=%zu\trunning=%zu\tnot-valid=%zu\tblocklist=%s\thvci=%s\n", drv.size(), drvRunning, drvUnsigned,
                    kp.blocklist ? (*kp.blocklist ? "1" : "0") : "?", kp.hvci ? (*kp.hvci ? "1" : "0") : "?");
        std::printf("os\tbuild=%d.%d\tedition=%s\ttype=%s\tversion=%s\tinsider=%d\tcycle=%s\ttoday=%s\n", os.build, os.ubr, os.editionId.c_str(),
                    os.installationType.c_str(), os.displayVersion.c_str(), os.insider, [&] { auto c = horus::intel::windowsCycle(os, pack); return c ? c->cycle.c_str() : "?"; }(),
                    day.c_str());
        std::printf("events\tsecurity=%d\tcleared=%zu\tfailed=%d\taccounts=%zu\tnewservices=%zu\trdp=%zu\tscriptblocks=%zu\n", logs.securityReadable,
                    logs.cleared.size(), logs.failedLogons, logs.accounts.size(), logs.newServices.size(), logs.rdp.size(), logs.scriptBlocks.size());
        size_t admins = 0;
        for (const auto& a : accts) admins += a.admin;
        std::printf("accounts\tcount=%zu\tadmins=%zu\tme=%s\tifeo=%zu\tsilentexit=%zu\twmi=%zu\n", accts.size(), admins, mySid.c_str(), hj.ifeoDebuggers.size(),
                    hj.silentExit.size(), wmi.size());
        size_t inProg = 0, unknown = 0;
        for (const auto& r : net.roots) { inProg += r.inProgram.value_or(false); unknown += !r.inProgram.has_value(); }
        std::printf("net\thosts=%zu\tproxy=%d\tdns=%zu\tcache=%zu\tconnections=%zu\twifi=%s\troots=%zu\tin-program=%zu\tlist-missing=%zu\n", net.hosts.size(),
                    net.proxyEnable, net.dnsServers.size(), net.dnsCache.size(), net.connections.size(),
                    net.wifiAvailable ? std::to_string(net.wifi.size()).c_str() : "unavailable", net.roots.size(), inProg, unknown);
        for (const auto& r : net.roots)
            if (!r.builtIn && !r.inProgram.value_or(false)) std::printf("root\t%s\t%s\t%s\n", r.thumbprint.c_str(), r.store.c_str(), r.subject.c_str());
        size_t gwCount = 0;
        for (const auto& d : devices) gwCount += d.gateway;
        std::printf("home\tdevices=%zu\tgateways=%zu\tupnp-router=%d\tupnp-timeout=%d\tmappings=%zu\n", devices.size(), gwCount, routerAnswered, upnpTimeout, upnp.size());
        for (const auto& d : devices) std::printf("device\t%s\t%s\t%s%s\n", d.ip.c_str(), d.mac.c_str(), horus::home::vendor(d.mac, pack).c_str(), d.gateway ? "\t[gateway]" : "");
        std::printf("browser\textensions=%zu\tforced=%zu\tuser-folder-programs=%zu\trecent=%zu\n", exts.size(), forced.size(), procs.size(), recent.size());
        for (const auto& x : exts) std::printf("ext\t%s\t%s\t%s\tloc=%d\n", x.browser.c_str(), x.id.c_str(), x.name.c_str(), x.location);
        std::printf("software\tinstalled=%zu\tkev-catalog=%s\tkev-apps=%zu\n", apps.size(), pack.kevCatalog.c_str(), pack.kevApps.size());
        for (const auto& d : drv)
            if (d.file.signature != "Valid") std::printf("driver\t%s\t%s\t%s\n", d.name.c_str(), d.file.signature.c_str(), d.file.path.c_str());
        std::printf("defender\tread=%d\trealtime=%d\tamservice=%d\ttamper=%s\tsigage=%d\texclusions=%zu\thidden=%d\tthreats=%zu\n", av.defenderRead,
                    av.realTime, av.amService, av.tamper ? (*av.tamper ? "1" : "0") : "?", av.signatureAgeDays, av.exclusions.size(),
                    av.exclusionsHidden, av.threats.size());
        std::printf("intel\tloaded=%d\tgenerated=%s\tmalware=%zu\tdrivers=%zu\tpopularfile=%d\tnote=%s\n", pack.loaded, pack.generatedAt.c_str(),
                    pack.malwareSha256.size(), pack.drivers.size(), pack.popularFileM > 0 && pack.popular.m == pack.popularFileM ? 1 : 0, intelWhy.c_str());
        std::printf("securitycenter\tread=%d\tproducts=%zu\n", av.securityCenterRead, av.products.size());
        for (const auto& p : av.products) std::printf("av\t%s\tenabled=%d\tuptodate=%d\n", p.name.c_str(), p.enabled, p.upToDate);
        for (const auto& p : fwp) std::printf("fwprofile\t%s\tenabled=%d\tinboundblocked=%d\n", p.name.c_str(), p.enabled, p.inboundBlocked);
        std::printf("fwrules\tinbound-allow=%zu\n", fwr.size());
        // what was read, for the CI log: kind, name, signature, path (no hashes, no user data beyond paths)
        for (const auto& a : items) std::printf("%s\t%s\t%s\t%s\n", a.kind.c_str(), a.name.c_str(), a.file.signature.c_str(), a.file.path.c_str());
        std::printf("items=%zu\n", items.size());
        return 0;
    }
    int unsignedCount = 0;
    auto fs = horus::checkAutostarts(items, &unsignedCount);
    auto rat = horus::checkRemoteTools(items);
    fs.insert(fs.end(), rat.begin(), rat.end());
    auto known = horus::intel::checkKnownMalware(items, pack);
    fs.insert(fs.end(), known.begin(), known.end());
    auto kev = horus::intel::checkKev(apps, pack);
    fs.insert(fs.end(), kev.begin(), kev.end());
    auto eol = horus::intel::checkEol(apps, pack, day);
    fs.insert(fs.end(), eol.begin(), eol.end());
    for (auto& v : {horus::sys::checkAccounts(accts, mySid), horus::sys::checkHijacks(hj), horus::sys::checkWmi(wmi)}) fs.insert(fs.end(), v.begin(), v.end());
    for (auto& v : {horus::net::checkRedirect(net), horus::net::checkC2(net, pack), horus::net::checkWifi(net), horus::net::checkRoots(net)})
        fs.insert(fs.end(), v.begin(), v.end());
    for (auto& v : {horus::home::checkDevices(devices, pack), horus::home::checkPortMappings(upnp)}) fs.insert(fs.end(), v.begin(), v.end());
    for (auto& v : {horus::files::checkForced(forced), horus::files::checkExtensions(exts), horus::files::checkRunning(procs), horus::files::checkRecent(recent, pack)})
        fs.insert(fs.end(), v.begin(), v.end());
    auto evf = horus::events::check(logs);
    fs.insert(fs.end(), evf.begin(), evf.end());
    auto win = horus::intel::checkWindows(os, pack, day);
    fs.insert(fs.end(), win.begin(), win.end());
    auto drf = horus::intel::checkDrivers(drv, pack, kp);
    fs.insert(fs.end(), drf.begin(), drf.end());
    auto avf = horus::checkAntivirus(av);
    fs.insert(fs.end(), avf.begin(), avf.end());
    auto fwf = horus::checkFirewall(fwp, fwr);
    fs.insert(fs.end(), fwf.begin(), fwf.end());
    auto hosts = horus::checkScriptHosts(items);
    fs.insert(fs.end(), hosts.begin(), hosts.end());
    auto usbf = horus::usb::check(horus::win::usbEntries(usbRoot), pack);
    fs.insert(fs.end(), usbf.begin(), usbf.end());
    // the person's allow list: finding keys and SHA-256 hashes only; strong indicators cannot be hidden by it
    std::string allowErr;
    const std::string allowText = slurp(appDir() / "allowlist.json");
    const auto allow = allowText.empty() ? horus::report::AllowList{} : horus::report::parseAllowList(allowText, &allowErr);
    const stdfs::path reports = appDir() / "reports";
    const auto rep = horus::report::build(fs, allow, previousScore(reports));
    SYSTEMTIME t;
    GetSystemTime(&t);
    char iso[32], stamp[32];
    std::snprintf(iso, sizeof iso, "%04u-%02u-%02uT%02u:%02u:%02uZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    std::snprintf(stamp, sizeof stamp, "%04u%02u%02u-%02u%02u%02u", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    const std::string json = horus::report::toJson(rep, iso);
    if (!noSave) saveReport(reports, stamp, json);
    if (!allowErr.empty()) std::fprintf(stderr, "allowlist.json not read: %s\n", allowErr.c_str());
    std::printf("%s\n", json.c_str());
    return 0;
}
