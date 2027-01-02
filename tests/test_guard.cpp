// Horus guard: each change raises its own alert, an unchanged snapshot raises none, and every alert speaks three languages.
#include "horus/guard.h"
#include "lang.h"

#include <cstdio>
#include <string>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;

static bool spoken(const std::vector<guard::Alert>& as) {
    bool ok = true;
    for (const auto& a : as) {
        ok = threeLanguages(a.title, a.key + " title") && threeLanguages(a.body, a.key + " body") && ok;
        if (a.title.eg + a.body.eg == a.title.ar + a.body.ar) { std::printf("  MSA copies Egyptian: %s\n", a.key.c_str()); ok = false; }
    }
    return ok;
}

int main() {
    CHECK(guard::appName("C:#Program Files#Zoom#bin#Zoom.exe") == "Zoom.exe");
    CHECK(guard::appName("Microsoft.WindowsCamera_8wekyb3d8bbwe") == "Microsoft.WindowsCamera");
    CHECK(guard::appName("plain") == "plain");

    guard::Snapshot base;
    base.autostarts["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run | OneDrive"] = "\"C:\\Program Files\\OneDrive\\OneDrive.exe\" /background";
    base.camera = {"Microsoft.WindowsCamera_8wekyb3d8bbwe"};
    CHECK(guard::compare(base, base).empty());   // nothing new, nothing said

    // camera and microphone: a new app using them now
    {
        auto now = base;
        now.camera.insert("C:#Users#a#AppData#Roaming#x#spy.exe");
        now.mic.insert("C:#Users#a#AppData#Roaming#x#spy.exe");
        const auto as = guard::compare(base, now);
        CHECK(as.size() == 2 && as[0].key == "camera:C:#Users#a#AppData#Roaming#x#spy.exe" && as[1].key.rfind("mic:", 0) == 0);
        CHECK(as[0].title.en.find("spy.exe") != std::string::npos && as[0].sev == Sev::Med && spoken(as));
        auto stopped = base;
        stopped.camera.clear();
        CHECK(guard::compare(base, stopped).empty());   // stopping is not an alert
    }
    // start-up programs: new, and changed (the command swapped under the same name)
    {
        auto now = base;
        now.autostarts["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run | Updater"] = "C:\\Users\\a\\AppData\\Local\\Temp\\u.exe";
        auto as = guard::compare(base, now);
        CHECK(as.size() == 1 && as[0].key == "autostart:HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run | Updater" && as[0].sev == Sev::High);
        CHECK(as[0].evidence.size() == 3 && as[0].evidence[2] == "Command: C:\\Users\\a\\AppData\\Local\\Temp\\u.exe" && spoken(as));
        auto swapped = base;
        swapped.autostarts.begin()->second = "C:\\Users\\a\\AppData\\Local\\Temp\\OneDrive.exe";
        as = guard::compare(base, swapped);
        CHECK(as.size() == 1 && as[0].title.en.find("changed") != std::string::npos && as[0].evidence.back().rfind("Before: ", 0) == 0 && spoken(as));
        auto removed = base;
        removed.autostarts.clear();
        CHECK(guard::compare(base, removed).empty());
    }
    // a remote session, and contact with an attacker server (critical); the same contact again is not repeated
    {
        auto now = base;
        now.remote.insert("admin from LAPTOP-X");
        now.c2.insert("Connection: x.exe -> 203.0.113.9:443  (cobalt, feodo)");
        const auto as = guard::compare(base, now);
        CHECK(as.size() == 2 && as[0].key == "remote:admin from LAPTOP-X" && as[1].key == "c2" && as[1].sev == Sev::Crit && spoken(as));
        CHECK(guard::compare(now, now).empty());
    }
    // ARP spoofing (gateway MAC changes suddenly) and a new device joining home Wi-Fi
    {
        auto b = base;
        b.gatewayIp = "192.168.1.1";
        b.gatewayMac = "00:1E:10:00:00:01";
        b.lanDevices["00:1E:10:00:00:01"] = "192.168.1.1";
        auto now = b;
        now.gatewayMac = "DE:AD:BE:EF:00:02";
        now.lanDevices["AA:BB:CC:DD:EE:FF"] = "192.168.1.44";
        const auto as = guard::compare(b, now);
        CHECK(as.size() == 2 && as[0].key == "arp-spoof" && as[0].sev == Sev::Crit && as[1].key == "lan-new:AA:BB:CC:DD:EE:FF" && as[1].sev == Sev::Low && spoken(as));
    }
    {   // restore copies: only the loss of every copy that had stayed is told, once
        using Set = std::set<std::string>;
        guard::CopyWatch w;
        CHECK(!guard::copiesGone(w, Set{}, 100) && !guard::copiesGone(w, Set{"c1", "c2"}, 200));
        CHECK(!guard::copiesGone(w, std::nullopt, 5000));                 // Windows did not say: nothing is concluded
        CHECK(!guard::copiesGone(w, Set{"c2"}, 5000));                    // the oldest dropped for room
        const auto a = guard::copiesGone(w, Set{}, 5005);
        CHECK(a && a->key == "copies-gone" && a->sev == Sev::High && spoken({*a}));
        CHECK(!guard::copiesGone(w, Set{}, 5010));
        CHECK(!guard::copiesGone(w, Set{"b"}, 6000) && !guard::copiesGone(w, Set{}, 6600));   // a backup's copy of ten minutes
    }
    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
