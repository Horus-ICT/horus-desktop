// Network settings: hosts/proxy, C2 contact (with the pack's C2 lists), weak Wi-Fi, trusted roots.
#include "lang.h"
#include "horus/net.h"

#include <cstdio>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;
using namespace horus::net;

int main() {
    State clean;
    clean.hosts = {"127.0.0.1 localhost", "::1   localhost"};
    clean.proxyServer = "10.0.0.1:8080";                 // set but switched off
    clean.dnsCache = {"www.google.com", "login.microsoftonline.com.", "eg"};
    clean.connections = {{"chrome.exe", "142.250.0.1", 443}};
    clean.wifiAvailable = true;
    clean.wifi = {{"Home", "WPA2PSK", "AES", "auto"}, {"Cafe", "open", "none", "manual"}};
    clean.roots = {{"LocalMachine\\Root", "CN=DigiCert Global Root G2, O=DigiCert Inc", "CN=DigiCert Global Root G2, O=DigiCert Inc", "AAAA", "", "", true, false},
                   {"LocalMachine\\Root", "CN=Microsoft Root Certificate Authority 2011", "CN=Microsoft Root Certificate Authority 2011", "BBBB", "", "", false, true}};

    auto pack = intel::parse(R"({"schema":1,"generatedAt":"x","c2":{"domains":[{"d":"copy9.com","src":"Echap","tag":"TheTruthSpy"},{"d":"evil.example","src":"ThreatFox","tag":"AsyncRAT"}],
                                 "ips":[{"ip":"69.64.74.239","src":"Echap","tag":"TheTruthSpy"}]}})");
    CHECK(pack.c2Domains.size() == 2 && pack.c2Ips.size() == 1);

    CHECK(checkRedirect(clean).empty());
    CHECK(checkC2(clean, pack).empty());
    CHECK(checkWifi(clean).empty());
    CHECK(checkRoots(clean).empty());

    State bad = clean;
    bad.hosts.push_back("185.10.10.10 www.banquemisr.com");
    bad.proxyEnable = true;
    bad.autoConfigUrl = "http://wpad.example/proxy.pac";
    auto r = checkRedirect(bad);
    CHECK(threeLanguages(r));
    CHECK(r.size() == 1 && r[0].evidence.size() == 3 && r[0].evidence[0] == "hosts: 185.10.10.10 www.banquemisr.com");

    bad.dnsCache = {"api.copy9.com.", "Copy9.com", "notcopy9.com", "evil.example"};
    bad.connections.push_back({"svch0st.exe", "69.64.74.239", 443});
    auto c = checkC2(bad, pack);
    CHECK(threeLanguages(c));
    CHECK(c.size() == 1 && c[0].sev == Sev::Crit && c[0].ioc);
    if (c.size() == 1) {
        CHECK(c[0].evidence.size() == 4);   // the connection, api.copy9.com (by its parent), Copy9.com (any case), evil.example; not notcopy9.com
        CHECK(c[0].evidence[0] == "Connection: svch0st.exe -> 69.64.74.239:443  (TheTruthSpy, Echap)");
        CHECK(c[0].evidence[1] == "DNS: api.copy9.com  (matches copy9.com, TheTruthSpy, Echap)");
    }
    CHECK(checkC2(bad, intel::Pack{}).empty());

    bad.wifi.push_back({"Old", "WPA2PSK", "TKIP", "auto"});
    bad.wifi.push_back({"Guest", "open", "none", "auto"});
    auto w = checkWifi(bad);
    CHECK(threeLanguages(w));
    CHECK(w.size() == 1 && w[0].evidence.size() == 2);

    // roots: a fake "DigiCert" not in the program is caught (v0.7 passed it by name); localhost and an Egyptian e-signature root are low
    bad.roots.push_back({"LocalMachine\\Root", "CN=DigiCert Trusted Root G9", "CN=DigiCert Trusted Root G9", "CCCC", "2026-12-01", "2036-12-01", false, false});
    bad.roots.push_back({"CurrentUser\\Root", "CN=localhost", "CN=localhost", "DDDD", "", "", false, false});
    bad.roots.push_back({"LocalMachine\\Root", "CN=Egypt Trust Sealing CA, OU=National ID 29001010101010, E=a@b.eg", "CN=Egypt Trust Sealing CA, OU=National ID 29001010101010, E=a@b.eg", "EEEE", "", "", false, false});
    bad.roots.push_back({"LocalMachine\\Root", "CN=shop.example", "CN=Some Issuing CA", "FFFF", "", "2020-01-01", false, false});
    auto rt = checkRoots(bad);
    CHECK(threeLanguages(rt));
    CHECK(rt.size() == 4);
    if (rt.size() == 4) {
        CHECK(rt[0].key == "cert:CCCC" && rt[0].sev == Sev::Med);
        CHECK(rt[1].sev == Sev::Low && rt[2].sev == Sev::Low && rt[3].sev == Sev::Low);
        CHECK(rt[2].evidence[1].find("National ID") == std::string::npos && rt[2].evidence[1].find("@") == std::string::npos);
    }
    // without Windows' list: v0.7's name rule, and the finding says so
    State noList = clean;
    noList.roots = {{"LocalMachine\\Root", "CN=Horus Test Root", "CN=Horus Test Root", "1111", "", "", std::nullopt, false},
                    {"LocalMachine\\Root", "CN=GlobalSign Root CA", "CN=GlobalSign Root CA", "2222", "", "", std::nullopt, false}};
    auto nl = checkRoots(noList);
    CHECK(threeLanguages(nl));
    CHECK(nl.size() == 1 && nl[0].evidence.back().rfind("Judged by name", 0) == 0);

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
