// Unit tests for horus::dataleak (hosts hijack, proxy/PAC, remote-access tools, risky browser extensions).
#include "horus/dataleak.h"
#undef NDEBUG   // the checks must run in Release builds too (CI builds Release)
#include <cassert>
#include <cstdio>

int main() {
    // 1. Clean snapshot passes 4/4
    {
        horus::dataleak::Snapshot s;
        s.hostsText = "# comment\n127.0.0.1 localhost\n0.0.0.0 ads.example.com\n::1 localhost\n";
        s.runningProcs = {"explorer.exe", "chrome.exe", "HorusShield.exe"};
        s.extensions = {{"Chrome", "abc", "Safe Theme", R"({"name":"Safe","permissions":["storage"]})"}};
        const auto r = horus::dataleak::evaluate(s);
        assert(r.verdict == "clean");
        assert(r.checksPassed == 4 && r.checksTotal == 4);
        assert(r.issues.empty());
    }

    // 2. Banking hosts hijack + active AnyDesk + Proxy + Risky extension -> danger
    {
        horus::dataleak::Snapshot s;
        s.hostsText = "185.10.20.30 www.nbe.com.eg\n";
        s.proxyEnabled = true;
        s.proxyServer = "10.0.0.5:8080";
        s.runningProcs = {"AnyDesk.exe", "explorer.exe"};
        s.extensions = {{"Edge", "xyz", "Free Coupon", R"({"permissions":["<all_urls>","cookies"]})"}};
        const auto r = horus::dataleak::evaluate(s);
        assert(r.verdict == "danger");
        assert(r.checksPassed == 0);
        assert(r.issues.size() == 4);
        assert(r.issues[0].id == "hosts-hijack" && r.issues[0].sev == "high");
        assert(r.issues[1].id == "proxy-active" && r.issues[1].sev == "high");
        assert(r.issues[2].id == "remote-tools" && r.issues[2].sev == "high");
        assert(r.issues[3].id == "risky-extensions" && r.issues[3].sev == "med");
    }

    // 3. Risky extension only -> warn
    {
        horus::dataleak::Snapshot s;
        s.extensions = {{"Chrome", "id1", "Helper", R"({"host_permissions":["*://*/*"],"permissions":["webRequest"]})"}};
        const auto r = horus::dataleak::evaluate(s);
        assert(r.verdict == "warn");
        assert(r.checksPassed == 3);
        assert(r.issues.size() == 1);
    }

    std::puts("test_dataleak: all assertions passed");
    return 0;
}
