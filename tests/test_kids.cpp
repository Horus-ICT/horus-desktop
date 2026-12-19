// Kids mode: each way around a filter on its own, and a well set-up child's PC that must stay quiet.
#include "horus/kids.h"
#include "lang.h"

#include <cstdio>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;

static std::string keys(const std::vector<Finding>& fs) {
    std::string s;
    for (const auto& f : fs) s += f.key + "|";
    return s;
}

int main() {
    kids::State good;
    good.childAccount = "Jannat";
    good.dnsServers = {"185.228.168.168", "185.228.169.168"};
    good.apps = {{"Google Chrome", "131", "Google LLC", ""}, {"Minecraft Launcher", "1", "Mojang", ""}};
    good.browserDns = {{"Chrome", "secure", "https://doh.cleanbrowsing.org/doh/family-filter{?dns}"}, {"Edge", "off", ""}};
    CHECK(kids::check(good).empty());

    auto s = good;
    s.childIsAdmin = true;
    CHECK(keys(kids::check(s)) == "kids-admin|");
    s = good;
    s.apps.push_back({"Psiphon 3", "3.1", "Psiphon Inc.", ""});
    s.apps.push_back({"Tor Browser", "14.0", "", ""});
    const auto b = kids::check(s);
    CHECK(keys(b) == "kids-bypass-apps|" && b[0].evidence.size() == 2 && b[0].sev == Sev::High);
    s = good;
    s.dnsServers = {"192.168.1.1"};
    CHECK(keys(kids::check(s)) == "kids-no-family-dns|");
    s = good;
    s.dnsServers = {"8.8.8.8", "1.1.1.3"};   // one family server is enough
    CHECK(kids::check(s).empty());
    s = good;
    s.browserDns = {{"Firefox", "2", "https://mozilla.cloudflare-dns.com/dns-query"}};
    CHECK(keys(kids::check(s)) == "kids-browser-dns|");
    s = good;
    s.browserDns = {{"Edge", "automatic", ""}};
    CHECK(keys(kids::check(s)) == "kids-browser-dns|");
    CHECK(kids::familyDns("208.67.222.123") && kids::familyDns("2606:4700:4700::1113") && !kids::familyDns("8.8.8.8"));

    kids::State all;
    all.childIsAdmin = true;
    all.childAccount = "Seif";
    all.dnsServers = {"8.8.8.8"};
    all.apps = {{"NordVPN", "7", "", ""}};
    all.browserDns = {{"Chrome", "secure", "https://dns.google/dns-query{?dns}"}};
    const auto a = kids::check(all);
    CHECK(a.size() == 4 && threeLanguages(a));
    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
