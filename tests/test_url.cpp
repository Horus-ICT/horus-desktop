// The link check's rules one by one (the phone's own cases), with a small pack built here: each test fails if its rule
// is weakened. The whole check is compared with the phone's UrlCheck.kt on the benchmark links by the CI job "parity".
#include "horus/url.h"
#include "lang.h"

#include <cstdio>
#include <chrono>
#include <ctime>
#include <map>
#include <string>
#include <vector>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;

static std::string hex(const std::array<uint8_t, 32>& d) {
    static const char* x = "0123456789abcdef";
    std::string s;
    for (auto b : d) { s += x[b >> 4]; s += x[b & 15]; }
    return s;
}
/** A Bloom filter holding [items], built the way horus-intel builds them. */
static intel::Bloom bloom(std::initializer_list<const char*> items) {
    intel::Bloom b;
    b.m = 8192;
    b.k = 7;
    b.bits.assign(b.m / 8, '\0');
    for (const char* it : items) {
        const auto d = intel::sha256(it);
        uint64_t h1 = 0, h2 = 0;
        for (int i = 0; i < 8; ++i) { h1 = (h1 << 8) | d[i]; h2 = (h2 << 8) | d[8 + i]; }
        for (int i = 0; i < b.k; ++i) {
            const uint64_t j = (h1 % b.m + static_cast<uint64_t>(i) * (h2 % b.m)) % b.m;
            b.bits[j >> 3] = static_cast<char>(static_cast<uint8_t>(b.bits[j >> 3]) | (1u << (j & 7)));
        }
    }
    return b;
}
static bool hasSignal(const url::Result& r, const char* level, const char* enPart) {
    for (const auto& s : r.signals) if (s.level == level && s.text.en.find(enPart) != std::string::npos) return true;
    return false;
}
static bool langs(const url::Result& r) {
    bool ok = true;
    for (const auto& s : r.signals) ok = threeLanguages(s.text, "link " + s.level) && s.text.eg != s.text.ar && ok;
    return ok;
}

int main() {
    // SHA-256 known answers (FIPS 180-2) and the Bloom filter
    CHECK(hex(intel::sha256("abc")) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(hex(intel::sha256("")) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(hex(intel::sha256(std::string(1000, 'a'))) == "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3");
    const auto bl = bloom({"evil-login.top", "nbe-eg.xyz"});
    CHECK(bl.has("evil-login.top") && bl.has("nbe-eg.xyz") && !bl.has("google.com"));
    // popular.bin is used only when it is exactly the file the signed pack describes
    {
        const std::string sha = hex(intel::sha256(bl.bits));
        CHECK(intel::popularFrom(sha, bl.m, bl.k, bl.bits).has("evil-login.top"));
        std::string changed = bl.bits;
        changed[10] = static_cast<char>(changed[10] ^ 1);
        CHECK(intel::popularFrom(sha, bl.m, bl.k, changed).m == 0);                // one bit changed
        CHECK(intel::popularFrom(sha, bl.m + 8, bl.k, bl.bits).m == 0);            // size does not match m
        CHECK(intel::popularFrom(sha, bl.m, 0, bl.bits).m == 0 && intel::popularFrom(sha, bl.m, 33, bl.bits).m == 0);
        CHECK(intel::popularFrom(sha.substr(1), bl.m, bl.k, bl.bits).m == 0);      // not a SHA-256
    }

    // punycode, as Java's IDN does it
    CHECK(url::toAscii("bücher.de") == "xn--bcher-kva.de" && url::toUnicode("xn--bcher-kva.de") == "bücher.de");
    CHECK(url::toAscii("пример.рф") == "xn--e1afmkfd.xn--p1ai");

    intel::Pack pack;
    pack.phishing = bloom({"evil-login.top", "pages.dev", "abuse-me.github.io", "github.io"});
    pack.popular = bloom({"wikipedia.org", "cnn.com"});
    pack.c2DomainTags["c2.example.net"] = "AsyncRAT";
    pack.c2IpTags["203.0.113.9"] = "Cobalt Strike";
    pack.malwareUrls = {"files.bad.ru/x.exe"};
    pack.communityDomains = {"scam-reported.com"};

    auto v = [&](const char* u) { return url::check(u, pack).verdict; };
    // what the phone calls trusted: official and well-known sites
    CHECK(v("https://www.nbe.com.eg/login") == "trusted");
    CHECK(v("https://www.google.com") == "trusted");
    CHECK(v("cnn.com/world") == "trusted");                 // popular list
    CHECK(v("https://some-small-shop.com") == "unknown");    // never vouched for
    // lists in the signed pack
    CHECK(hasSignal(url::check("https://evil-login.top/a", pack), "bad", "phishing lists") && v("https://evil-login.top/a") == "danger");
    CHECK(hasSignal(url::check("https://x.c2.example.net", pack), "bad", "command server (AsyncRAT)"));
    CHECK(hasSignal(url::check("http://203.0.113.9/", pack), "bad", "command server (Cobalt Strike)"));
    CHECK(hasSignal(url::check("http://files.bad.ru/x.exe", pack), "bad", "exact link is listed in URLhaus"));
    CHECK(hasSignal(url::check("http://files.bad.ru/other", pack), "bad", "1 links listed in URLhaus"));
    CHECK(hasSignal(url::check("https://scam-reported.com", pack), "bad", "users reported"));
    CHECK(v("https://abuse-me.github.io/") == "danger");     // a user's page on a platform the list carries
    CHECK(!hasSignal(url::check("https://github.io", pack), "bad", "phishing lists"));   // the platform itself is not
    // brands and look-alikes of Egyptian banks and wallets
    CHECK(v("https://nbe-eg.verify-account.top/login") == "danger");
    CHECK(hasSignal(url::check("https://cibegg.com", pack), "warn", "contains «CIB»"));
    CHECK(hasSignal(url::check("https://banquemlsr.com", pack), "warn", "Banque Misr"));
    CHECK(hasSignal(url::check("https://instapay.net", pack), "warn", "InstaPay"));
    CHECK(hasSignal(url::check("https://xn--nbe-5cd.com", pack), "warn", "non-Latin letters"));
    CHECK(url::lookAlike("fawry.secure-login.top").brand == "Fawry" && url::lookAlike("fawry.com").brand.empty() && url::lookAlike("range.com").brand.empty());
    CHECK(v("https://vodafone.de") != "danger");             // telecom names are real sites abroad
    // free hosting, short links, generated and brand names
    CHECK(hasSignal(url::check("https://login-wallet-verify.pages.dev", pack), "warn", "names itself"));
    CHECK(hasSignal(url::check("https://instagram-help.vercel.app", pack), "warn", "carries the name «instagram»"));
    CHECK(hasSignal(url::check("https://kuc0in-x.gitbook.io", pack), "warn", "«kucoin»"));
    CHECK(hasSignal(url::check("https://r2x9dw83.netlify.app", pack), "warn", "machine-made"));
    CHECK(hasSignal(url::check("https://bit.ly/abc", pack), "note", "short link"));
    CHECK(hasSignal(url::check("https://docs.google.com/forms/x", pack), "note", "anyone can publish"));
    CHECK(v("https://docs.google.com/forms/x") != "trusted");
    CHECK(hasSignal(url::check("https://accounts.binance.login-auth.com", pack), "warn", "puts «binance» at the start"));
    // the address itself
    CHECK(hasSignal(url::check("http://192.168.1.10/admin", pack), "warn", "bare IP"));
    CHECK(hasSignal(url::check("https://www.nbe.com.eg@evil.top/", pack), "warn", "@ before the site name"));
    CHECK(hasSignal(url::check("https://a.b.c.d.e.example.com", pack), "warn", "unusually long"));
    CHECK(hasSignal(url::check("https://x.top", pack), "note", ".top ending"));
    CHECK(hasSignal(url::check("https://example.com:8443/", pack), "note", "unusual port (8443)"));
    CHECK(hasSignal(url::check("http://example.com/", pack), "note", "not encrypted"));
    CHECK(hasSignal(url::check("https://example.com/app.apk", pack), "warn", "Android app (APK)"));
    CHECK(hasSignal(url::check("https://example.com/setup.exe", pack), "warn", "program file (.exe)"));
    CHECK(hasSignal(url::check("https://example.com/2513501.doc/18a80a/abc", pack), "warn", "shared document"));
    CHECK(!url::check("javascript:alert(1)", pack).ok && !url::check("", pack).ok);
    CHECK(hasSignal(url::check("https://banque-misr-eg.top", pack), "warn", "contains «Banque Misr»"));   // the English text names the brand in English
    // a link inside a message is found first
    CHECK(url::check("ادخل على nbe-eg.verify-account.top/login دلوقتي", pack).domain == "verify-account.top");
    // ---- online: a stand-in network that records every request
    struct FakeNet : url::Net {
        std::map<std::string, std::vector<std::string>> dns;
        std::map<std::string, Response> web;   // "METHOD url"
        mutable std::vector<std::string> asked;
        std::vector<std::string> resolve(const std::string& h) const override { auto it = dns.find(h); return it == dns.end() ? std::vector<std::string>{} : it->second; }
        Response request(const std::string& m, const std::string& u, const std::string&, size_t, bool) const override {
            asked.push_back(m + " " + u);
            auto it = web.find(m + " " + u);
            return it == web.end() ? Response{} : it->second;
        }
    };
    auto rdap = [](int daysAgo) {
        const auto now = std::chrono::system_clock::now() - std::chrono::hours(24 * daysAgo);
        const std::time_t t = std::chrono::system_clock::to_time_t(now);
        char d[16];
        std::strftime(d, sizeof d, "%Y-%m-%d", std::gmtime(&t));
        return std::string("{\"events\":[{\"eventAction\":\"registration\",\"eventDate\":\"") + d + "T00:00:00Z\"}]}";
    };
    // the local-target guard: private, loopback, link-local, carrier-NAT, unique-local, mapped; public stays public
    CHECK(url::privateAddress("192.168.1.1") && url::privateAddress("10.2.3.4") && url::privateAddress("172.20.0.1") && url::privateAddress("127.0.0.1"));
    CHECK(url::privateAddress("169.254.1.1") && url::privateAddress("100.64.0.1") && url::privateAddress("0.0.0.0") && url::privateAddress("224.0.0.1"));
    CHECK(url::privateAddress("::1") && url::privateAddress("fe80::1") && url::privateAddress("fd00::5") && url::privateAddress("::ffff:192.168.0.1") && url::privateAddress("not an ip"));
    CHECK(!url::privateAddress("8.8.8.8") && !url::privateAddress("172.32.0.1") && !url::privateAddress("2606:4700::1111") && !url::privateAddress("100.128.0.1"));
    {
        FakeNet n;
        n.dns["short.example"] = {"93.184.216.34"};
        n.dns["router.example"] = {"192.168.1.1"};
        n.web["HEAD https://short.example/x"] = {true, 302, true, "http://router.example/admin", "", ""};
        const auto r = url::check("https://short.example/x", pack, &n);
        CHECK(r.reach == "local" && r.chain.size() == 2 && hasSignal(r, "warn", "local network"));
        bool touchedRouter = false;
        for (const auto& q : n.asked) touchedRouter = touchedRouter || q.find("router.example") != std::string::npos;
        CHECK(!touchedRouter);   // never connected to the private address, not even for its age or page
        CHECK(url::targetKind("printer.local", n) == "local" && url::targetKind("nowhere.example", n) == "unresolved");
    }
    {
        // a short link that redirects to a young look-alike page asking for the NBE password: danger, with the page's own words
        FakeNet n;
        n.dns["bit.ly"] = {"67.199.248.10"};
        n.dns["nbe-secure.top"] = {"203.0.113.50"};
        n.web["HEAD https://bit.ly/abc"] = {true, 301, true, "https://nbe-secure.top/login", "", ""};
        n.web["HEAD https://nbe-secure.top/login"] = {true, 200, false, "", "text/html", ""};
        n.web["GET https://rdap.org/domain/nbe-secure.top"] = {true, 200, false, "", "application/rdap+json", rdap(5)};
        n.web["GET https://nbe-secure.top/login"] = {true, 200, false, "", "text/html; charset=utf-8",
            "<html><title>البنك الأهلي المصري</title><body><form><input name=user><input type=\"password\" name=pw></form></body></html>"};
        const auto r = url::check("https://bit.ly/abc", pack, &n);
        CHECK(r.reach == "ok" && r.finalUrl == "https://nbe-secure.top/login" && r.ageDays == 5 && r.pageRead);
        CHECK(hasSignal(r, "warn", "registered only 5 days ago") && hasSignal(r, "bad", "presents itself as «NBE» and asks for a password") && hasSignal(r, "note", "redirects you"));
        CHECK(r.verdict == "danger" && langs(r));
    }
    {
        // a popular site registered last month is not called trusted; an old one is
        FakeNet n;
        n.dns["cnn.com"] = {"151.101.1.67"};
        n.web["HEAD https://cnn.com"] = {true, 200, false, "", "text/html", ""};
        n.web["GET https://rdap.org/domain/cnn.com"] = {true, 200, false, "", "", rdap(40)};
        CHECK(url::check("https://cnn.com", pack, &n).verdict == "unknown");
        n.web["GET https://rdap.org/domain/cnn.com"] = {true, 200, false, "", "", rdap(9000)};
        CHECK(url::check("https://cnn.com", pack, &n).verdict == "trusted");
        n.dns.erase("cnn.com");
        const auto down = url::check("https://cnn.com", pack, &n);
        CHECK(down.reach == "unreachable" && hasSignal(down, "note", "did not answer"));
    }
    // reading a page: a card form, a code field, a brand only in a footer link does not count
    {
        const auto card = url::readPage("<form><input autocomplete=cc-number></form>");
        const auto code = url::readPage("<form><input autocomplete=one-time-code></form>");
        const auto fb = url::readPage("<html><body>shop<footer><a href=x>Facebook</a></footer><input type=password></body></html>");
        CHECK(card.card && !card.password && code.code && fb.password && fb.brand.empty());
        CHECK(url::readPage("<title>Vodafone Cash</title><form><input type=password></form>").brand == "Vodafone");
        CHECK(url::ageFromRdap("{\"events\":[]}") == -1 && url::ageFromRdap("not json") == -1);
    }
    // every signal in the three languages
    bool all = true;
    for (const char* u : {"https://nbe-eg.verify-account.top/login", "https://evil-login.top/a", "http://203.0.113.9/x.exe", "https://login-wallet-verify.pages.dev",
                          "https://bit.ly/abc", "https://www.nbe.com.eg@evil.top/", "https://xn--nbe-5cd.com", "https://r2x9dw83.netlify.app", "https://example.com:8443/a.apk"})
        all = langs(url::check(u, pack)) && all;
    CHECK(all);
    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
