// The link check's rules one by one (the phone's own cases), with a small pack built here: each test fails if its rule
// is weakened. The whole check is compared with the phone's UrlCheck.kt on the benchmark links by the CI job "parity".
#include "horus/url.h"
#include "lang.h"

#include <cstdio>
#include <string>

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
    // every signal in the three languages
    bool all = true;
    for (const char* u : {"https://nbe-eg.verify-account.top/login", "https://evil-login.top/a", "http://203.0.113.9/x.exe", "https://login-wallet-verify.pages.dev",
                          "https://bit.ly/abc", "https://www.nbe.com.eg@evil.top/", "https://xn--nbe-5cd.com", "https://r2x9dw83.netlify.app", "https://example.com:8443/a.apk"})
        all = langs(url::check(u, pack)) && all;
    CHECK(all);
    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
