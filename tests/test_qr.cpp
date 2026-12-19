// The QR check: codes made by another encoder (python-qrcode) read back exactly, including an inverted code and a
// photo-like one; anything but a web address is never treated as a link (the phone's QrCheckTest).
#include "horus/qr.h"

#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus::qr;

static std::string readPgm(const char* name) {
    std::ifstream f(std::string(DATA) + "/qr/" + name + ".pgm", std::ios::binary);
    std::string magic;
    int w = 0, h = 0, mx = 0;
    f >> magic >> w >> h >> mx;
    f.get();
    std::vector<uint8_t> px(static_cast<size_t>(w) * h);
    f.read(reinterpret_cast<char*>(px.data()), static_cast<std::streamsize>(px.size()));
    return decode(px, w, h);
}

int main() {
    CHECK(readPgm("cib") == "https://www.cibeg.com/");
    CHECK(readPgm("scam") == "http://nbe-eg.verify-account.top/login?id=1");
    CHECK(readPgm("wifi") == "WIFI:T:WPA;S:Home;P:p@ss;;");
    CHECK(readPgm("arabic") == "مبروك! كسبت جايزة، كلمنا على 01012345678");
    CHECK(readPgm("instapay") == "https://instapay.eg");          // light on dark
    CHECK(readPgm("photo") == "https://fawry-gift.top/claim");    // scaled, rotated, blurred, grey paper, noise
    CHECK(decode(std::vector<uint8_t>(120 * 120, 255), 120, 120).empty());
    CHECK(decode(std::vector<uint8_t>(10), 0, 0).empty() && decode(std::vector<uint8_t>(10), 100, 100).empty());

    for (const char* s : {"https://instapay.eg", "HTTPS://WWW.CIBEG.COM", "nbe-eg.verify-account.top/login", "http://192.0.2.7/pay"}) {
        const auto p = classify(s);
        CHECK(p.kind == Kind::Link && !p.link.empty());
    }
    // security: these must never reach the link check or the browser as if they were web pages
    for (const char* s : {"javascript:alert(1)", "intent://scan/#Intent;scheme=zxing;end", "market://details?id=com.example.fakepay", "upi://pay?pa=x@bank",
                          "file:///sdcard/a.apk", "data:text/html,<script>x</script>", "content://media/1", "ms-settings:network"}) {
        const auto p = classify(s);
        if (p.kind != Kind::App) std::printf("  not an app link: %s\n", s);
        CHECK(p.kind == Kind::App && p.link.empty());
    }
    const auto a = classify("WIFI:T:WPA;S:Cafe Net;P:secret123;;");
    CHECK(a.kind == Kind::Wifi && a.wifiName == "Cafe Net" && !a.wifiOpen);
    const auto b = classify("WIFI:S:Free_WiFi;T:nopass;;");
    CHECK(b.wifiName == "Free_WiFi" && b.wifiOpen);
    CHECK(classify("WIFI:S:NoType;;").wifiOpen && classify("WIFI:T:WPA;S:a\\;b;P:x;;").wifiName == "a;b");
    CHECK(classify("tel:+201012345678").kind == Kind::Phone && classify("tel:+201012345678").text == "+201012345678");
    CHECK(classify("SMSTO:9999:STOP").kind == Kind::Sms && classify("mailto:support@horusict.com").kind == Kind::Email);
    CHECK(classify("مبروك كسبت جايزة كلمنا").kind == Kind::Text && classify("localhost:8080").kind == Kind::Text);
    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
