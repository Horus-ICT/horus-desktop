// QR decoding with quirc and the phone's classify(), rule by rule.
#include "horus/qr.h"
#include "horus/msg.h"

#include <algorithm>
#include <cstring>
#include <regex>

extern "C" {
#include "quirc/quirc.h"
}

namespace horus::qr {

namespace {
std::string decodeOnce(const std::vector<uint8_t>& grey, int w, int h) {
    quirc* q = quirc_new();
    if (!q) return {};
    std::string out;
    if (quirc_resize(q, w, h) >= 0) {
        uint8_t* img = quirc_begin(q, nullptr, nullptr);
        std::memcpy(img, grey.data(), static_cast<size_t>(w) * static_cast<size_t>(h));
        quirc_end(q);
        for (int i = 0; i < quirc_count(q) && out.empty(); ++i) {
            quirc_code code;
            quirc_data data;
            quirc_extract(q, i, &code);
            quirc_decode_error_t err = quirc_decode(&code, &data);
            if (err == QUIRC_ERROR_DATA_ECC) {   // a mirrored code
                quirc_flip(&code);
                err = quirc_decode(&code, &data);
            }
            if (err == QUIRC_SUCCESS) out.assign(reinterpret_cast<const char*>(data.payload), static_cast<size_t>(data.payload_len));
        }
    }
    quirc_destroy(q);
    return out;
}
std::string lowerAscii(std::string s) {
    for (auto& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return s;
}
std::string trim(const std::string& s) {
    const auto a = s.find_first_not_of(" \t\r\n\f\v");
    if (a == std::string::npos) return {};
    return s.substr(a, s.find_last_not_of(" \t\r\n\f\v") - a + 1);
}
/** The first n code points of UTF-8 text (take(4000)). */
std::string take(const std::string& s, size_t n) {
    size_t cps = 0, i = 0;
    while (i < s.size() && cps < n) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        i += c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : 4;
        ++cps;
    }
    return s.substr(0, std::min(i, s.size()));
}
/** A Wi-Fi field (S, T, P...) from WIFI:..., with \; and \\ escapes undone. */
std::string field(const std::string& body, const std::string& key, bool& found) {
    found = false;
    for (size_t i = 0; i + key.size() + 1 <= body.size(); ++i) {
        const bool start = i == 0 || body[i - 1] == ';' || body[i - 1] == ':';
        if (!start || lowerAscii(body.substr(i, key.size())) != lowerAscii(key) || body[i + key.size()] != ':') continue;
        std::string v;
        for (size_t j = i + key.size() + 1; j < body.size(); ++j) {
            if (body[j] == '\\' && j + 1 < body.size()) { v += body[++j]; continue; }
            if (body[j] == ';') break;
            v += body[j];
        }
        found = true;
        return v;
    }
    return {};
}
}  // namespace

std::string decode(const std::vector<uint8_t>& grey, int width, int height) {
    if (width <= 0 || height <= 0 || grey.size() < static_cast<size_t>(width) * static_cast<size_t>(height)) return {};
    std::string s = decodeOnce(grey, width, height);
    if (!s.empty()) return s;
    std::vector<uint8_t> inv(grey.begin(), grey.begin() + static_cast<long>(width) * height);
    for (auto& p : inv) p = static_cast<uint8_t>(255 - p);
    return decodeOnce(inv, width, height);
}

Payload classify(const std::string& raw) {
    Payload p;
    const std::string t = take(trim(raw), 4000);
    const std::string low = lowerAscii(t);
    p.text = t;
    if (low.compare(0, 5, "wifi:") == 0) {
        bool hasT = false, hasS = false;
        const std::string body = t.substr(5);
        std::string type = field(body, "T", hasT);
        for (auto& c : type) if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 32);
        p.kind = Kind::Wifi;
        p.wifiName = field(body, "S", hasS);
        p.wifiOpen = type.empty() || type == "NOPASS";
        return p;
    }
    auto after = [&](size_t n) { return trim(t.substr(n)); };
    if (low.compare(0, 4, "tel:") == 0) { p.kind = Kind::Phone; p.text = after(4); return p; }
    if (low.compare(0, 6, "smsto:") == 0 || low.compare(0, 4, "sms:") == 0) { p.kind = Kind::Sms; p.text = after(t.find(':') + 1); return p; }
    if (low.compare(0, 7, "mailto:") == 0 || low.compare(0, 7, "matmsg:") == 0) { p.kind = Kind::Email; p.text = after(t.find(':') + 1); return p; }
    static const std::regex schemeRx(R"(^([a-zA-Z][a-zA-Z0-9+.\-]*):)");
    static const std::regex hostPort(R"(^[a-zA-Z0-9.\-]+:\d)");
    std::smatch m;
    if (std::regex_search(t, m, schemeRx)) {
        const std::string scheme = lowerAscii(m[1].str());
        if (scheme != "http" && scheme != "https" && t.find(' ') == std::string::npos && !std::regex_search(t, hostPort)) {
            p.kind = Kind::App;
            p.scheme = scheme;
            return p;
        }
    }
    const std::string link = horus::links::extract(t);
    // a code that is only an address (most QR codes) is a link; an address inside words is still a link, and the
    // words are read by the message check as well
    if (!link.empty()) { p.kind = Kind::Link; p.link = link; return p; }
    p.kind = Kind::Text;
    return p;
}

const char* kindName(Kind k) {
    switch (k) {
        case Kind::Link: return "link";
        case Kind::Wifi: return "wifi";
        case Kind::Phone: return "phone";
        case Kind::Sms: return "sms";
        case Kind::Email: return "email";
        case Kind::App: return "app";
        default: return "text";
    }
}

}  // namespace horus::qr
