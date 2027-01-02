// Link check without the network, ported rule by rule from horus-mobile UrlCheck.kt (check(..., online = false)),
// so a link gets the same verdict on the phone and on the PC. The lists are the phone's own, copied as they are; the
// CI job "parity" builds the phone's UrlCheck.kt and requires the same verdict on every benchmark link.
#include "horus/url.h"
#include "horus/msg.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <map>
#include <nlohmann/json.hpp>
#include <regex>
#include <set>
#include <utility>

namespace horus::url {

namespace {

using U = std::u32string;

U dec(const std::string& s) {
    U out;
    for (size_t i = 0; i < s.size();) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        char32_t cp;
        size_t n;
        if (c < 0x80) { cp = c; n = 1; }
        else if ((c >> 5) == 0x6) { cp = c & 0x1F; n = 2; }
        else if ((c >> 4) == 0xE) { cp = c & 0x0F; n = 3; }
        else if ((c >> 3) == 0x1E) { cp = c & 0x07; n = 4; }
        else { out.push_back(0xFFFD); ++i; continue; }
        if (i + n > s.size()) { out.push_back(0xFFFD); break; }
        for (size_t k = 1; k < n; ++k) cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3F);
        out.push_back(cp);
        i += n;
    }
    return out;
}
std::string enc(const U& u) {
    std::string out;
    for (char32_t c : u) {
        if (c < 0x80) out += static_cast<char>(c);
        else if (c < 0x800) { out += static_cast<char>(0xC0 | (c >> 6)); out += static_cast<char>(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) { out += static_cast<char>(0xE0 | (c >> 12)); out += static_cast<char>(0x80 | ((c >> 6) & 0x3F)); out += static_cast<char>(0x80 | (c & 0x3F)); }
        else { out += static_cast<char>(0xF0 | (c >> 18)); out += static_cast<char>(0x80 | ((c >> 12) & 0x3F)); out += static_cast<char>(0x80 | ((c >> 6) & 0x3F)); out += static_cast<char>(0x80 | (c & 0x3F)); }
    }
    return out;
}
char32_t lowerCp(char32_t c) {
    if (c >= 'A' && c <= 'Z') return c + 32;
    if (c >= 0xC0 && c <= 0xDE && c != 0xD7) return c + 32;
    if (c >= 0x100 && c <= 0x17F && c != 0x130 && c != 0x131 && c != 0x138 && c != 0x149 && c != 0x17F) {
        // Latin Extended-A alternates upper/lower, with a shift at 0x139..0x148 and 0x179..0x17E
        const bool odd = (c >= 0x139 && c <= 0x148) || (c >= 0x179 && c <= 0x17E);
        if (odd ? (c % 2 == 1) : (c % 2 == 0)) return c + 1;
        return c;
    }
    if (c >= 0x391 && c <= 0x3A9 && c != 0x3A2) return c + 32;
    if (c >= 0x410 && c <= 0x42F) return c + 32;
    if (c >= 0x400 && c <= 0x40F) return c + 80;
    return c;
}
std::string lower(const std::string& s) {
    U u = dec(s);
    for (auto& c : u) c = lowerCp(c);
    return enc(u);
}
bool starts(const std::string& s, const std::string& p) { return s.size() >= p.size() && s.compare(0, p.size(), p) == 0; }
bool ends(const std::string& s, const std::string& p) { return s.size() >= p.size() && s.compare(s.size() - p.size(), p.size(), p) == 0; }
std::vector<std::string> split(const std::string& s, const std::string& seps) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (seps.find(c) != std::string::npos) { out.push_back(cur); cur.clear(); }
        else cur += c;
    }
    out.push_back(cur);
    return out;
}
std::vector<std::string> nonEmpty(std::vector<std::string> v) {
    v.erase(std::remove_if(v.begin(), v.end(), [](const std::string& x) { return x.empty(); }), v.end());
    return v;
}
std::string join(const std::vector<std::string>& v, const std::string& sep) {
    std::string s;
    for (size_t i = 0; i < v.size(); ++i) s += (i ? sep : "") + v[i];
    return s;
}

// ---------------------------------------------------------------- punycode (RFC 3492)
constexpr uint32_t kBase = 36, kTmin = 1, kTmax = 26, kSkew = 38, kDamp = 700, kInitialBias = 72, kInitialN = 128;
uint32_t adapt(uint32_t delta, uint32_t numPoints, bool first) {
    delta = first ? delta / kDamp : delta / 2;
    delta += delta / numPoints;
    uint32_t k = 0;
    while (delta > ((kBase - kTmin) * kTmax) / 2) { delta /= kBase - kTmin; k += kBase; }
    return k + (kBase - kTmin + 1) * delta / (delta + kSkew);
}
char digitChar(uint32_t d) { return static_cast<char>(d < 26 ? 'a' + d : '0' + (d - 26)); }
bool punyEncode(const U& in, std::string& out) {
    uint32_t n = kInitialN, delta = 0, bias = kInitialBias;
    size_t b = 0;
    for (char32_t c : in) if (c < 0x80) { out += static_cast<char>(c); ++b; }
    size_t h = b;
    if (b > 0) out += '-';
    while (h < in.size()) {
        uint32_t m = 0xFFFFFFFF;
        for (char32_t c : in) if (c >= n && c < m) m = c;
        if ((m - n) > (0xFFFFFFFF - delta) / (h + 1)) return false;
        delta += (m - n) * static_cast<uint32_t>(h + 1);
        n = m;
        for (char32_t c : in) {
            if (c < n && ++delta == 0) return false;
            if (c == n) {
                uint32_t q = delta;
                for (uint32_t k = kBase;; k += kBase) {
                    const uint32_t t = k <= bias ? kTmin : k >= bias + kTmax ? kTmax : k - bias;
                    if (q < t) break;
                    out += digitChar(t + (q - t) % (kBase - t));
                    q = (q - t) / (kBase - t);
                }
                out += digitChar(q);
                bias = adapt(delta, static_cast<uint32_t>(h + 1), h == b);
                delta = 0;
                ++h;
            }
        }
        ++delta;
        ++n;
    }
    return true;
}
bool punyDecode(const std::string& in, U& out) {
    uint32_t n = kInitialN, i = 0, bias = kInitialBias;
    const size_t dash = in.rfind('-');
    size_t pos = 0;
    if (dash != std::string::npos) {
        for (size_t j = 0; j < dash; ++j) { if (static_cast<unsigned char>(in[j]) >= 0x80) return false; out += static_cast<char32_t>(in[j]); }
        pos = dash + 1;
    }
    while (pos < in.size()) {
        const uint32_t oldi = i;
        uint32_t w = 1;
        for (uint32_t k = kBase;; k += kBase) {
            if (pos >= in.size()) return false;
            const char c = in[pos++];
            uint32_t d;
            if (c >= '0' && c <= '9') d = c - '0' + 26;
            else if (c >= 'a' && c <= 'z') d = c - 'a';
            else if (c >= 'A' && c <= 'Z') d = c - 'A';
            else return false;
            if (d > (0xFFFFFFFF - i) / w) return false;
            i += d * w;
            const uint32_t t = k <= bias ? kTmin : k >= bias + kTmax ? kTmax : k - bias;
            if (d < t) break;
            if (w > 0xFFFFFFFF / (kBase - t)) return false;
            w *= kBase - t;
        }
        const uint32_t len = static_cast<uint32_t>(out.size()) + 1;
        bias = adapt(i - oldi, len, oldi == 0);
        if (i / len > 0xFFFFFFFF - n) return false;
        n += i / len;
        i %= len;
        out.insert(out.begin() + i, static_cast<char32_t>(n));
        ++i;
    }
    return true;
}

// ---------------------------------------------------------------- the phone's lists (UrlCheck.kt, copied as they are)
struct Brand {
    std::string n;
    std::regex rx;
    std::vector<std::string> ok;
    int money;
};
const std::vector<Brand>& brands() {
    static const auto ic = std::regex::icase | std::regex::ECMAScript;
    static const std::vector<Brand> b = {
        {"البنك الأهلي المصري / NBE", std::regex(R"((^|[.\-])nbe([.\-]|$)|alahly|ahly-?bank|nbe-?egypt)", ic), {"nbe.com.eg", "alahlynet.com.eg"}, 2},
        {"بنك مصر / Banque Misr", std::regex(R"(banque-?misr|bm-?online)", ic), {"banquemisr.com"}, 2},
        {"CIB", std::regex(R"((^|[.\-])cib([.\-]|$)|cibeg|cib-?egypt)", ic), {"cibeg.com"}, 2},
        {"QNB", std::regex(R"((^|[.\-])qnb)", ic), {"qnb.com.eg", "qnbalahli.com", "qnb.com"}, 1},
        {"AAIB", std::regex(R"((^|[.\-])aaib([.\-]|$))", ic), {"aaib.com"}, 2},
        {"بنك القاهرة / Banque du Caire", std::regex(R"(banque-?du-?caire|bdc-?(online|mobile|egypt))", ic), {"bdc.com.eg", "banqueducaire.com", "bdconline.com.eg"}, 2},
        {"AlexBank", std::regex(R"(alex-?bank)", ic), {"alexbank.com"}, 2},
        {"InstaPay", std::regex(R"(insta-?pay)", ic), {"instapay.eg", "instapay.com.eg"}, 2},
        {"Vodafone", std::regex(R"(vodafone|vf-?cash)", ic), {"vodafone.com.eg", "vodafone.eg", "vodafone.com"}, 1},
        {"Orange", std::regex(R"(orange-?(cash|money|egypt|eg)([.\-]|$))", ic), {"orange.eg", "orange.com"}, 1},
        {"e& / Etisalat", std::regex(R"(etisalat|eand-?(egypt|money|cash))", ic), {"etisalat.eg", "eand.com.eg", "eand.com", "etisalat.com.eg"}, 1},
        {"WE / Telecom Egypt", std::regex(R"(telecom-?egypt|te-?data|we-?pay)", ic), {"te.eg", "telecomegypt.com", "tedata.net.eg", "tedata.net"}, 1},
        {"Fawry", std::regex(R"(fawry)", ic), {"fawry.com", "myfawry.com", "fawrypay.com"}, 2},
        {"valU", std::regex(R"((^|[.\-])valu([.\-]|$))", ic), {"valu.com.eg"}, 1},
        {"البريد المصري / Egypt Post", std::regex(R"(egypt-?post|egpost)", ic), {"egyptpost.gov.eg", "egyptpost.org", "egyptpost.com.eg"}, 2},
        {"Meeza", std::regex(R"(meeza)", ic), {"meezadigital.com.eg", "ebc.com.eg", "meeza.eg"}, 2},
        {"PayPal", std::regex(R"(paypa[l1])", ic), {"paypal.com", "paypal.me"}, 0},
        {"Facebook", std::regex(R"(facebook|faceb00k|fb-?login)", ic), {"facebook.com", "fb.com", "meta.com", "fb.me", "fb.watch"}, 0},
        {"WhatsApp", std::regex(R"(whats-?app)", ic), {"whatsapp.com", "whatsapp.net", "wa.me"}, 0},
        {"Microsoft", std::regex(R"(microsoft|office-?365|outlook-?(login|web)|onedrive)", ic),
         {"microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com", "office365.com", "sharepoint.com", "windows.net", "azure.com", "msn.com", "microsoft", "office365.us", "office.net"}, 0},
        {"Apple", std::regex(R"(apple-?id|(^|[.\-])icloud)", ic), {"apple.com", "icloud.com", "icloud-content.com", "apple-dns.net"}, 0},
        {"Netflix", std::regex(R"(netf[l1]ix)", ic), {"netflix.com"}, 0},
        {"DHL / Aramex / Bosta", std::regex(R"((^|[.\-])dhl([.\-]|$)|aramex|(^|[.\-])bosta([.\-]|$))", ic), {"dhl.com", "dhl.de", "aramex.com", "bosta.co"}, 0},
    };
    return b;
}
const std::vector<std::string> shorteners = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rb.gy", "shorturl.at", "goo.su", "ow.ly", "buff.ly", "t.ly", "tiny.cc", "rebrand.ly",
    "s.id", "v.gd", "lnkd.in", "goo.gl", "linktr.ee", "clck.ru", "surl.li", "urlz.fr", "qrfy.com", "qr.codes", "encurtador.dev", "shorturl.gg", "u.to"};
const std::vector<std::string> freeHosts = {"web.app", "firebaseapp.com", "pages.dev", "workers.dev", "github.io", "netlify.app", "vercel.app", "blogspot.com", "weebly.com",
    "wixsite.com", "000webhostapp.com", "glitch.me", "r2.dev", "ngrok-free.app", "ngrok.io", "duckdns.org", "trycloudflare.com", "herokuapp.com", "repl.co", "replit.app",
    "godaddysites.com", "webflow.io", "square.site", "sites.google.com", "forms.gle", "my.canva.site", "azurefd.net", "azurewebsites.net", "azurestaticapps.net", "gitbook.io",
    "gitlab.io", "framer.website", "framer.app", "bolt.host", "craftum.io", "dpdns.org", "ccwu.cc", "onrender.com", "fly.dev", "surge.sh", "carrd.co", "mystrikingly.com",
    "wordpress.com", "jimdosite.com", "weeblysite.com", "ipfs.io", "dweb.link", "w3s.link", "on-fleek.app", "4everland.app", "tilda.ws", "webnode.page", "site123.me",
    "softr.app", "typedream.app", "firebasestorage.app", "serv00.net", "jimdofree.com", "appspot.com", "hs-sites.com", "hs-sites-eu1.com", "webcindario.com", "genial.ly",
    "cloudapp.azure.com", "tw1.ru", "pp.ru", "ucoz.net", "narod.ru"};
const std::vector<std::string> wellKnown = {"google.com", "google.com.eg", "youtube.com", "facebook.com", "instagram.com", "whatsapp.com", "wikipedia.org", "microsoft.com",
    "live.com", "office.com", "apple.com", "amazon.com", "amazon.eg", "x.com", "twitter.com", "linkedin.com", "tiktok.com", "telegram.org", "netflix.com", "github.com",
    "gov.eg", "edu.eg", "youm7.com", "masrawy.com", "ahram.org.eg", "almasryalyoum.com", "jumia.com.eg", "noon.com", "talabat.com", "uber.com", "careem.com",
    "shahid.mbc.net", "anghami.com", "olx.com.eg", "dubizzle.com.eg"};
const std::vector<std::string> userContent = {"docs.google.com", "forms.google.com", "sites.google.com", "script.google.com", "storage.googleapis.com", "forms.office.com",
    "forms.microsoft.com", "1drv.ms", "notion.site", "linktr.ee", "bit.ly", "tinyurl.com", "wa.me", "t.me"};
const std::vector<std::string> sharedHosts = {"github.com", "raw.githubusercontent.com", "githubusercontent.com", "drive.google.com", "docs.google.com", "googleusercontent.com",
    "dropbox.com", "dropboxusercontent.com", "discord.com", "discordapp.com", "mediafire.com", "onedrive.live.com", "1drv.ms", "mega.nz", "gitlab.com", "bitbucket.org",
    "pastebin.com", "archive.org", "t.me", "amazonaws.com", "blob.core.windows.net", "sharepoint.com", "cloudflare-ipfs.com", "infura-ipfs.io", "gateway.pinata.cloud",
    "nftstorage.link"};
const std::vector<std::string> phishedNames = {"instagram", "facebook", "google", "gmail", "youtube", "amazon", "adobe", "microsoft", "hotmail", "icloud", "netflix", "spotify",
    "paypal", "binance", "coinbase", "kucoin", "exodus", "trezor", "ledger", "metamask", "opensea", "uniswap", "trustwallet", "blockchain", "xfinity", "comcast", "verizon",
    "fedex", "santander", "wellsfargo", "whatsapp", "telegram", "tiktok", "snapchat", "roblox", "dropbox", "wetransfer", "linkedin", "yahoo"};
const std::set<std::string> phishedShort = {"att", "aol", "ebay", "usps", "itau", "ups"};
const std::set<std::string> badTlds = {"zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "rest", "cam", "icu", "cfd", "sbs", "buzz", "quest", "monster",
    "cyou", "bond", "lol", "support", "live"};
const std::set<std::string> sld = {"com", "co", "net", "org", "gov", "edu", "ac", "sci", "eun", "mil", "info", "name"};
const std::regex& lureWords() {
    static const std::regex r(R"(log-?in|sign-?in|verif|account|secure|wallet|ledger|metamask|trezor|coinbase|binance|kucoin|seed|recover|unlock|appeal|support|billing|payment|invoice|refund|confirm|update|auth|webmail|outlook|office|docusign|document|delivery|parcel|bank|crypto|dapp|airdrop|claim|reward|bonus|voice-?message)",
                              std::regex::icase);
    return r;
}
const std::regex& docPath() {
    static const std::regex r(R"(\.(docx?|pdf|xlsx?|pptx?)/[^/]+/[^/]+)", std::regex::icase);
    return r;
}
const std::regex& ipv4() {
    static const std::regex r(R"(^\d{1,3}(\.\d{1,3}){3}$)");
    return r;
}
const std::vector<std::string>& officialDomains() {
    static const std::vector<std::string> v = [] {
        std::vector<std::string> o;
        for (const auto& b : brands()) o.insert(o.end(), b.ok.begin(), b.ok.end());
        return o;
    }();
    return v;
}
/** A brand's name for English text: "البنك الأهلي المصري / NBE" is "NBE". */
std::string enName(const std::string& n) {
    const auto p = n.find(" / ");
    return p == std::string::npos ? n : n.substr(p + 3);
}
bool in(const std::vector<std::string>& l, const std::string& x) { return std::find(l.begin(), l.end(), x) != l.end(); }

bool under(const std::string& h, const std::vector<std::string>& list) {
    for (const auto& it : list)
        if (h == it || ends(h, "." + it)) return true;
    static const std::regex blogspot(R"(\.blogspot\.[a-z.]{2,7}$)");
    return in(list, "blogspot.com") && std::regex_search(h, blogspot);
}
bool isIpHost(const std::string& h) { return std::regex_match(h, ipv4()) || h.find(':') != std::string::npos; }

std::string registrable(const std::string& h) {
    const auto l = nonEmpty(split(h, "."));
    if (l.size() <= 2) return h;
    const std::string two = l[l.size() - 2] + "." + l[l.size() - 1];
    auto last3 = [&] { return l[l.size() - 3] + "." + two; };
    if (in(freeHosts, two)) return last3();
    if (l.back().size() == 2 && sld.count(l[l.size() - 2])) return last3();
    return two;
}

// look-alike letters: Cyrillic/Greek letters, digits, rn for m
U skeleton(const std::string& label) {
    static const std::map<char32_t, char32_t> glyphs = {{U'а', 'a'}, {U'е', 'e'}, {U'о', 'o'}, {U'р', 'p'}, {U'с', 'c'}, {U'у', 'y'}, {U'х', 'x'}, {U'і', 'i'}, {U'ј', 'j'},
        {U'ѕ', 's'}, {U'ԁ', 'd'}, {U'ɡ', 'g'}, {U'һ', 'h'}, {U'ո', 'n'}, {U'ν', 'v'}, {U'α', 'a'}, {U'ο', 'o'}, {U'ι', 'i'}, {U'κ', 'k'}, {U'τ', 't'}, {U'ı', 'i'}, {U'ӏ', 'l'},
        {'0', 'o'}, {'1', 'l'}, {'3', 'e'}, {'4', 'a'}, {'5', 's'}, {'7', 't'}, {'8', 'b'}, {'@', 'a'}, {'$', 's'}};
    U x = dec(label);
    for (auto& c : x) {
        c = lowerCp(c);
        const auto g = glyphs.find(c);
        if (g != glyphs.end()) c = g->second;
    }
    auto replaceAll = [](U& s, const U& from, const U& to) {
        U out;
        for (size_t i = 0; i < s.size();) {
            if (s.compare(i, from.size(), from) == 0) { out += to; i += from.size(); }
            else out += s[i++];
        }
        s = out;
    };
    replaceAll(x, U"rn", U"m");
    replaceAll(x, U"vv", U"w");
    replaceAll(x, U"ii", U"u");
    return x;
}
size_t distance(const U& a, const U& b) {
    std::vector<std::vector<size_t>> d(a.size() + 1, std::vector<size_t>(b.size() + 1));
    for (size_t i = 0; i <= a.size(); ++i) d[i][0] = i;
    for (size_t j = 0; j <= b.size(); ++j) d[0][j] = j;
    for (size_t i = 1; i <= a.size(); ++i)
        for (size_t j = 1; j <= b.size(); ++j) {
            const size_t c = a[i - 1] == b[j - 1] ? 0 : 1;
            d[i][j] = std::min({d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c});
            if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) d[i][j] = std::min(d[i][j], d[i - 2][j - 2] + 1);
        }
    return d[a.size()][b.size()];
}
U u32(const std::string& s) { return dec(s); }

std::string namedBrand(const std::string& label) {
    for (const auto& t : nonEmpty(split(lower(label), "-_."))) {
        if (phishedShort.count(t)) return t;
        const U s = skeleton(t);
        for (const auto& n : phishedNames) {
            const U un = u32(n);
            if (s.size() >= un.size() && s.compare(0, un.size(), un) == 0) return n;
            const long ds = static_cast<long>(s.size()) - static_cast<long>(un.size());
            if (un.size() >= 7 && s.size() >= 6 && (ds >= -1 && ds <= 1) && distance(s, un) == 1) return n;
        }
    }
    return "";
}
std::string brandInSubdomain(const std::string& sub) {
    for (const auto& t : nonEmpty(split(lower(sub), ".-_"))) {
        if (phishedShort.count(t)) return t;
        const U s = skeleton(t);
        for (const auto& n : phishedNames)
            if (u32(n) == s) return n;
    }
    return "";
}
bool generatedName(const std::string& label) {
    static const std::regex six(R"(\d{6,})");
    for (const auto& t : split(lower(label), "-_.")) {
        if (std::regex_search(t, six)) return true;
        const U u = dec(t);
        size_t digits = 0, letters = 0, flips = 0;
        auto isDigit = [](char32_t c) { return c >= '0' && c <= '9'; };
        auto isLetter = [](char32_t c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0xC0; };
        for (size_t i = 0; i < u.size(); ++i) {
            digits += isDigit(u[i]);
            letters += isLetter(u[i]);
            if (i > 0 && isDigit(u[i - 1]) != isDigit(u[i])) ++flips;
        }
        if (u.size() >= 6 && digits >= 3 && letters >= 2 && flips >= 3) return true;
    }
    return false;
}

// ---------------------------------------------------------------- parsing an address as Java's URI/URL do for the phone
struct Address {
    std::string scheme, userInfo, host, path, query;
    int port = -1;
};
bool parse(std::string u, Address& a) {
    for (size_t p; (p = u.find(' ')) != std::string::npos;) u.replace(p, 1, "%20");
    const auto colon = u.find("://");
    if (colon == std::string::npos) return false;
    a.scheme = lower(u.substr(0, colon));
    std::string rest = u.substr(colon + 3);
    const auto endAuth = rest.find_first_of("/?#");
    std::string auth = rest.substr(0, endAuth);
    std::string tail = endAuth == std::string::npos ? "" : rest.substr(endAuth);
    if (const auto hash = tail.find('#'); hash != std::string::npos) tail.resize(hash);
    if (const auto q = tail.find('?'); q != std::string::npos) { a.query = tail.substr(q + 1); a.path = tail.substr(0, q); }
    else a.path = tail;
    if (const auto at = auth.rfind('@'); at != std::string::npos) { a.userInfo = auth.substr(0, at); auth = auth.substr(at + 1); }
    if (!auth.empty() && auth[0] == '[') {
        const auto close = auth.find(']');
        if (close == std::string::npos) return false;
        a.host = auth.substr(0, close + 1);
        if (close + 2 < auth.size() && auth[close + 1] == ':') a.port = std::atoi(auth.c_str() + close + 2);
    } else {
        const auto pc = auth.find(':');
        a.host = auth.substr(0, pc);
        if (pc != std::string::npos && pc + 1 < auth.size()) {
            const std::string ps = auth.substr(pc + 1);
            if (!std::all_of(ps.begin(), ps.end(), [](char c) { return c >= '0' && c <= '9'; })) return false;
            a.port = std::atoi(ps.c_str());
        }
    }
    return !a.host.empty();
}

}  // namespace

std::string toAscii(const std::string& host) {
    std::vector<std::string> out;
    for (const auto& label : split(host, ".")) {
        const U u = dec(label);
        if (std::all_of(u.begin(), u.end(), [](char32_t c) { return c < 0x80; })) { out.push_back(label); continue; }
        U lowered = u;
        for (auto& c : lowered) c = lowerCp(c);
        std::string p;
        if (!punyEncode(lowered, p)) return host;
        out.push_back("xn--" + p);
    }
    return join(out, ".");
}

std::string toUnicode(const std::string& host) {
    std::vector<std::string> out;
    for (const auto& label : split(host, ".")) {
        if (starts(lower(label), "xn--")) {
            U u;
            if (punyDecode(label.substr(4), u)) { out.push_back(enc(u)); continue; }
        }
        out.push_back(label);
    }
    return join(out, ".");
}

LookAlike lookAlike(const std::string& hostIn) {
    std::string h = lower(hostIn);
    while (!h.empty() && h.back() == '.') h.pop_back();
    if (h.empty() || std::regex_match(h, ipv4()) || h.find(':') != std::string::npos) return {};
    const auto labels = split(h, ".");
    if (std::any_of(labels.begin(), labels.end(), [](const std::string& l) { return starts(l, "xn--"); })) h = lower(toUnicode(h));
    const std::string ascii = lower(toAscii(h));
    std::vector<const Brand*> money;
    for (const auto& b : brands()) if (b.money > 0) money.push_back(&b);
    for (const auto* b : money) if (under(ascii, b->ok)) return {};
    std::vector<std::string> tokens;
    auto parts = split(h, ".");
    parts.pop_back();
    for (const auto& part : parts)
        for (const auto& t : split(part, "-_")) {
            const U u = dec(t);
            const bool keep = u.size() >= 4 || (u.size() == 3 && std::any_of(u.begin(), u.end(), [](char32_t c) { return c > 127; }));
            if (keep && !in(tokens, t)) tokens.push_back(t);
        }
    for (const auto* br : money)
        for (const auto& off : br->ok) {
            const std::string o = off.substr(0, off.find('.'));
            const U uo = u32(o);
            if (uo.size() < 3) continue;
            for (const auto& t : tokens) {
                const U sk = skeleton(t);
                if (t == o) {
                    // the official name on a different domain, e.g. instapay.net or fawry.secure-login.top
                    if (br->money == 2) return {ascii, br->n, off};
                    continue;
                }
                if (uo.size() < 5) { if (sk == uo) return {ascii, br->n, off}; continue; }
                if (sk == uo) return {ascii, br->n, off};
                const size_t dist = distance(sk, uo);
                const bool hit = uo.size() >= 10 ? (dist >= 1 && dist <= 2) : uo.size() >= 7 ? dist == 1 : (dist == 1 && sk.size() == uo.size());
                if (hit) return {ascii, br->n, off};
            }
        }
    return {};
}


// ---------------------------------------------------------------- online helpers (the phone's targetKind, readPage, domainAge)
namespace {
bool parseV4(const std::string& ip, uint8_t b[4]) {
    int part = 0, val = -1;
    for (size_t i = 0; i <= ip.size(); ++i) {
        if (i == ip.size() || ip[i] == '.') {
            if (val < 0 || val > 255 || part > 3) return false;
            b[part++] = static_cast<uint8_t>(val);
            val = -1;
        } else if (ip[i] >= '0' && ip[i] <= '9') val = (val < 0 ? 0 : val * 10) + (ip[i] - '0');
        else return false;
    }
    return part == 4;
}
bool parseV6(std::string ip, uint8_t b[16]) {
    if (const auto pct = ip.find('%'); pct != std::string::npos) ip.resize(pct);   // zone index
    uint16_t w[8] = {};
    int n = 0, gap = -1;
    size_t i = 0;
    if (ip.compare(0, 2, "::") == 0) { gap = 0; i = 2; }
    while (i < ip.size()) {
        const size_t end = ip.find(':', i);
        const std::string part = ip.substr(i, end == std::string::npos ? std::string::npos : end - i);
        if (part.find('.') != std::string::npos) {   // ::ffff:10.0.0.1
            uint8_t v4[4];
            if (!parseV4(part, v4) || n > 6) return false;
            w[n++] = static_cast<uint16_t>(v4[0] << 8 | v4[1]);
            w[n++] = static_cast<uint16_t>(v4[2] << 8 | v4[3]);
            break;
        }
        if (part.empty() || part.size() > 4 || n > 7) return false;
        w[n++] = static_cast<uint16_t>(std::stoul(part, nullptr, 16));
        if (end == std::string::npos) break;
        i = end + 1;
        if (i < ip.size() && ip[i] == ':') { if (gap >= 0) return false; gap = n; ++i; }
    }
    uint16_t full[8] = {};
    if (gap >= 0) {
        const int tail = n - gap;
        for (int k = 0; k < gap; ++k) full[k] = w[k];
        for (int k = 0; k < tail; ++k) full[8 - tail + k] = w[gap + k];
    } else {
        if (n != 8) return false;
        for (int k = 0; k < 8; ++k) full[k] = w[k];
    }
    for (int k = 0; k < 8; ++k) { b[2 * k] = static_cast<uint8_t>(full[k] >> 8); b[2 * k + 1] = static_cast<uint8_t>(full[k] & 0xFF); }
    return true;
}
bool privateV4(const uint8_t b[4]) {
    return b[0] == 127 || b[0] == 10 || (b[0] == 172 && (b[1] & 0xF0) == 16) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) ||
           b[0] == 0 || (b[0] & 0xF0) == 224 || (b[0] == 100 && (b[1] & 0xC0) == 64);
}
}  // namespace

bool privateAddress(const std::string& ipIn) {
    std::string ip = ipIn;
    if (!ip.empty() && ip.front() == '[') ip = ip.substr(1, ip.size() - 2);
    uint8_t v4[4];
    if (parseV4(ip, v4)) return privateV4(v4);
    uint8_t b[16];
    try { if (!parseV6(ip, b)) return true; } catch (...) { return true; }   // not understood: never treated as public
    bool zero10 = true;
    for (int k = 0; k < 10; ++k) zero10 = zero10 && b[k] == 0;
    if (zero10 && b[10] == 0xFF && b[11] == 0xFF) return privateV4(b + 12);   // IPv4-mapped: judged as IPv4, as Java does
    bool allZero = true;
    for (int k = 0; k < 15; ++k) allZero = allZero && b[k] == 0;
    if (allZero && (b[15] == 0 || b[15] == 1)) return true;                   // :: and ::1
    return b[0] == 0xFF || (b[0] & 0xFE) == 0xFC || (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) || (b[0] == 0xFE && (b[1] & 0xC0) == 0xC0);
}

std::string targetKind(const std::string& hostIn, const Net& net) {
    std::string h = lower(hostIn);
    h.erase(std::remove(h.begin(), h.end(), '['), h.end());
    h.erase(std::remove(h.begin(), h.end(), ']'), h.end());
    if (h == "localhost" || ends(h, ".localhost") || ends(h, ".local") || ends(h, ".lan") || ends(h, ".home.arpa") || ends(h, ".internal")) return "local";
    const auto addrs = net.resolve(h);
    if (addrs.empty()) return "unresolved";
    return std::any_of(addrs.begin(), addrs.end(), privateAddress) ? "local" : "public";
}

int ageFromRdap(const std::string& body) {
    try {
        const auto o = nlohmann::json::parse(body);
        int age = -1;
        if (o.contains("events") && o["events"].is_array())
            for (const auto& e : o["events"]) {
                if (!e.is_object() || e.value("eventAction", std::string()) != "registration") continue;
                const std::string d = e.value("eventDate", std::string()).substr(0, 10);
                if (d.size() != 10 || d[4] != '-' || d[7] != '-') continue;
                int y = 0, m = 0, dd = 0;
                try { y = std::stoi(d.substr(0, 4)); m = std::stoi(d.substr(5, 2)); dd = std::stoi(d.substr(8, 2)); } catch (...) { continue; }
                // days from civil (Howard Hinnant), then days since
                auto days = [](int yy, unsigned mm, unsigned ddd) {
                    yy -= mm <= 2;
                    const int era = (yy >= 0 ? yy : yy - 399) / 400;
                    const unsigned yoe = static_cast<unsigned>(yy - era * 400);
                    const unsigned doy = (153 * (mm + (mm > 2 ? -3 : 9)) + 2) / 5 + ddd - 1;
                    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
                    return era * 146097 + static_cast<int>(doe) - 719468;
                };
                const auto now = std::chrono::duration_cast<std::chrono::hours>(std::chrono::system_clock::now().time_since_epoch()).count() / 24;
                age = static_cast<int>(now) - days(y, static_cast<unsigned>(m), static_cast<unsigned>(dd));
            }
        return age;
    } catch (...) { return -1; }
}

namespace {
std::string asciiLower(std::string s) {
    for (auto& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return s;
}
/** Removes <tag ...>...</tag> blocks (case already lowered), as (?s)<tag.*?</tag> does. */
std::string dropBlocks(const std::string& s, const std::vector<std::pair<std::string, std::string>>& blocks) {
    std::string out;
    size_t i = 0;
    while (i < s.size()) {
        bool cut = false;
        for (const auto& [open, close] : blocks)
            if (s.compare(i, open.size(), open) == 0) {
                const auto e = s.find(close, i + open.size());
                if (e == std::string::npos) continue;   // .*? needs the closing tag; without it nothing is removed
                out += ' ';
                i = e + close.size();
                cut = true;
                break;
            }
        if (!cut) out += s[i++];
    }
    return out;
}
std::string dropTags(const std::string& s) {   // <[^>]+> -> " ", then \s+ -> " "
    std::string out;
    size_t i = 0;
    while (i < s.size()) {
        if (s[i] == '<') {
            const auto e = s.find('>', i + 1);
            if (e != std::string::npos && e > i + 1) { out += ' '; i = e + 1; continue; }
        }
        out += s[i++];
    }
    std::string sq;
    bool sp = false;
    for (char c : out) {
        const bool w = c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
        if (w) { if (!sp) sq += ' '; sp = true; } else { sq += c; sp = false; }
    }
    return sq;
}
std::string firstCodePoints(const std::string& s, size_t n) {
    size_t cps = 0, i = 0;
    while (i < s.size() && cps < n) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        i += c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : 4;
        ++cps;
    }
    return s.substr(0, std::min(i, s.size()));
}
// how each brand names itself inside a page (UrlCheck.pageNames); Arabic letter choices written as groups, since
// std::regex reads UTF-8 one byte at a time
const std::vector<std::pair<std::string, std::regex>>& pageNames() {
    static const auto ic = std::regex::icase | std::regex::ECMAScript;
    static const std::vector<std::pair<std::string, std::regex>> v = {
        {"البنك الأهلي المصري / NBE", std::regex(R"(البنك ال(أ|ا)هلي|national bank of egypt|\bnbe\b|al ?ahly)", ic)},
        {"بنك مصر / Banque Misr", std::regex(R"(بنك مصر|banque ?misr)", ic)},
        {"CIB", std::regex(R"(التجاري الدولي|commercial international bank|\bcib\b)", ic)},
        {"QNB", std::regex(R"(\bqnb\b)", ic)},
        {"AAIB", std::regex(R"(\baaib\b|العربي ال(أ|ا)فريقي)", ic)},
        {"بنك القاهرة / Banque du Caire", std::regex(R"(بنك القاهرة|banque du caire)", ic)},
        {"AlexBank", std::regex(R"(alexbank|alex bank|بنك ال(إ|ا)سكندرية)", ic)},
        {"InstaPay", std::regex(R"(instapay|insta pay|(إ|ا)نستا ?باي)", ic)},
        {"Vodafone", std::regex(R"(vodafone cash|فودافون كاش)", ic)},
        {"Orange", std::regex(R"(orange cash|orange money|(أ|ا)ورن(ج|چ) ?كاش)", ic)},
        {"e& / Etisalat", std::regex(R"(etisalat cash|e& money|اتصالات كاش)", ic)},
        {"WE / Telecom Egypt", std::regex(R"(\bwe pay\b|وي باي)", ic)},
        {"Fawry", std::regex(R"(fawry|ماي فوري|فوري باي)", ic)},
        {"valU", std::regex(R"(\bvalu\b|فاليو)", ic)},
        {"البريد المصري / Egypt Post", std::regex(R"(egypt post|البريد المصري)", ic)},
        {"Meeza", std::regex(R"(meeza|بطاقة ميزة|كارت ميزة)", ic)},
        {"PayPal", std::regex(R"(paypal)", ic)},
        {"Facebook", std::regex(R"(facebook|فيسبوك|فيس بوك)", ic)},
        {"WhatsApp", std::regex(R"(whatsapp|واتساب|واتس ?(ا|آ)ب)", ic)},
        {"Microsoft", std::regex(R"(microsoft|outlook|office 365)", ic)},
        {"Apple", std::regex(R"(apple id|icloud)", ic)},
        {"Netflix", std::regex(R"(netflix)", ic)},
        {"DHL / Aramex / Bosta", std::regex(R"(\bdhl\b|aramex|\bbosta\b|(أ|ا)رامكس|بوسطة)", ic)},
    };
    return v;
}
}  // namespace

PageAsk readPage(const std::string& html) {
    const std::string low = asciiLower(html);
    const std::string text = dropTags(dropBlocks(low, {{"<script", "</script>"}, {"<style", "</style>"}}));
    std::vector<std::string> inputs;
    for (size_t i = low.find("<input"); i != std::string::npos; i = low.find("<input", i + 1)) {
        const auto e = low.find('>', i);
        if (e == std::string::npos) break;
        inputs.push_back(low.substr(i, e - i + 1));
    }
    const bool hasForm = !inputs.empty() || low.find("<form") != std::string::npos;
    static const std::regex pwRx(R"(type\s*=\s*["']?password)");
    static const std::regex cardIn(R"(cc-number|cardnumber|card_number|card-number|cc-csc|\bcvv|\bcvc|cc-exp|expiry|exp-date|expdate)");
    static const std::regex cardText(R"(رقم البطاقة|رقم الكارت|card number|cvv|cvc|تاريخ ال(إ|ا)نتهاء)");
    static const std::regex codeIn(R"(one-time-code|\botp|smscode|sms_code|verification.?code|verify.?code|\bpin\b)");
    static const std::regex codeText(R"(رمز التحقق|كود التحقق|كود التفعيل|رمز التفعيل|الكود المرسل|الرقم السري|one.?time password|verification code|\botp\b)");
    auto anyIn = [&](const std::regex& r) { return std::any_of(inputs.begin(), inputs.end(), [&](const std::string& x) { return std::regex_search(x, r); }); };
    PageAsk p;
    p.password = anyIn(pwRx);
    p.card = anyIn(cardIn) || (hasForm && std::regex_search(text, cardText));
    p.code = anyIn(codeIn) || (hasForm && std::regex_search(text, codeText));
    std::string title;
    if (const auto t = low.find("<title"); t != std::string::npos)
        if (const auto gt = low.find('>', t); gt != std::string::npos)
            if (const auto e = low.find("</title>", gt); e != std::string::npos) title = low.substr(gt + 1, e - gt - 1);
    const std::string head = title + " " + firstCodePoints(text, 20000);
    // "Follow us on Facebook" is a link or a footer, not a fake Facebook page: for brands other than banks and wallets,
    // words inside links and footers do not count
    const std::string own = title + " " + firstCodePoints(dropTags(dropBlocks(low, {{"<script", "</script>"}, {"<style", "</style>"}, {"<a ", "</a>"}, {"<a>", "</a>"},
                                                                                      {"<a\n", "</a>"}, {"<a\t", "</a>"}, {"<a\r", "</a>"}, {"<footer", "</footer>"}})), 20000);
    for (const auto& br : brands()) {
        const auto it = std::find_if(pageNames().begin(), pageNames().end(), [&](const auto& x) { return x.first == br.n; });
        if (it != pageNames().end() && std::regex_search(br.money > 0 ? head : own, it->second)) { p.brand = br.n; p.brandOk = br.ok; break; }
    }
    return p;
}

namespace {
/** A redirect target against the page that sent it (java.net.URL(context, spec)). */
std::string resolveLocation(const Address& cur, const std::string& loc) {
    static const std::regex scheme(R"(^[a-zA-Z][a-zA-Z0-9+.\-]*:)");
    if (std::regex_search(loc, scheme)) return loc;
    const std::string origin = cur.scheme + "://" + cur.host + (cur.port != -1 ? ":" + std::to_string(cur.port) : "");
    if (loc.compare(0, 2, "//") == 0) return cur.scheme + ":" + loc;
    if (!loc.empty() && loc[0] == '/') return origin + loc;
    if (!loc.empty() && loc[0] == '?') return origin + cur.path + loc;
    const auto slash = cur.path.rfind('/');
    return origin + (slash == std::string::npos ? "/" : cur.path.substr(0, slash + 1)) + loc;
}
}  // namespace

Result check(const std::string& input, const intel::Pack& pack, const Net* net) {
    Result res;
    const std::string text = input.substr(0, 16000);
    std::string u = horus::links::extract(text);
    if (u.empty()) u = text;
    // trim(), then trim('"', '\'')
    auto trimSet = [](std::string s, const std::string& set) {
        const auto a = s.find_first_not_of(set);
        if (a == std::string::npos) return std::string();
        return s.substr(a, s.find_last_not_of(set) - a + 1);
    };
    u = trimSet(trimSet(u, " \t\r\n\f\v"), "\"'");
    if (dec(u).size() > 2048) u = enc(dec(u).substr(0, 2048));
    if (u.empty()) { res.error = "badurl"; return res; }
    static const std::regex scheme(R"(^[a-zA-Z][a-zA-Z0-9+.\-]*://)");
    if (!std::regex_search(u, scheme)) u = "https://" + u;
    Address a;
    if (!parse(u, a) || (a.scheme != "http" && a.scheme != "https")) { res.error = "badurl"; return res; }
    std::string host = a.host;
    if (host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
    const std::string asciiHost = lower(toAscii(host));
    if (asciiHost.empty()) { res.error = "badurl"; return res; }
    const int defaultPort = a.scheme == "https" ? 443 : 80;
    const std::string file = a.path + (a.query.empty() && u.find('?') == std::string::npos ? "" : "?" + a.query);
    res.url = a.scheme + "://" + (asciiHost.find(':') != std::string::npos ? "[" + asciiHost + "]" : asciiHost) + (a.port != -1 ? ":" + std::to_string(a.port) : "") + file;
    res.ok = true;

    struct Hop {
        std::string url, host;
        Address addr;
    };
    std::vector<Hop> chain{{res.url, asciiHost, a}};
    chain[0].addr.host = asciiHost;
    // online: follow redirects with header-only requests, never to a private address (the local-target guard)
    if (net) {
        res.reach = "ok";
        for (int i = 0; i < 6; ++i) {
            const Hop cur = chain.back();
            const std::string kind = targetKind(cur.host, *net);
            if (kind == "local") { res.reach = "local"; break; }
            if (kind == "unresolved") { res.reach = "unreachable"; break; }
            const auto r = net->request("HEAD", cur.url, "", 0);
            if (!r.ok) { res.reach = "unreachable"; break; }
            if (!r.hasLocation) break;
            if (r.code < 300 || r.code > 399) break;
            Address nx;
            const std::string next = resolveLocation(cur.addr, r.location);
            if (!parse(next, nx) || (nx.scheme != "http" && nx.scheme != "https")) break;
            std::string nh = nx.host;
            if (nh.front() == '[' && nh.back() == ']') nh = nh.substr(1, nh.size() - 2);
            nh = lower(toAscii(nh));
            nx.host = nh;
            const std::string nurl = nx.scheme + "://" + (nh.find(':') != std::string::npos ? "[" + nh + "]" : nh) + (nx.port != -1 ? ":" + std::to_string(nx.port) : "") + nx.path +
                                     (nx.query.empty() && next.find('?') == std::string::npos ? "" : "?" + nx.query);
            if (std::any_of(chain.begin(), chain.end(), [&](const Hop& hp) { return hp.url == nurl; })) break;
            chain.push_back({nurl, nh, nx});
        }
        // the loop checks each hop before it asks it; the last hop it reached still needs the same check
        if (res.reach == "ok" && chain.size() > 1) {
            const std::string kind = targetKind(chain.back().host, *net);
            if (kind == "local") res.reach = "local";
            else if (kind == "unresolved") res.reach = "unreachable";
        }
    }
    for (const auto& hp : chain) res.chain.push_back(hp.url);
    res.finalUrl = chain.back().url;

    std::vector<Signal> sig;
    auto add = [&](const char* level, Text t) { sig.push_back({level, std::move(t)}); };

    bool brandHit = false;
    // every address on the way: the link itself and, online, each redirect
    std::set<std::string> seen;
    for (size_t idx = 0; idx < chain.size(); ++idx) {
        const Address& x = chain[idx].addr;
        const std::string& link = chain[idx].url;
        std::string h = chain[idx].host;
        while (!h.empty() && h.back() == '.') h.pop_back();
        if (!seen.insert(h).second) continue;
        const bool isIp = isIpHost(h);
        const std::string reg = isIp ? h : registrable(h);
        const std::string tld = h.substr(h.rfind('.') == std::string::npos ? 0 : h.rfind('.') + 1);
        const std::string noWww = starts(h, "www.") ? h.substr(4) : h;

        for (const auto& [d, tag] : pack.c2DomainTags)
            if (h == d || ends(h, "." + d)) {
                add("bad", {"الدومين " + h + " متسجل كسيرفر تحكم لبرمجية خبيثة (" + tag + ").", "النطاق " + h + " مسجّل كخادم تحكم لبرمجية خبيثة (" + tag + ").",
                            "The domain " + h + " is listed as a malware command server (" + tag + ")."});
                break;
            }
        if (!isIp && std::any_of(pack.communityDomains.begin(), pack.communityDomains.end(), [&](const std::string& d) { return h == d || ends(h, "." + d); }))
            add("bad", {"مستخدمين Horus Shield بلّغوا إن الموقع ده نصب، وفريق Horus اتأكد منه.", "أبلغ مستخدمو Horus Shield أن هذا الموقع احتيال، وأكّد فريق Horus ذلك.",
                        "Horus Shield users reported this site as a scam, and the Horus team confirmed it."});
        // a platform's own address (bit.ly, pages.dev) is not phishing even when a list carries it
        const bool platform = in(shorteners, noWww) || in(sharedHosts, noWww) || in(freeHosts, noWww) || in(userContent, noWww) || in(wellKnown, noWww);
        const bool famousApex = noWww == reg && (under(reg, wellKnown) || pack.popular.has(reg));
        if (!isIp && !platform && (!under(h, officialDomains()) || under(h, freeHosts) || under(h, sharedHosts)) && pack.phishing.m > 0 &&
            (pack.phishing.has(h) || (reg != h && !under(reg, sharedHosts) && !under(reg, freeHosts) && pack.phishing.has(reg))))
            add(famousApex ? "note" : "bad", {"الدومين " + h + " متسجل في قوايم مواقع التصيّد الشغالة اللي Horus Shield بيستخدمها.",
                                              "النطاق " + h + " مسجّل في قوائم مواقع التصيّد النشطة التي يستخدمها Horus Shield.",
                                              "The domain " + h + " is on the active phishing lists Horus Shield uses."});
        if (isIp) {
            const auto it = pack.c2IpTags.find(h);
            if (it != pack.c2IpTags.end())
                add("bad", {"العنوان " + h + " متسجل كسيرفر تحكم لبرمجية خبيثة (" + it->second + ").", "العنوان " + h + " مسجّل كخادم تحكم لبرمجية خبيثة (" + it->second + ").",
                            "The address " + h + " is listed as a malware command server (" + it->second + ")."});
        }
        if (!pack.malwareUrls.empty()) {
            std::string bare = link;
            static const std::regex sch(R"(^https?://)", std::regex::icase);
            bare = std::regex_replace(bare, sch, "", std::regex_constants::format_first_only);
            while (!bare.empty() && bare.back() == '/') bare.pop_back();
            bare = lower(bare);
            if (pack.malwareUrls.count(bare))
                add("bad", {"اللينك ده نفسه متسجل في URLhaus إنه بيوزّع برمجيات خبيثة.", "هذا الرابط نفسه مسجّل في URLhaus كموزّع لبرمجيات خبيثة.",
                            "This exact link is listed in URLhaus as distributing malware."});
            else if (!under(h, sharedHosts)) {
                size_t n = 0;
                for (const auto& m : pack.malwareUrls) if (m == h || starts(m, h + "/") || starts(m, h + ":")) ++n;
                const bool famous = under(reg, wellKnown) || pack.popular.has(reg);
                const std::string c = std::to_string(n);
                if (n > 0)
                    add(famous ? "note" : "bad", {"الموقع " + h + " عليه " + c + " لينك متسجل في URLhaus إنه بيوزّع برمجيات خبيثة.",
                                                  "على الموقع " + h + " عدد " + c + " من الروابط المسجّلة في URLhaus كموزّعة لبرمجيات خبيثة.",
                                                  "The site " + h + " has " + c + " links listed in URLhaus as distributing malware."});
            }
        }
        if (isIp)
            add("warn", {"اللينك رايح لعنوان IP مباشر (" + h + ") مش لاسم موقع. المواقع المحترمة مش بتعمل كده.",
                         "يتجه الرابط إلى عنوان IP مباشر (" + h + ") لا إلى اسم موقع، والمواقع الموثوقة لا تفعل ذلك.",
                         "The link points to a bare IP address (" + h + "), not a site name. Legitimate sites do not do this."});
        const auto labels = split(h, ".");
        if (std::any_of(labels.begin(), labels.end(), [](const std::string& l) { return starts(l, "xn--"); })) {
            const std::string uni = toUnicode(h);
            add("warn", {"اسم الموقع فيه حروف غير لاتينية ممكن تتشبّه بحروف إنجليزي: " + uni + " (" + h + ")",
                         "يحتوي اسم الموقع على حروف غير لاتينية قد تشبه الحروف الإنجليزية: " + uni + " (" + h + ")",
                         "The site name uses non-Latin letters that can look like English ones: " + uni + " (" + h + ")"});
        }
        if (idx == 0 && !a.userInfo.empty())
            add("warn", {"اللينك فيه @ قبل اسم الموقع. الجزء اللي قبل @ بيتكتب علشان يخدعك، والموقع الحقيقي هو " + h + ".",
                         "يحتوي الرابط على @ قبل اسم الموقع. الجزء الذي قبل @ مكتوب لخداعك، والموقع الحقيقي هو " + h + ".",
                         "The link has an @ before the site name. The part before @ is there to fool you; the real site is " + h + "."});
        if (!isIp && (labels.size() >= 6 || h.size() > 60))
            add("warn", {"اسم الموقع طويل ومتفرّع بشكل مش طبيعي. الدومين الحقيقي هو " + reg + ".", "اسم الموقع طويل ومتفرّع على نحو غير طبيعي، والنطاق الحقيقي هو " + reg + ".",
                         "The site name is unusually long and nested. The real domain is " + reg + "."});
        if (badTlds.count(tld))
            add("note", {"الامتداد ." + tld + " رخيص وبيتستخدم كتير في النصب، وده لوحده مش دليل.", "الامتداد ." + tld + " رخيص ويُستخدم كثيرًا في الاحتيال، لكنه وحده ليس دليلًا.",
                         "The ." + tld + " ending is cheap and common in scams, though not proof on its own."});
        if (under(h, shorteners))
            add("note", {"لينك مختصر (" + h + ") مخبّي العنوان الحقيقي.", "رابط مختصر (" + h + ") يُخفي العنوان الحقيقي.", "A short link (" + h + ") hides the real address."});
        if (!isIp && under(h, freeHosts))
            add("note", {"الصفحة على استضافة مجانية (" + reg + "). أي حد يقدر يعمل صفحة عليها في دقايق.", "الصفحة على استضافة مجانية (" + reg + ")، ويستطيع أي شخص إنشاء صفحة عليها في دقائق.",
                         "The page is on free hosting (" + reg + "). Anyone can set one up in minutes."});
        if (!isIp && (under(h, freeHosts) || under(h, userContent))) {
            std::string best;
            for (const auto* l : {&freeHosts, &userContent})
                for (const auto& it : *l)
                    if (under(h, {it}) && it.size() > best.size()) best = it;
            const std::string label = ends(h, "." + best) ? h.substr(0, h.size() - best.size() - 1) : h;
            const std::string own = label + " " + x.path;
            std::smatch m;
            const bool lure = std::regex_search(own, m, lureWords());
            if (lure) {
                const std::string w = m.str();
                add("warn", {"صفحة على استضافة مجانية مسمّية نفسها «" + w + "»، ودي طريقة صفحات سرقة الحسابات والمحافظ. متكتبش فيها أي بيانات.",
                             "صفحة على استضافة مجانية تسمّي نفسها «" + w + "»، وهذا أسلوب صفحات سرقة الحسابات والمحافظ. لا تكتب فيها أي بيانات.",
                             "A page on free hosting that names itself «" + w + "», a pattern of pages that steal accounts and wallets. Type nothing into it."});
            }
            // a big brand's name, or a generated name, on free hosting, with no lure word (only the page's own name counts)
            if (!lure && label != h && under(h, freeHosts)) {
                const std::string named = namedBrand(label);
                if (!named.empty())
                    add("warn", {"صفحة على استضافة مجانية شايلة اسم «" + named + "»، والشركات الكبيرة مش بتحط صفحات الدخول أو الدفع على استضافة مجانية. متكتبش فيها أي بيانات.",
                                 "صفحة على استضافة مجانية تحمل اسم «" + named + "»، والشركات الكبيرة لا تضع صفحات الدخول أو الدفع على استضافة مجانية. لا تكتب فيها أي بيانات.",
                                 "A page on free hosting that carries the name «" + named + "». Big companies do not put sign-in or payment pages on free hosting. Type nothing into it."});
                else if (generatedName(label))
                    add("warn", {"اسم الصفحة على الاستضافة المجانية شكله متولّد أوتوماتيك (" + label + ")، وده منتشر في صفحات النصب اللي بتتعمل بالكوم. متكتبش فيها أي بيانات.",
                                 "اسم الصفحة على الاستضافة المجانية يبدو مولّدًا آليًا (" + label + ")، وهذا شائع في صفحات الاحتيال التي تُنشأ بالجملة. لا تكتب فيها أي بيانات.",
                                 "The page's name on free hosting looks machine-made (" + label + "), common for scam pages made in bulk. Type nothing into it."});
            }
        }
        if (!isIp && !under(h, freeHosts) && (under(h, userContent) || under(h, sharedHosts)) && !under(h, shorteners))
            add("note", {"الصفحة على خدمة أي حد يقدر ينشر عليها (" + h + ")، فشهرة الموقع مش معناها إن الصفحة دي موثوقة.",
                         "الصفحة على خدمة ينشر عليها أي شخص (" + h + ")، فشهرة الموقع لا تعني أن هذه الصفحة موثوقة.",
                         "The page is on a service where anyone can publish (" + h + "); the site's fame says nothing about this page."});
        if (x.port != -1 && x.port != (x.scheme == "https" ? 443 : 80)) {
            const std::string p = std::to_string(x.port);
            add("note", {"اللينك على بورت غير المعتاد (" + p + ").", "يستخدم الرابط منفذًا غير معتاد (" + p + ").", "The link uses an unusual port (" + p + ")."});
        }
        if (!isIp)
            for (const auto& br : brands())
                if (std::regex_search(h, br.rx) && !under(h, br.ok)) {
                    brandHit = true;
                    add("warn", {"الاسم فيه «" + br.n + "» بس الموقع مش على الدومين الرسمي اللي نعرفه (" + join(br.ok, "، ") + "). الدومين الفعلي: " + reg + ".",
                                 "يحتوي الاسم على «" + br.n + "» لكن الموقع ليس على النطاق الرسمي الذي نعرفه (" + join(br.ok, "، ") + "). النطاق الفعلي: " + reg + ".",
                                 "The name contains «" + enName(br.n) + "» but the site is not on the official domain we know (" + join(br.ok, ", ") + "). Actual domain: " + reg + "."});
                    break;
                }
        if (!isIp && !brandHit) {
            const auto la = lookAlike(h);
            if (!la.brand.empty()) {
                brandHit = true;
                add("warn", {"اسم الموقع " + h + " متكتب علشان يتشبّه بموقع «" + la.brand + "» الرسمي (" + la.official + ") بس هو مش هو. ده أسلوب معروف لسرقة بيانات البنوك والمحافظ.",
                             "اسم الموقع " + h + " مكتوب ليشبه موقع «" + la.brand + "» الرسمي (" + la.official + ") لكنه ليس هو. هذا أسلوب معروف لسرقة بيانات البنوك والمحافظ.",
                             "The site name " + h + " is spelled to look like the official «" + enName(la.brand) + "» site (" + la.official + "), but it is not. This is a known trick to steal bank and wallet logins."});
            }
        }
        // a big brand at the start of the address on an unrelated, little-known site
        if (!isIp && !brandHit && h != reg && !under(h, freeHosts) && !under(h, sharedHosts) && !under(h, userContent) && !under(reg, wellKnown) && !pack.popular.has(reg)) {
            const std::string n = brandInSubdomain(h.substr(0, h.size() - reg.size() - 1));
            if (!n.empty() && reg.find(n) == std::string::npos)
                add("warn", {"اللينك حاطط اسم «" + n + "» في أول العنوان، بس الموقع الحقيقي هو " + reg + " ومالوش علاقة بـ«" + n + "». ده أسلوب لخداع اللي بيقرا أول العنوان بس.",
                             "يضع الرابط اسم «" + n + "» في بداية العنوان، لكن الموقع الحقيقي هو " + reg + " ولا علاقة له بـ«" + n + "». هذا أسلوب لخداع من يقرأ أول العنوان فقط.",
                             "The link puts «" + n + "» at the start of the address, but the real site is " + reg + ", which has nothing to do with «" + n + "». This tricks people who only read the start of an address."});
        }
        if (std::regex_search(x.path, docPath()))
            add("warn", {"اللينك عامل نفسه ملف مستند متشارك، بس هو صفحة ويب. ده أسلوب منتشر في صفحات «افتح المستند» اللي بتطلب تسجيل دخول.",
                         "يتظاهر الرابط بأنه ملف مستند مُشارك، لكنه صفحة ويب. هذا أسلوب شائع لصفحات «افتح المستند» التي تطلب تسجيل الدخول.",
                         "The link poses as a shared document file, but it is a web page. A common trick of \"open the document\" pages that ask you to sign in."});
    }
    const Address& fin = chain.back().addr;
    const std::string fh = chain.back().host;
    const bool fIp = isIpHost(fh);
    const std::string freg = fIp ? fh : registrable(fh);
    res.domain = freg;
    if (fin.scheme == "http")
        add("note", {"الصفحة من غير تشفير (http). متكتبش فيها باسورد ولا بيانات كارت.", "الصفحة غير مشفّرة (http)، فلا تكتب فيها كلمة مرور ولا بيانات بطاقة.",
                     "The page is not encrypted (http). Do not type a password or card details into it."});
    {
        static const std::regex ext(R"(\.(apk|exe|scr|msi|bat|cmd|js|vbs|hta|lnk|iso|img|jar|ps1|dmg|pkg)$)", std::regex::icase);
        std::smatch m;
        if (std::regex_search(fin.path, m, ext)) {
            const std::string e = lower(m[1].str());
            if (e == "apk")
                add("warn", {"اللينك بينزّل تطبيق أندرويد (APK) من برّه المتجر. البنوك والمحافظ مش بتبعت تطبيقاتها كده.",
                             "ينزّل الرابط تطبيق أندرويد (APK) من خارج المتجر، والبنوك والمحافظ لا ترسل تطبيقاتها بهذه الطريقة.",
                             "The link downloads an Android app (APK) from outside the store. Banks and wallets never send their apps this way."});
            else
                add("warn", {"اللينك بينزّل ملف برنامج (." + e + ") مش صفحة.", "ينزّل الرابط ملف برنامج (." + e + ") لا صفحة.", "The link downloads a program file (." + e + "), not a page."});
        }
    }
    if (chain.size() > 1 && registrable(chain.front().host) != freg)
        add("note", {"اللينك بيحوّلك لموقع تاني: " + fh, "يحوّلك الرابط إلى موقع آخر: " + fh, "The link redirects you to another site: " + fh});
    if (chain.size() >= 5) {
        const std::string n = std::to_string(chain.size() - 1);
        add("warn", {"اللينك بيعدّي على " + n + " تحويلات قبل ما يوصل، وده أسلوب لتخبية الوجهة.", "يمر الرابط بـ " + n + " تحويلات قبل أن يصل، وهذا أسلوب لإخفاء الوجهة.",
                     "The link goes through " + n + " redirects, a way to hide where it ends up."});
    }
    if (res.reach == "local")
        add("warn", {"اللينك بيشاور على جهاز على شبكتك أو على الكمبيوتر نفسه، علشان كده Horus متصلش بيه. متفتحهوش غير لو عارف الجهاز ده.",
                     "يشير الرابط إلى جهاز على شبكتك المحلية أو على الكمبيوتر نفسه، لذا لم يتصل به Horus. لا تفتحه إلا إن كنت تعرف هذا الجهاز.",
                     "The link points to a device on your local network or to this PC itself, so Horus did not connect to it. Only open it if you know that device."});
    if (res.reach == "unreachable")
        add("note", {"الموقع مردّش. ممكن يكون اتقفل، وصفحات النصب بتتقفل بسرعة.", "لم يستجب الموقع. ربما أُغلق، فصفحات الاحتيال تُغلق بسرعة.",
                     "The site did not answer. It may be down; scam pages are taken down quickly."});
    int age = -1;
    if (net && !fIp && res.reach != "local") {
        const auto r = net->request("GET", "https://rdap.org/domain/" + freg, "application/rdap+json", 1'000'000, true);
        if (r.ok && r.code == 200) age = ageFromRdap(r.body);
        res.ageDays = age;
        if (age >= 0) {
            const std::string d = std::to_string(age);
            if (age < 30)
                add("warn", {"الدومين " + freg + " اتسجّل من " + d + " يوم بس. مواقع النصب بتبقى جديدة جدًا.", "سُجّل النطاق " + freg + " منذ " + d + " يوم فقط، ومواقع الاحتيال عادةً حديثة جدًا.",
                             "The domain " + freg + " was registered only " + d + " days ago. Scam sites are usually brand new."});
            else if (age < 180)
                add("note", {"الدومين " + freg + " عمره " + d + " يوم (أقل من 6 شهور).", "عمر النطاق " + freg + " هو " + d + " يوم (أقل من 6 أشهر).",
                             "The domain " + freg + " is " + d + " days old (under 6 months)."});
        }
    }
    // pages anyone can publish on a famous domain inherit nothing from that domain's fame
    const bool hosted = !fIp && (under(fh, freeHosts) || under(fh, sharedHosts) || under(fh, shorteners) || under(fh, userContent));
    const bool official = !fIp && !hosted && under(fh, officialDomains());
    const bool popular = !fIp && !hosted && (under(freg, wellKnown) || pack.popular.has(freg));

    if (net && res.reach == "ok" && !fIp && !official) {
        const auto r = net->request("GET", res.finalUrl, "text/html", 300'000);
        if (r.ok && r.code >= 200 && r.code <= 299 && asciiLower(r.contentType).find("html") != std::string::npos) {
            res.pageRead = true;
            const auto p = readPage(r.body);
            std::vector<Text> asks;
            if (p.password) asks.push_back({"باسورد", "كلمة مرور", "a password"});
            if (p.card) asks.push_back({"بيانات كارت", "بيانات بطاقة", "card details"});
            if (p.code) asks.push_back({"كود أو رقم سري", "رمز تحقق أو رقم سري", "a code or PIN"});
            Text askText;
            for (size_t i = 0; i < asks.size(); ++i) askText = i == 0 ? asks[i] : askText + Text{" و", " و", " and "} + asks[i];
            if (!p.brand.empty() && !asks.empty() && !under(fh, p.brandOk)) {
                brandHit = true;
                const std::string off = p.brandOk.empty() ? "" : p.brandOk.front();
                add("bad", Text{"الصفحة بتقدّم نفسها إنها «" + p.brand + "» وبتطلب ", "الصفحة تقدّم نفسها على أنها «" + p.brand + "» وتطلب ",
                                "The page presents itself as «" + enName(p.brand) + "» and asks for "} + askText +
                               Text{"، بس هي مش على الموقع الرسمي (" + off + "). دي صفحة سرقة بيانات.", "، لكنها ليست على الموقع الرسمي (" + off + "). هذه صفحة سرقة بيانات.",
                                    ", but it is not on the official site (" + off + "). This is a page that steals details."});
            } else {
                if (p.card && !popular)
                    add("warn", {"الصفحة بتطلب بيانات كارت على موقع مش معروف. متدفعش غير على مواقع إنت عارفها.", "تطلب الصفحة بيانات بطاقة على موقع غير معروف. لا تدفع إلا على مواقع تعرفها.",
                                 "The page asks for card details on a site that is not well known. Only pay on sites you know."});
                if (p.code && !popular)
                    add("warn", {"الصفحة بتطلب كود أو رقم سري. مفيش بنك ولا محفظة ولا واتساب بيطلب منك تكتب الكود اللي جالك في موقع.",
                                 "تطلب الصفحة رمز تحقق أو رقمًا سريًا. لا يطلب أي بنك أو محفظة أو واتساب أن تكتب الكود الذي وصلك في موقع.",
                                 "The page asks for a code or PIN. No bank, wallet or WhatsApp asks you to type a code you received into a website."});
                if (p.password && hosted)
                    add("warn", {"الصفحة بتطلب باسورد، وهي على خدمة أي حد يقدر ينشر عليها. الشركات مش بتحط صفحات الدخول هناك.",
                                 "تطلب الصفحة كلمة مرور، وهي على خدمة يستطيع أي شخص النشر عليها. الشركات لا تضع صفحات الدخول هناك.",
                                 "The page asks for a password on a service where anyone can publish. Companies do not put their sign-in pages there."});
                else if (p.password && !popular && (age < 0 || age < 365))
                    add("note", {"الصفحة بتطلب باسورد على موقع مش معروف.", "تطلب الصفحة كلمة مرور على موقع غير معروف.", "The page asks for a password on a site that is not well known."});
            }
        }
    }

    size_t bad = 0, warn = 0, notes = 0;
    for (const auto& s : sig) bad += s.level == "bad", warn += s.level == "warn", notes += s.level == "note";
    // No list knows every scam site, so a site is only called trusted when it is official or well known.
    // (Offline the domain's age is unknown, as on the phone, which then counts a well-known site as old enough.)
    res.verdict = (bad > 0 || (brandHit && (warn >= 2 || notes >= 1))) ? "danger" : warn > 0 ? "suspicious" : (official || (popular && (age < 0 || age >= 365))) ? "trusted" : "unknown";
    std::stable_sort(sig.begin(), sig.end(), [](const Signal& x, const Signal& y) {
        auto o = [](const std::string& l) { return l == "bad" ? 0 : l == "warn" ? 1 : l == "note" ? 2 : 3; };
        return o(x.level) < o(y.level);
    });
    res.signals = std::move(sig);
    return res;
}

std::string toJson(const Result& r) {
    nlohmann::ordered_json j;
    j["ok"] = r.ok;
    if (!r.ok) { j["error"] = r.error; return j.dump(2); }
    j["url"] = r.url;
    j["finalUrl"] = r.finalUrl;
    j["chain"] = r.chain;
    j["reach"] = r.reach;
    j["ageDays"] = r.ageDays;
    j["pageRead"] = r.pageRead;
    j["domain"] = r.domain;
    j["verdict"] = r.verdict;
    j["signals"] = nlohmann::ordered_json::array();
    for (const auto& s : r.signals) j["signals"].push_back({{"level", s.level}, {"text", {{"eg", s.text.eg}, {"ar", s.text.ar}, {"en", s.text.en}}}});
    return j.dump(2);
}

}  // namespace horus::url
