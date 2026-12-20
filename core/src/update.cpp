// Self-update, the portable part (see horus/update.h).
#include "horus/update.h"
#include "horus/intel.h"

#include <nlohmann/json.hpp>
#include <cctype>
#include <sstream>
#include <vector>

namespace horus::update {

static std::vector<long> parts(const std::string& v) {
    std::vector<long> out;
    std::stringstream s(v);
    std::string p;
    while (std::getline(s, p, '.')) {
        long n = 0;
        bool digits = !p.empty() && p.size() < 9;
        for (char c : p) digits = digits && std::isdigit(static_cast<unsigned char>(c));
        if (digits) n = std::stol(p);
        out.push_back(n);
    }
    return out;
}

int compareVersions(const std::string& a, const std::string& b) {
    auto x = parts(a), y = parts(b);
    while (x.size() < y.size()) x.push_back(0);
    while (y.size() < x.size()) y.push_back(0);
    for (size_t i = 0; i < x.size(); ++i)
        if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1;
    return 0;
}

static bool hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (char c : s)
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    return true;
}

Offer choose(const std::string& latestJson, const std::string& current) {
    Offer o;
    nlohmann::json j;
    try { j = nlohmann::json::parse(latestJson); } catch (...) { o.why = "latest.json is not JSON"; return o; }
    if (!j.is_object()) { o.why = "latest.json is not an object"; return o; }
    o.version = j.value("version", std::string());
    o.url = j.value("setup", std::string());
    o.sha256 = j.value("sha256", std::string());
    for (auto& c : o.sha256) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (o.version.empty() || compareVersions(o.version, current) <= 0) { o.why = "no newer version"; return o; }
    const std::string pre = "https://";
    if (o.url.rfind(pre, 0) != 0) { o.why = "setup is not HTTPS"; return o; }
    const auto slash = o.url.find('/', pre.size());
    std::string host = o.url.substr(pre.size(), slash == std::string::npos ? std::string::npos : slash - pre.size());
    if (host.find('@') != std::string::npos || host.find(':') != std::string::npos || !horus::intel::allowedHost(host)) { o.why = "setup is not on GitHub"; return o; }
    if (!hex64(o.sha256)) { o.why = "no valid SHA-256"; return o; }
    o.available = true;
    return o;
}

bool shaMatches(const std::string& bytes, const std::string& sha256Hex) {
    const auto d = horus::intel::sha256(bytes);
    static const char* x = "0123456789abcdef";
    std::string h;
    for (auto b : d) { h += x[b >> 4]; h += x[b & 15]; }
    std::string want = sha256Hex;
    for (auto& c : want) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return hex64(want) && h == want;
}

bool signerMatches(const std::string& fileSigner) {
    const std::string pinned = kSigner;
    if (pinned.empty() || fileSigner.empty()) return false;
    std::string a = fileSigner, b = pinned;
    for (auto& c : a) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    for (auto& c : b) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return a == b;
}

}  // namespace horus::update
