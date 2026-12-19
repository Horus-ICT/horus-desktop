// Browsers' encrypted DNS settings: policy first (it wins), then the browser's own Local State / prefs.js. Read only.
#include "kids_win.h"

#include <windows.h>
#include <shlobj.h>

#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <regex>
#include <sstream>

namespace horus::win {

namespace {
std::string utf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}
std::wstring known(REFKNOWNFOLDERID id) {
    wchar_t* p = nullptr;
    std::wstring d;
    if (SHGetKnownFolderPath(id, 0, nullptr, &p) == S_OK) d = p;
    CoTaskMemFree(p);
    return d;
}
std::string slurp(const std::filesystem::path& p) {
    std::ifstream f(p, std::ios::binary);
    std::stringstream s;
    s << f.rdbuf();
    return s.str();
}
std::string policy(const wchar_t* key, const wchar_t* value) {
    for (HKEY root : {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER}) {
        wchar_t buf[2048] = {};
        DWORD size = sizeof buf;
        if (RegGetValueW(root, key, value, RRF_RT_REG_SZ, nullptr, buf, &size) == ERROR_SUCCESS) return utf8(buf);
    }
    return {};
}
}  // namespace

std::vector<horus::kids::BrowserDns> browserDns() {
    std::vector<horus::kids::BrowserDns> out;
    const std::wstring local = known(FOLDERID_LocalAppData), roaming = known(FOLDERID_RoamingAppData);
    struct Chromium { const char* name; const wchar_t* dir; const wchar_t* policyKey; };
    for (const Chromium& c : {Chromium{"Chrome", L"\\Google\\Chrome\\User Data\\Local State", L"SOFTWARE\\Policies\\Google\\Chrome"},
                              Chromium{"Edge", L"\\Microsoft\\Edge\\User Data\\Local State", L"SOFTWARE\\Policies\\Microsoft\\Edge"}}) {
        horus::kids::BrowserDns b;
        b.browser = c.name;
        b.mode = policy(c.policyKey, L"DnsOverHttpsMode");
        b.servers = policy(c.policyKey, L"DnsOverHttpsTemplates");
        if (b.mode.empty()) {
            try {
                const auto j = nlohmann::json::parse(slurp(local + c.dir));
                if (j.contains("dns_over_https") && j["dns_over_https"].is_object()) {
                    b.mode = j["dns_over_https"].value("mode", std::string());
                    b.servers = j["dns_over_https"].value("templates", std::string());
                }
            } catch (...) {}
        }
        if (!b.mode.empty()) out.push_back(b);
    }
    // Firefox: network.trr.mode 2 (DoH first) or 3 (DoH only), in each profile's prefs.js
    std::error_code ec;
    const std::filesystem::path profiles = roaming + L"\\Mozilla\\Firefox\\Profiles";
    static const std::regex mode(R"re(user_pref\("network\.trr\.mode",\s*(\d+)\))re"), uri(R"re(user_pref\("network\.trr\.uri",\s*"([^"]*)"\))re");
    for (auto it = std::filesystem::directory_iterator(profiles, ec); !ec && it != std::filesystem::directory_iterator(); it.increment(ec)) {
        const std::string prefs = slurp(it->path() / "prefs.js");
        std::smatch m, u;
        if (std::regex_search(prefs, m, mode)) {
            horus::kids::BrowserDns b;
            b.browser = "Firefox";
            b.mode = m[1].str();
            if (std::regex_search(prefs, u, uri)) b.servers = u[1].str();
            out.push_back(b);
        }
    }
    return out;
}

}  // namespace horus::win
