// The bait file: the only file Horus writes outside its own folder, and only when the person asks for it.
#include "bait_win.h"
#include "intel_win.h"
#include "horus/intel.h"

#include <windows.h>
#include <shlobj.h>

#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>

namespace horus::win {

namespace {
std::wstring wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}
std::string utf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}
std::string hex(const std::array<uint8_t, 32>& d) {
    static const char* x = "0123456789abcdef";
    std::string s;
    for (auto b : d) { s += x[b >> 4]; s += x[b & 15]; }
    return s;
}
std::string slurp(const std::filesystem::path& p) {
    std::ifstream f(p, std::ios::binary);
    std::stringstream s;
    s << f.rdbuf();
    return s.str();
}
std::filesystem::path recordPath() { return std::filesystem::path(intel::cacheDir()).parent_path() / L"bait.json"; }
}  // namespace

std::string placeBait() {
    wchar_t* p = nullptr;
    std::wstring docs;
    if (SHGetKnownFolderPath(FOLDERID_Documents, 0, nullptr, &p) == S_OK) docs = p;
    CoTaskMemFree(p);
    if (docs.empty()) return {};
    const std::filesystem::path file = std::filesystem::path(docs) / wide(horus::bait::fileName());
    const std::string body = horus::bait::content();
    {
        std::ofstream o(file, std::ios::binary | std::ios::trunc);
        if (!o) return {};
        o << "\xEF\xBB\xBF" << body;   // UTF-8 with a byte-order mark, so Notepad shows the Arabic
    }
    SYSTEMTIME t;
    GetSystemTime(&t);
    char iso[32];
    std::snprintf(iso, sizeof iso, "%04u-%02u-%02uT%02u:%02u:%02uZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    nlohmann::json j = {{"path", utf8(file.wstring())}, {"sha256", hex(horus::intel::sha256(slurp(file)))}, {"placedAt", iso}};
    std::error_code ec;
    std::filesystem::create_directories(recordPath().parent_path(), ec);
    std::ofstream(recordPath(), std::ios::binary | std::ios::trunc) << j.dump();
    return utf8(file.wstring());
}

horus::bait::Record baitRecord() {
    try {
        const auto j = nlohmann::json::parse(slurp(recordPath()));
        return {j.value("path", std::string()), j.value("sha256", std::string()), j.value("placedAt", std::string())};
    } catch (...) { return {}; }
}

horus::bait::Seen baitSeen(const horus::bait::Record& r) {
    horus::bait::Seen s;
    if (r.path.empty()) return s;
    const std::filesystem::path file(wide(r.path));
    std::error_code ec;
    s.exists = std::filesystem::exists(file, ec);
    if (s.exists) s.sha256 = hex(horus::intel::sha256(slurp(file)));
    else {
        const std::wstring stem = file.filename().wstring();
        for (auto it = std::filesystem::directory_iterator(file.parent_path(), ec); !ec && it != std::filesystem::directory_iterator(); it.increment(ec)) {
            const std::wstring n = it->path().filename().wstring();
            if (n.size() > stem.size() && n.compare(0, stem.size(), stem) == 0) s.lookalikes.push_back(utf8(n));
        }
    }
    return s;
}

}  // namespace horus::win
