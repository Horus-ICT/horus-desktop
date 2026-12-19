// Removable drives: lists the root (never runs or opens anything), reads shortcuts' targets with IShellLink, reads
// autorun.inf as text, and checks programs' signatures and SHA-256 with the same fileInfo the scan uses.
#include "usb_win.h"
#include "collect.h"

#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>

#include <fstream>
#include <sstream>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "uuid.lib")

namespace horus::win {

namespace {
std::string utf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}
std::wstring wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}
std::string lowerA(std::string s) {
    for (auto& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return s;
}
void readShortcut(const std::wstring& path, std::string& target, std::string& args) {
    IShellLinkW* link = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link)))) return;
    IPersistFile* pf = nullptr;
    if (SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&pf)))) {
        if (SUCCEEDED(pf->Load(path.c_str(), STGM_READ))) {
            wchar_t t[MAX_PATH * 2] = {}, a[4096] = {};
            if (SUCCEEDED(link->GetPath(t, MAX_PATH * 2, nullptr, SLGP_RAWPATH))) target = utf8(t);
            if (SUCCEEDED(link->GetArguments(a, 4096))) args = utf8(a);
        }
        pf->Release();
    }
    link->Release();
}
std::string autorunCommand(const std::wstring& path) {
    std::ifstream f(path, std::ios::binary);
    std::stringstream s;
    s << f.rdbuf();
    std::string line;
    std::stringstream lines(s.str().substr(0, 65536));
    while (std::getline(lines, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const std::string l = lowerA(line);
        const auto eq = l.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = l.substr(0, eq);
        if (key.find("open") != std::string::npos || key.find("shellexecute") != std::string::npos || (key.find("shell\\") != std::string::npos && key.find("command") != std::string::npos))
            return line.substr(0, 300);
    }
    return {};
}
void listRoot(const std::wstring& root, const std::string& drive, std::vector<horus::usb::Entry>& out) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((root + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    int n = 0;
    do {
        const std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        if (++n > 500) break;
        horus::usb::Entry e;
        e.drive = drive;
        e.name = utf8(name);
        e.dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        e.hidden = (fd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN) != 0;
        e.system = (fd.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM) != 0;
        if (lowerA(e.name) == "system volume information" || lowerA(e.name) == "$recycle.bin") continue;
        const std::wstring full = root + L"\\" + name;
        const std::string ln = lowerA(e.name);
        const auto dot = ln.rfind('.');
        const std::string ext = dot == std::string::npos ? "" : ln.substr(dot + 1);
        if (!e.dir && ext == "lnk") readShortcut(full, e.lnkTarget, e.lnkArgs);
        if (!e.dir && ln == "autorun.inf") e.autorunCommand = autorunCommand(full);
        static const char* runnable[] = {"exe", "scr", "com", "pif", "cpl", "msi", "dll", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "bat", "cmd", "ps1"};
        if (!e.dir) for (const char* r : runnable) if (ext == r) { e.file = fileInfo(utf8(full)); break; }
        out.push_back(e);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}
}  // namespace

std::vector<horus::usb::Entry> usbEntries(const std::string& testRoot) {
    std::vector<horus::usb::Entry> out;
    const HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (!testRoot.empty()) listRoot(wide(testRoot), "TEST:", out);
    else {
        const DWORD mask = GetLogicalDrives();
        for (int i = 2; i < 26; ++i) {   // C: onwards; A:/B: are floppies
            if (!(mask & (1u << i))) continue;
            const wchar_t root[] = {static_cast<wchar_t>(L'A' + i), L':', L'\\', 0};
            if (GetDriveTypeW(root) != DRIVE_REMOVABLE) continue;
            const std::string drive = {static_cast<char>('A' + i), ':'};
            listRoot(std::wstring(root, 2), drive, out);
        }
    }
    if (SUCCEEDED(hr)) CoUninitialize();
    return out;
}

}  // namespace horus::win
