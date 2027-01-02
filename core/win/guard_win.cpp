// The guard's snapshot on Windows (see guard_win.h).
#include "guard_win.h"
#include "collect.h"
#include "horus/net.h"

#include <windows.h>
#include <winternl.h>
#include <shlobj.h>
#include <wtsapi32.h>

#include <filesystem>

namespace horus::win {
namespace {

std::string utf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

/** Windows' own record of who uses a device: a subkey per app with LastUsedTimeStart/Stop; in use while Stop is 0. */
void inUse(HKEY root, const std::wstring& path, std::set<std::string>& out) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_READ, &k) != ERROR_SUCCESS) return;
    wchar_t name[512];
    for (DWORD i = 0;; ++i) {
        DWORD len = 512;
        if (RegEnumKeyExW(k, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        const std::wstring sub(name, len);
        if (sub == L"NonPackaged") { inUse(root, path + L"\\NonPackaged", out); continue; }
        ULONGLONG start = 0, stop = 0;
        DWORD sz = sizeof start;
        const bool hasStart = RegGetValueW(k, sub.c_str(), L"LastUsedTimeStart", RRF_RT_REG_QWORD, nullptr, &start, &sz) == ERROR_SUCCESS;
        sz = sizeof stop;
        const bool hasStop = RegGetValueW(k, sub.c_str(), L"LastUsedTimeStop", RRF_RT_REG_QWORD, nullptr, &stop, &sz) == ERROR_SUCCESS;
        if (hasStart && start != 0 && hasStop && stop == 0) out.insert(utf8(sub));
    }
    RegCloseKey(k);
}

void runValues(HKEY root, const wchar_t* sub, REGSAM view, const char* rootName, std::map<std::string, std::string>& out) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | view, &k) != ERROR_SUCCESS) return;
    const std::string where = std::string(rootName) + "\\" + utf8(sub) + (view == KEY_WOW64_32KEY ? " (32-bit)" : "");
    wchar_t name[16384];
    for (DWORD i = 0;; ++i) {
        DWORD nameLen = 16384, type = 0, size = 0;
        const LSTATUS r = RegEnumValueW(k, i, name, &nameLen, nullptr, &type, nullptr, &size);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) continue;
        std::wstring data(size / sizeof(wchar_t) + 1, L'\0');
        nameLen = 16384;
        DWORD sz = static_cast<DWORD>(data.size() * sizeof(wchar_t));
        if (RegEnumValueW(k, i, name, &nameLen, nullptr, &type, reinterpret_cast<LPBYTE>(data.data()), &sz) != ERROR_SUCCESS) continue;
        data.resize(wcsnlen(data.c_str(), data.size()));
        out[where + " | " + utf8(std::wstring(name, nameLen))] = utf8(data);
    }
    RegCloseKey(k);
}

void startupFolder(int csidl, std::map<std::string, std::string>& out) {
    wchar_t dir[MAX_PATH] = {};
    if (SHGetFolderPathW(nullptr, csidl, nullptr, SHGFP_TYPE_CURRENT, dir) != S_OK) return;
    std::error_code ec;
    for (const auto& e : std::filesystem::directory_iterator(dir, ec)) {
        if (!e.is_regular_file(ec)) continue;
        const std::wstring n = e.path().filename().wstring();
        if (_wcsicmp(n.c_str(), L"desktop.ini") == 0) continue;
        const auto t = e.last_write_time(ec).time_since_epoch().count();
        out[utf8(dir) + " | " + utf8(n)] = utf8(e.path().wstring()) + " @" + std::to_string(t);
    }
}

void remoteSessions(std::set<std::string>& out) {
    WTS_SESSION_INFOW* s = nullptr;
    DWORD n = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &s, &n)) return;
    for (DWORD i = 0; i < n; ++i) {
        if (s[i].State != WTSActive) continue;
        LPWSTR buf = nullptr;
        DWORD bytes = 0;
        USHORT proto = 0;
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, s[i].SessionId, WTSClientProtocolType, &buf, &bytes) && buf) {
            proto = *reinterpret_cast<USHORT*>(buf);
            WTSFreeMemory(buf);
        }
        if (proto != 2) continue;   // 2: RDP
        std::wstring user, client;
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, s[i].SessionId, WTSUserName, &buf, &bytes) && buf) { user = buf; WTSFreeMemory(buf); }
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, s[i].SessionId, WTSClientName, &buf, &bytes) && buf) { client = buf; WTSFreeMemory(buf); }
        out.insert(utf8(user) + " from " + utf8(client) + " (session " + std::to_string(s[i].SessionId) + ")");
    }
    WTSFreeMemory(s);
}

}  // namespace

horus::guard::Snapshot guardSnapshot(const horus::intel::Pack& pack, bool withC2) {
    horus::guard::Snapshot s;
    const std::wstring cap = L"Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\";
    inUse(HKEY_CURRENT_USER, cap + L"webcam", s.camera);
    inUse(HKEY_CURRENT_USER, cap + L"microphone", s.mic);
    const wchar_t* keys[] = {L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"};
    for (const wchar_t* k : keys) {
        runValues(HKEY_CURRENT_USER, k, 0, "HKCU", s.autostarts);
        runValues(HKEY_LOCAL_MACHINE, k, KEY_WOW64_64KEY, "HKLM", s.autostarts);
        runValues(HKEY_LOCAL_MACHINE, k, KEY_WOW64_32KEY, "HKLM", s.autostarts);
    }
    startupFolder(CSIDL_STARTUP, s.autostarts);
    startupFolder(CSIDL_COMMON_STARTUP, s.autostarts);
    remoteSessions(s.remote);
    for (const auto& d : homeDevices()) {
        const std::string mac = horus::home::normalizeMac(d.mac);
        if (mac.empty()) continue;
        if (d.gateway && s.gatewayIp.empty()) { s.gatewayIp = d.ip; s.gatewayMac = mac; }
        s.lanDevices[mac] = d.ip;
    }
    if (withC2 && pack.loaded)
        for (const auto& f : horus::net::checkC2(netState(), pack))
            for (const auto& e : f.evidence) s.c2.insert(e);
    return s;
}

std::optional<std::set<std::string>> restoreCopies() {
    // every copy is a device, \Device\HarddiskVolumeShadowCopy<n>; the names may be read by any user, the copies themselves not
    struct Entry { UNICODE_STRING name, type; };
    using OpenFn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
    using QueryFn = NTSTATUS(NTAPI*)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
    const HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    static const auto open = reinterpret_cast<OpenFn>(GetProcAddress(nt, "NtOpenDirectoryObject"));
    static const auto query = reinterpret_cast<QueryFn>(GetProcAddress(nt, "NtQueryDirectoryObject"));
    if (!open || !query) return std::nullopt;
    wchar_t where[] = L"\\Device";
    UNICODE_STRING dir{};
    dir.Buffer = where;
    dir.Length = static_cast<USHORT>(wcslen(where) * sizeof(wchar_t));
    dir.MaximumLength = static_cast<USHORT>(dir.Length + sizeof(wchar_t));
    OBJECT_ATTRIBUTES oa{};
    InitializeObjectAttributes(&oa, &dir, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE h = nullptr;
    if (open(&h, 0x0001 /* DIRECTORY_QUERY */, &oa) < 0) return std::nullopt;
    std::set<std::string> out;
    std::vector<BYTE> buf(64 * 1024);
    const std::wstring want = L"HarddiskVolumeShadowCopy";
    ULONG at = 0, got = 0;
    NTSTATUS st = 0;
    for (BOOLEAN restart = TRUE;; restart = FALSE) {
        st = query(h, buf.data(), static_cast<ULONG>(buf.size()), FALSE, restart, &at, &got);
        if (st < 0) break;
        const ULONG most = static_cast<ULONG>(buf.size() / sizeof(Entry));
        const auto* e = reinterpret_cast<const Entry*>(buf.data());
        for (ULONG i = 0; i < most && e[i].name.Buffer; ++i) {
            const std::wstring n(e[i].name.Buffer, e[i].name.Length / sizeof(wchar_t));
            if (n.size() > want.size() && n.compare(0, want.size(), want) == 0 && n[want.size()] >= L'0' && n[want.size()] <= L'9') out.insert(utf8(n));
        }
        if (st != 0x00000105L /* STATUS_MORE_ENTRIES */) break;
    }
    CloseHandle(h);
    if (st < 0 && st != static_cast<NTSTATUS>(0x8000001AL) /* STATUS_NO_MORE_ENTRIES */) return std::nullopt;   // half a list is no list
    return out;
}

}  // namespace horus::win
