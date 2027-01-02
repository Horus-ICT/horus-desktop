// Fixes with consent on Windows (see fix_win.h). The journal lives at %LOCALAPPDATA%\HorusShield\journal.json.
#include "fix_win.h"
#include "intel_win.h"
#include "horus/behavior.h"
#include "horus/dns.h"

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <netfw.h>
#include <srrestoreptapi.h>
#include <nlohmann/json.hpp>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <sstream>

namespace horus::win {
namespace {

std::string utf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}
std::wstring wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}
std::filesystem::path journalPath() { return std::filesystem::path(intel::cacheDir()).parent_path() / L"journal.json"; }

nlohmann::json readJournal() {
    std::ifstream f(journalPath(), std::ios::binary);
    if (!f) return nlohmann::json::array();
    std::stringstream s;
    s << f.rdbuf();
    try {
        auto j = nlohmann::json::parse(s.str());
        if (j.is_array()) return j;
    } catch (...) {}
    return nlohmann::json::array();
}
bool writeJournal(const nlohmann::json& j) {
    std::error_code ec;
    std::filesystem::create_directories(journalPath().parent_path(), ec);
    const auto tmp = journalPath().wstring() + L".tmp";
    {
        std::ofstream o(tmp, std::ios::binary | std::ios::trunc);
        if (!o) return false;
        o << j.dump(2);
        if (!o) return false;
    }
    return MoveFileExW(tmp.c_str(), journalPath().c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
}
std::string nowIso() {
    SYSTEMTIME t;
    GetSystemTime(&t);
    char iso[32];
    std::snprintf(iso, sizeof iso, "%04u-%02u-%02uT%02u:%02u:%02uZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    return iso;
}
bool elevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION e{};
    DWORD n = 0;
    const bool ok = GetTokenInformation(tok, TokenElevation, &e, sizeof e, &n) && e.TokenIsElevated;
    CloseHandle(tok);
    return ok;
}
/** A System Restore point before the change (srclient.dll, loaded only here); false when not admin or System Restore is off. */
bool restorePoint(const std::wstring& what) {
    if (!elevated()) return false;
    HMODULE m = LoadLibraryExW(L"srclient.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!m) return false;
    using Fn = BOOL(WINAPI*)(PRESTOREPOINTINFOW, PSTATEMGRSTATUS);
    auto fn = reinterpret_cast<Fn>(GetProcAddress(m, "SRSetRestorePointW"));
    bool ok = false;
    if (fn) {
        RESTOREPOINTINFOW ri{};
        ri.dwEventType = BEGIN_SYSTEM_CHANGE;
        ri.dwRestorePtType = MODIFY_SETTINGS;
        wcsncpy_s(ri.szDescription, (L"Horus Shield: " + what).c_str(), _TRUNCATE);
        STATEMGRSTATUS st{};
        if (fn(&ri, &st)) {
            ok = true;
            ri.dwEventType = END_SYSTEM_CHANGE;
            ri.llSequenceNumber = st.llSequenceNumber;
            fn(&ri, &st);
        }
    }
    FreeLibrary(m);
    return ok;
}
HKEY openRun(const horus::fix::Where& w, REGSAM access) {
    HKEY root = w.hive == "HKLM" ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    REGSAM view = w.hive == "HKLM" ? (w.wow32 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY) : 0;
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, wide(w.subkey).c_str(), 0, access | view, &k) != ERROR_SUCCESS) return nullptr;
    return k;
}

}  // namespace

FixResult removeRun(const horus::fix::Where& in, const std::wstring& value) {
    FixResult r;
    std::string where = in.hive + "\\" + in.subkey + (in.wow32 ? " (32-bit)" : "");
    const auto w = horus::fix::parseWhere(where);   // checked again: only the Run and RunOnce keys
    if (!w.ok) { r.why = "not a Run key"; return r; }
    if (value.empty()) { r.why = "no value name"; return r; }
    HKEY k = openRun(w, KEY_QUERY_VALUE | KEY_SET_VALUE);
    if (!k) { r.why = w.hive == "HKLM" ? "cannot open the key (administrator needed)" : "cannot open the key"; return r; }
    DWORD type = 0, size = 0;
    if (RegQueryValueExW(k, value.c_str(), nullptr, &type, nullptr, &size) != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        RegCloseKey(k);
        r.why = "no such value";
        return r;
    }
    std::wstring data(size / sizeof(wchar_t) + 1, L'\0');
    DWORD sz = static_cast<DWORD>(data.size() * sizeof(wchar_t));
    RegQueryValueExW(k, value.c_str(), nullptr, &type, reinterpret_cast<LPBYTE>(data.data()), &sz);
    data.resize(wcsnlen(data.c_str(), data.size()));

    r.restorePoint = restorePoint(L"remove " + value + L" from startup");
    // the journal first: if it cannot be written, nothing is changed
    auto j = readJournal();
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    r.id = std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
    j.push_back({{"id", r.id}, {"at", nowIso()}, {"action", "remove-run"}, {"hive", w.hive}, {"subkey", w.subkey}, {"wow32", w.wow32},
                 {"value", utf8(value)}, {"type", type == REG_EXPAND_SZ ? "REG_EXPAND_SZ" : "REG_SZ"}, {"data", utf8(data)},
                 {"restorePoint", r.restorePoint}, {"undone", false}});
    if (!writeJournal(j)) { RegCloseKey(k); r.why = "cannot write the journal"; r.id.clear(); return r; }
    const LSTATUS del = RegDeleteValueW(k, value.c_str());
    RegCloseKey(k);
    if (del != ERROR_SUCCESS) {
        j.erase(j.size() - 1);
        writeJournal(j);
        r.why = "cannot remove the value";
        r.id.clear();
        return r;
    }
    r.ok = true;
    return r;
}

static FixResult undoHardening(nlohmann::json& j, nlohmann::json& e);

FixResult undo(const std::string& id) {
    FixResult r;
    r.id = id;
    auto j = readJournal();
    for (auto& e : j) {
        if (e.value("id", std::string()) != id) continue;
        if (e.value("undone", false)) { r.why = "already undone"; return r; }
        if (e.value("action", std::string()) == "harden") return undoHardening(j, e);
        horus::fix::Where w = horus::fix::parseWhere(e.value("hive", std::string()) + "\\" + e.value("subkey", std::string()) + (e.value("wow32", false) ? " (32-bit)" : ""));
        if (!w.ok) { r.why = "not a Run key"; return r; }
        HKEY k = openRun(w, KEY_SET_VALUE);
        if (!k) { r.why = "cannot open the key"; return r; }
        const std::wstring name = wide(e.value("value", std::string())), data = wide(e.value("data", std::string()));
        const DWORD type = e.value("type", std::string()) == "REG_EXPAND_SZ" ? REG_EXPAND_SZ : REG_SZ;
        const LSTATUS s = RegSetValueExW(k, name.c_str(), 0, type, reinterpret_cast<const BYTE*>(data.c_str()), static_cast<DWORD>((data.size() + 1) * sizeof(wchar_t)));
        RegCloseKey(k);
        if (s != ERROR_SUCCESS) { r.why = "cannot write the value"; return r; }
        e["undone"] = true;
        e["undoneAt"] = nowIso();
        writeJournal(j);
        r.ok = true;
        return r;
    }
    r.why = "no such journal entry";
    return r;
}

std::string journalJson() { return readJournal().dump(2); }

FixResult blockAppFirewall(const std::wstring& exePath, bool block) {
    FixResult r;
    if (exePath.size() < 5 || exePath.find(L'"') != std::wstring::npos) { r.why = "invalid path"; return r; }
    std::wstring low = exePath;
    for (auto& c : low) c = static_cast<wchar_t>(towlower(c));
    if (low.size() < 4 || low.compare(low.size() - 4, 4, L".exe") != 0) { r.why = "not an executable"; return r; }
    const auto slash = low.find_last_of(L"\\/");
    const std::wstring base = slash == std::wstring::npos ? low : low.substr(slash + 1);
    for (const wchar_t* keep : {L"svchost.exe", L"lsass.exe", L"csrss.exe", L"services.exe", L"wininit.exe", L"explorer.exe", L"horusshield.exe", L"horus-scan.exe", L"horus-guard.exe"}) {
        if (base == keep) { r.why = "protected system or Horus binary"; return r; }
    }
    const std::wstring nameOut = L"HorusBlock Out: " + base;
    const std::wstring nameIn = L"HorusBlock In: " + base;
    const bool comInit = SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED));
    INetFwPolicy2* pol = nullptr;
    INetFwRules* rules = nullptr;
    if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2), reinterpret_cast<void**>(&pol))) && pol) {
        if (SUCCEEDED(pol->get_Rules(&rules)) && rules) {
            auto removeRule = [&](const std::wstring& nm) {
                BSTR b = SysAllocString(nm.c_str());
                if (b) { rules->Remove(b); SysFreeString(b); }
            };
            removeRule(nameOut);
            removeRule(nameIn);
            if (!block) {
                r.ok = true;
            } else {
                auto addRule = [&](const std::wstring& nm, NET_FW_RULE_DIRECTION dir) -> bool {
                    INetFwRule* rule = nullptr;
                    if (FAILED(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwRule), reinterpret_cast<void**>(&rule))) || !rule) return false;
                    BSTR bn = SysAllocString(nm.c_str());
                    BSTR ba = SysAllocString(exePath.c_str());
                    BSTR bg = SysAllocString(L"Horus Shield");
                    rule->put_Name(bn);
                    rule->put_ApplicationName(ba);
                    rule->put_Grouping(bg);
                    rule->put_Direction(dir);
                    rule->put_Action(NET_FW_ACTION_BLOCK);
                    rule->put_Profiles(NET_FW_PROFILE2_ALL);
                    rule->put_Enabled(VARIANT_TRUE);
                    const HRESULT hr = rules->Add(rule);
                    if (bn) SysFreeString(bn);
                    if (ba) SysFreeString(ba);
                    if (bg) SysFreeString(bg);
                    rule->Release();
                    return SUCCEEDED(hr);
                };
                const bool okOut = addRule(nameOut, NET_FW_RULE_DIR_OUT);
                const bool okIn = addRule(nameIn, NET_FW_RULE_DIR_IN);
                r.ok = okOut && okIn;
                if (!r.ok) r.why = "firewall rule creation failed (admin required)";
            }
            rules->Release();
        } else r.why = "cannot access firewall rules";
        pol->Release();
    } else r.why = "cannot open Windows Firewall";
    if (comInit) CoUninitialize();
    return r;
}

namespace {
// What each adapter's DNS was before Horus changed it. Under HKLM on purpose: only an administrator can write there, so no other
// program can plant servers for Horus to "put back" with administrator rights. Value: the adapter's id; text: "a,b", or empty.
const wchar_t* const kDnsBefore = L"SOFTWARE\\HorusShield\\DnsBefore";

std::optional<std::string> regText(const std::wstring& sub, const std::wstring& name) {
    wchar_t buf[1024] = {};
    DWORD size = sizeof buf;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, sub.c_str(), name.c_str(), RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, buf, &size) != ERROR_SUCCESS) return std::nullopt;
    return utf8(buf);
}
bool keepDns(const std::wstring& adapter, const std::string& servers) {
    HKEY k = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kDnsBefore, 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS) return false;
    const std::wstring v = wide(servers);
    const LSTATUS st = RegSetValueExW(k, adapter.c_str(), 0, REG_SZ, reinterpret_cast<const BYTE*>(v.c_str()), static_cast<DWORD>((v.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    return st == ERROR_SUCCESS && regText(kDnsBefore, adapter) == servers;
}
void forgetDns(const std::wstring& adapter) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kDnsBefore, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return;
    RegDeleteValueW(k, adapter.c_str());
    RegCloseKey(k);
}
}  // namespace

FixResult setSafeDns(const std::string& preset) {
    FixResult r;
    const bool dhcp = preset == "dhcp", off = preset == "restore";
    const std::vector<std::string> chosen = horus::dns::preset(preset);
    if (!dhcp && !off && chosen.empty()) { r.why = "unknown preset"; return r; }

    ULONG sz = 32 * 1024;
    std::vector<BYTE> buf(sz);
    ULONG got = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &sz);
    if (got == ERROR_BUFFER_OVERFLOW) {
        buf.resize(sz);
        got = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &sz);
    }
    if (got != ERROR_SUCCESS) {
        r.why = "cannot enumerate adapters";
        return r;
    }
    wchar_t sysDir[MAX_PATH] = {};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    const std::wstring netsh = std::wstring(sysDir) + L"\\netsh.exe";
    auto runNetsh = [&](std::wstring args) -> bool {
        std::wstring cmd = L"\"" + netsh + L"\" " + args;
        STARTUPINFOW si{};
        si.cb = sizeof si;
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(netsh.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return false;
        WaitForSingleObject(pi.hProcess, 15000);
        DWORD code = 1;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        return code == 0;
    };

    auto apply = [&](ULONG index, const std::vector<std::string>& servers) -> bool {   // empty: automatic
        const std::wstring idx = std::to_wstring(index);
        if (servers.empty()) return runNetsh(L"interface ipv4 set dnsservers name=" + idx + L" source=dhcp");
        bool ok = runNetsh(L"interface ipv4 set dnsservers name=" + idx + L" source=static address=" + wide(servers[0]) + L" validate=no");
        for (size_t i = 1; ok && i < servers.size(); ++i)
            ok = runNetsh(L"interface ipv4 add dnsservers name=" + idx + L" address=" + wide(servers[i]) + L" index=" + std::to_wstring(i + 1) + L" validate=no");
        return ok;
    };

    int updated = 0, failures = 0;
    for (auto* a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); a; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->IfIndex == 0 || !a->AdapterName) continue;
        if (!off && a->OperStatus != IfOperStatusUp) continue;   // off: also an adapter that is not connected now, if Horus changed it
        const std::wstring id = wide(a->AdapterName);
        const std::wstring key = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\" + id;
        auto servers = [&] { return horus::dns::parse(regText(key, L"NameServer").value_or("")); };   // set by hand; empty when automatic
        const auto now = servers();
        const auto before = regText(kDnsBefore, id);
        if (off) {
            const auto back = horus::dns::restore(before, now);
            if (back.change && !(apply(a->IfIndex, back.servers) && servers() == back.servers)) { ++failures; continue; }   // still remembered: it can be tried again
            forgetDns(id);
            if (back.change) ++updated;
        } else if (dhcp) {
            if (!apply(a->IfIndex, {})) { ++failures; continue; }
            forgetDns(id);
            ++updated;
        } else {
            // remembered first: if that fails, nothing is changed
            if (const auto keep = horus::dns::remember(before, now); keep && !keepDns(id, *keep)) { ++failures; continue; }
            if (apply(a->IfIndex, chosen) && servers() == chosen) ++updated;
            else { ++failures; apply(a->IfIndex, now); }
        }
    }
    r.ok = off ? failures == 0 : updated > 0;
    if (!r.ok) r.why = off ? "an adapter's DNS could not be put back (admin required)" : "no active adapter updated (admin required)";
    return r;
}

namespace {
/** Runs one fixed PowerShell command; its exit code, or -1. */
int powershell(const std::wstring& command) {
    wchar_t sysDir[MAX_PATH] = {};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    const std::wstring ps = std::wstring(sysDir) + L"\\WindowsPowerShell\\v1.0\\powershell.exe";
    std::wstring cmd = L"\"" + ps + L"\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + command + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(ps.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return -1;
    DWORD code = 1;
    const bool ended = WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return ended ? static_cast<int>(code) : -1;
}
struct Setting { bool readable = false, has = false; DWORD value = 0; };

/** What the setting is now. Not readable: the key is missing where Windows should have it, or it is not a number. */
Setting readSetting(const horus::fix::Hardening& h) {
    Setting s;
    if (!*h.subkey) {   // a Defender preference: always has a value
        const int c = powershell(L"try { exit 100 + [int](Get-MpPreference -ErrorAction Stop)." + wide(h.value) + L" } catch { exit 1 }");
        if (c >= 100 && c < 200) { s.readable = s.has = true; s.value = static_cast<DWORD>(c - 100); }
        return s;
    }
    HKEY k = nullptr;
    const LSTATUS o = RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(h.subkey).c_str(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k);
    if (o != ERROR_SUCCESS) { s.readable = o == ERROR_FILE_NOT_FOUND && h.mayCreate; return s; }
    DWORD type = 0, size = sizeof s.value;
    const LSTATUS q = RegQueryValueExW(k, wide(h.value).c_str(), nullptr, &type, reinterpret_cast<BYTE*>(&s.value), &size);
    RegCloseKey(k);
    if (q == ERROR_FILE_NOT_FOUND) { s.readable = true; s.value = 0; }
    else if (q == ERROR_SUCCESS && type == REG_DWORD) s.readable = s.has = true;
    return s;
}
/** Sets it, or removes the value ([has] false). True only when it reads back that way. */
bool writeSetting(const horus::fix::Hardening& h, bool has, DWORD value) {
    if (!*h.subkey) {
        if (!has) return false;
        powershell(L"try { Set-MpPreference -" + wide(h.value) + L" " + std::to_wstring(value) + L" -ErrorAction Stop; exit 0 } catch { exit 1 }");
    } else {
        HKEY k = nullptr;
        const std::wstring sub = wide(h.subkey), name = wide(h.value);
        const LSTATUS o = h.mayCreate ? RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr)
                                      : RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k);
        if (o != ERROR_SUCCESS) return false;
        if (has) RegSetValueExW(k, name.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof value);
        else RegDeleteValueW(k, name.c_str());
        RegCloseKey(k);
    }
    const Setting now = readSetting(h);
    return now.readable && now.has == has && (!has || now.value == value);
}
}  // namespace

std::optional<SettingNow> hardeningNow(const std::string& action) {
    const auto* h = horus::fix::hardening(action);
    if (!h) return std::nullopt;
    const Setting s = readSetting(*h);
    return s.readable ? std::optional<SettingNow>(SettingNow{s.has, s.value}) : std::nullopt;
}
bool hardeningSet(const std::string& action, const SettingNow& to) {
    const auto* h = horus::fix::hardening(action);
    return h && writeSetting(*h, to.has, to.value);
}

bool dnsFiltered() {
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kDnsBefore, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return false;
    bool any = false, all = true;
    for (DWORD i = 0;; ++i) {
        wchar_t id[128];
        DWORD n = 128;
        if (RegEnumValueW(k, i, id, &n, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        const auto now = horus::dns::parse(regText(std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\") + id, L"NameServer").value_or(""));
        bool ours = false;
        for (const char* p : {"family", "security", "adblock", "adblock-family"}) ours = ours || now == horus::dns::preset(p);
        any = true;
        all = all && ours;
    }
    RegCloseKey(k);
    return any && all;
}

FixResult applyHardening(const std::string& action) {
    FixResult r;
    const auto* h = horus::fix::hardening(action);
    if (!h) { r.why = "unknown hardening action"; return r; }
    const Setting old = readSetting(*h);
    if (!old.readable) { r.why = "this setting cannot be read here, so it could not be put back"; return r; }
    if (old.has && old.value == h->set) { r.ok = true; return r; }   // already so: nothing to change or to undo
    if (!elevated()) { r.why = "administrator rights required"; return r; }
    r.restorePoint = restorePoint(L"hardening " + wide(action));
    // the journal first: if it cannot be written, nothing is changed
    auto j = readJournal();
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    r.id = std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
    j.push_back({{"id", r.id}, {"at", nowIso()}, {"action", "harden"}, {"what", action}, {"had", old.has}, {"old", old.value},
                 {"restorePoint", r.restorePoint}, {"undone", false}});
    if (!writeJournal(j)) { r.why = "cannot write the journal"; r.id.clear(); return r; }
    if (!writeSetting(*h, true, h->set)) {
        writeSetting(*h, old.has, old.value);
        j.erase(j.size() - 1);
        writeJournal(j);
        r.why = "Windows did not take the change (policy, tamper protection, or another antivirus)";
        r.id.clear();
        return r;
    }
    r.ok = true;
    return r;
}

/** Puts a hardening setting back as the journal says it was. The key and value come from Horus's own list, never from the journal. */
static FixResult undoHardening(nlohmann::json& j, nlohmann::json& e) {
    FixResult r;
    r.id = e.value("id", std::string());
    const auto* h = horus::fix::hardening(e.value("what", std::string()));
    if (!h) { r.why = "unknown hardening action"; return r; }
    // right after folder protection is switched on, Defender on Windows 11 can take some seconds to answer what it is set to
    Setting now = readSetting(*h);
    for (int i = 0; i < 6 && !*h->subkey && !(now.readable && now.value == h->set); ++i) { Sleep(2000); now = readSetting(*h); }
    if (!now.readable) { r.why = "Windows does not say what the setting is now; try again in a minute"; return r; }
    if (!now.has || now.value != h->set) { r.why = "the setting was changed by something else since"; return r; }
    if (!elevated()) { r.why = "administrator rights required"; return r; }
    if (!writeSetting(*h, e.value("had", false), e.value("old", 0u))) { r.why = "Windows did not take the change"; return r; }
    e["undone"] = true;
    e["undoneAt"] = nowIso();
    writeJournal(j);
    r.ok = true;
    return r;
}

std::string winPostureJson() {
    auto readDword = [](HKEY root, const wchar_t* sub, const wchar_t* valName, DWORD& out) -> bool {
        DWORD sz = sizeof(DWORD);
        return RegGetValueW(root, sub, valName, RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, nullptr, &out, &sz) == ERROR_SUCCESS;
    };
    auto readStr = [](HKEY root, const wchar_t* sub, const wchar_t* valName) -> std::string {
        wchar_t buf[256] = {};
        DWORD sz = sizeof(buf);
        if (RegGetValueW(root, sub, valName, RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, buf, &sz) != ERROR_SUCCESS) return {};
        int n = WideCharToMultiByte(CP_UTF8, 0, buf, -1, nullptr, 0, nullptr, nullptr);
        if (n <= 1) return {};
        std::string s(static_cast<size_t>(n - 1), '\0');
        WideCharToMultiByte(CP_UTF8, 0, buf, -1, s.data(), n, nullptr, nullptr);
        return s;
    };

    DWORD v = 0;
    const std::string buildStr = readStr(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"CurrentBuildNumber");
    const std::string dispVer = readStr(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"DisplayVersion");
    DWORD ubr = 0;
    readDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"UBR", ubr);
    const int buildNum = buildStr.empty() ? 0 : std::atoi(buildStr.c_str());
    const bool win10Eol = (buildNum > 0 && buildNum < 22000);

    struct Check { const char* id; bool ok; const char* action; };
    std::vector<Check> checks;

    bool rdpOff = readDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server", L"fDenyTSConnections", v) ? (v != 0) : true;
    checks.push_back({"rdp", rdpOff, "disable-rdp"});

    bool smb1Off = readDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", L"SMB1", v) ? (v == 0) : true;
    checks.push_back({"smbv1", smb1Off, "disable-smbv1"});

    // Windows 11 24H2 requires signing without writing the value, so when it is not there Windows itself is asked
    const bool smbSign = readDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", L"RequireSecuritySignature", v)
                             ? v == 1
                             : powershell(L"try { exit 100 + [int][bool](Get-SmbServerConfiguration -ErrorAction Stop).RequireSecuritySignature } catch { exit 1 }") == 101;
    checks.push_back({"smb_signing", smbSign, "enable-smb-signing"});

    bool lsaPpl = readDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"RunAsPPL", v) && (v == 1 || v == 2);
    checks.push_back({"lsa_ppl", lsaPpl, "enable-lsa-ppl"});

    bool drvBlk = readDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config", L"VulnerableDriverBlocklistEnable", v) && v == 1;
    checks.push_back({"driver_blocklist", drvBlk, "enable-driver-blocklist"});

    bool hvciOn = readDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", L"Enabled", v) && v == 1;
    checks.push_back({"hvci", hvciOn, ""});

    bool llmnrOff = readDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", L"EnableMulticast", v) && v == 0;
    checks.push_back({"llmnr", llmnrOff, "disable-llmnr"});

    bool webCliOff = readDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\WebClient", L"Start", v) ? (v == 4) : true;
    checks.push_back({"webclient", webCliOff, "disable-webclient"});

    bool wshOff = readDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Script Host\\Settings", L"Enabled", v) && v == 0;
    checks.push_back({"wsh", wshOff, "block-wsh"});

    bool cfaOn = readDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\Controlled Folder Access", L"EnableControlledFolderAccess", v) && v == 1;
    checks.push_back({"cfa", cfaOn, "enable-cfa"});

    int score = 0;
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& c : checks) {
        if (c.ok) ++score;
        arr.push_back({{"id", c.id}, {"ok", c.ok}, {"action", c.action}});
    }
    // what Horus itself changed and can put back: action -> journal entry, the newest one that is not undone
    nlohmann::json undo = nlohmann::json::object();
    for (const auto& e : readJournal())
        if (e.is_object() && e.value("action", std::string()) == "harden" && !e.value("undone", false)) undo[e.value("what", std::string())] = e.value("id", std::string());
    nlohmann::json out = {
        {"score", score},
        {"total", static_cast<int>(checks.size())},
        {"build", buildStr + (ubr ? "." + std::to_string(ubr) : "")},
        {"displayVersion", dispVer},
        {"win10Eol", win10Eol},
        {"checks", arr},
        {"undo", undo}
    };
    return out.dump();
}

FixResult suspendProcess(uint32_t pid, bool freeze) {
    FixResult r;
    if (pid == 0 || pid == 4 || pid == GetCurrentProcessId()) {
        r.why = "refused: system or self PID";
        return r;
    }
    HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) {
        r.why = "could not open process (access denied or exited)";
        return r;
    }
    wchar_t img[MAX_PATH] = {};
    DWORD sz = MAX_PATH;
    if (QueryFullProcessImageNameW(h, 0, img, &sz)) {
        const std::string base = utf8(std::filesystem::path(img).filename().wstring());
        if (horus::behavior::isProtectedSystemProcess(base)) {
            CloseHandle(h);
            r.why = "refused: protected Windows or Horus process";
            return r;
        }
    }
    using NtProcFn = LONG(NTAPI*)(HANDLE);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto fn = ntdll ? reinterpret_cast<NtProcFn>(GetProcAddress(ntdll, freeze ? "NtSuspendProcess" : "NtResumeProcess")) : nullptr;
    if (fn && fn(h) == 0) {
        r.ok = true;
    } else {
        r.why = "NtSuspendProcess/NtResumeProcess failed";
    }
    CloseHandle(h);
    return r;
}

std::string behaviorAuditJson() {
    const auto baseDir = std::filesystem::path(horus::win::intel::cacheDir()).parent_path();
    const auto basePath = baseDir / L"behavior.json";
    horus::behavior::Baseline base;
    try {
        std::ifstream in(basePath);
        if (in) {
            const auto bj = nlohmann::json::parse(in);
            if (bj.is_object() && bj.contains("knownApps") && bj["knownApps"].is_array()) {
                for (const auto& a : bj["knownApps"])
                    if (a.is_string()) base.knownApps.insert(a.get<std::string>());
            }
            if (bj.is_object() && bj.contains("knownPairs") && bj["knownPairs"].is_array()) {
                for (const auto& p : bj["knownPairs"])
                    if (p.is_string()) base.knownPairs.insert(p.get<std::string>());
            }
        }
    } catch (...) {}

    struct RawProc { uint32_t pid; uint32_t ppid; std::string name; std::string path; };
    std::vector<RawProc> procs;
    std::map<uint32_t, std::string> pidToName;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof pe;
        if (Process32FirstW(snap, &pe)) {
            do {
                const std::string nm = utf8(pe.szExeFile);
                pidToName[pe.th32ProcessID] = nm;
                std::string full;
                HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                if (ph) {
                    wchar_t img[MAX_PATH] = {};
                    DWORD sz = MAX_PATH;
                    if (QueryFullProcessImageNameW(ph, 0, img, &sz)) full = utf8(img);
                    CloseHandle(ph);
                }
                procs.push_back({pe.th32ProcessID, pe.th32ParentProcessID, nm, full});
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }

    nlohmann::json flagged = nlohmann::json::array();
    for (const auto& p : procs) {
        horus::behavior::ProcessEvent ev{p.pid, p.ppid, p.name, pidToName.count(p.ppid) ? pidToName[p.ppid] : "", p.path};
        const auto v = horus::behavior::evaluate(ev, base);
        if (v.score >= 30) {
            flagged.push_back({
                {"pid", p.pid}, {"name", p.name}, {"parent", ev.parentName}, {"path", p.path},
                {"score", v.score}, {"reason", v.reason}, {"canFreeze", !v.protectedProc}
            });
        } else {
            horus::behavior::learn(base, ev);
        }
    }

    // Persist updated local-only behavioral baseline
    nlohmann::json saved = {{"knownApps", base.knownApps}, {"knownPairs", base.knownPairs}};
    std::error_code ec;
    std::filesystem::create_directories(baseDir, ec);
    { std::ofstream o(basePath, std::ios::binary | std::ios::trunc); o << saved.dump(); }

    nlohmann::json out = {
        {"processCount", static_cast<int>(procs.size())},
        {"learnedApps", static_cast<int>(base.knownApps.size())},
        {"flagged", flagged}
    };
    return out.dump();
}

}  // namespace horus::win
