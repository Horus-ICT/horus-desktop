// See lockdown_win.h. Everything it remembers is in HKLM\SOFTWARE\HorusShield\Lockdown: an administrator's key, because the
// scheduled task that ends it runs as Windows itself and must not take its instructions from a place any program can write.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "lockdown_win.h"

#include "fix_win.h"
#include "netguard_win.h"

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <lm.h>
#include <netfw.h>
#include <sddl.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <wtsapi32.h>
#include <nlohmann/json.hpp>

#include <ctime>
#include <filesystem>
#include <fstream>
#include <optional>
#include <vector>

#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "wtsapi32.lib")

namespace horus::win::lockdown {
namespace {

using horus::lockdown::Before;
using horus::lockdown::State;
namespace rules = horus::lockdown;
const wchar_t* const kKey = L"SOFTWARE\\HorusShield\\Lockdown";
const wchar_t* const kTask = L"Horus Shield\\Lockdown end";

std::string utf8(const std::wstring& w) {
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}
std::wstring wide(const std::string& s) {
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

// --- what is remembered ---------------------------------------------------------------------------------------------------
std::optional<std::string> note(const std::wstring& name) {
    wchar_t buf[512] = {};
    DWORD size = sizeof buf;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, kKey, name.c_str(), RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, buf, &size) != ERROR_SUCCESS) return std::nullopt;
    return utf8(buf);
}
bool setNote(const std::wstring& name, const std::string& text) {
    HKEY k = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kKey, 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS) return false;
    const std::wstring v = wide(text);
    const LSTATUS st = RegSetValueExW(k, name.c_str(), 0, REG_SZ, reinterpret_cast<const BYTE*>(v.c_str()), static_cast<DWORD>((v.size() + 1) * sizeof(wchar_t)));
    RegFlushKey(k);   // on disk before the change it describes: the power can go at any moment
    RegCloseKey(k);
    return st == ERROR_SUCCESS && note(name) == text;
}
void dropNote(const std::wstring& name) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kKey, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return;
    RegDeleteValueW(k, name.c_str());
    RegCloseKey(k);
}
std::wstring lockNote(const std::string& lock) { return L"lock:" + wide(lock); }                // "mine": Horus closed it; "already": it was closed
std::wstring valueNote(size_t i) { return L"before:" + std::to_wstring(i); }                    // settings()[i], as rules::keep wrote it

// --- registry doors -------------------------------------------------------------------------------------------------------
/** The person at the screen: an administrator prompt can be answered by another account, whose settings are not theirs. */
std::wstring userSid() {
    std::wstring out;
    wchar_t *name = nullptr, *domain = nullptr;
    DWORD n = 0;
    const DWORD session = WTSGetActiveConsoleSessionId();
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSUserName, &name, &n) && name && *name && WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSDomainName, &domain, &n)) {
        BYTE sid[SECURITY_MAX_SID_SIZE];
        wchar_t dom[256];
        DWORD a = sizeof sid, b = 256;
        SID_NAME_USE use{};
        LPWSTR text = nullptr;
        if (LookupAccountNameW(nullptr, (std::wstring(domain ? domain : L"") + L"\\" + name).c_str(), sid, &a, dom, &b, &use) && ConvertSidToStringSidW(sid, &text)) { out = text; LocalFree(text); }
    }
    if (name) WTSFreeMemory(name);
    if (domain) WTSFreeMemory(domain);
    if (!out.empty()) return out;
    HANDLE tok = nullptr;   // nobody at the screen: whoever runs this
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        BYTE buf[256];
        DWORD got = 0;
        LPWSTR text = nullptr;
        if (GetTokenInformation(tok, TokenUser, buf, sizeof buf, &got) && ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid, &text)) { out = text; LocalFree(text); }
        CloseHandle(tok);
    }
    return out;
}
struct Place { HKEY root; std::wstring sub; };
Place place(const rules::Setting& s, const std::wstring& sid) {
    return s.user ? Place{HKEY_USERS, sid + L"\\" + wide(s.subkey)} : Place{HKEY_LOCAL_MACHINE, wide(s.subkey)};
}
/** Nothing when it cannot be read, or is not a number: then it could not be put back. */
std::optional<Before> valueNow(const rules::Setting& s, const std::wstring& sid) {
    const Place p = place(s, sid);
    HKEY k = nullptr;
    const LSTATUS o = RegOpenKeyExW(p.root, p.sub.c_str(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k);
    if (o == ERROR_FILE_NOT_FOUND) return Before{};
    if (o != ERROR_SUCCESS) return std::nullopt;
    DWORD type = 0, v = 0, size = sizeof v;
    const LSTATUS q = RegQueryValueExW(k, wide(s.value).c_str(), nullptr, &type, reinterpret_cast<BYTE*>(&v), &size);
    RegCloseKey(k);
    if (q == ERROR_FILE_NOT_FOUND) return Before{};
    return q == ERROR_SUCCESS && type == REG_DWORD ? std::optional<Before>(Before{true, v}) : std::nullopt;
}
bool setValue(const rules::Setting& s, const std::wstring& sid, const Before& to) {
    const Place p = place(s, sid);
    HKEY k = nullptr;
    const std::wstring name = wide(s.value);
    if (RegCreateKeyExW(p.root, p.sub.c_str(), 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS) return false;
    const DWORD v = to.value;
    if (to.has) RegSetValueExW(k, name.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE*>(&v), sizeof v);
    else RegDeleteValueW(k, name.c_str());
    RegCloseKey(k);
    const auto now = valueNow(s, sid);
    return now && now->has == to.has && (!to.has || now->value == to.value);
}
bool shut(const rules::Setting& s, const std::optional<Before>& now) { return now && now->has && now->value == s.set; }

// --- the download tools ---------------------------------------------------------------------------------------------------
struct Firewall {
    INetFwPolicy2* p = nullptr;
    INetFwRules* r = nullptr;
    bool com = SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED));
    Firewall() { if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2), reinterpret_cast<void**>(&p))) && p) p->get_Rules(&r); }
    ~Firewall() { if (r) r->Release(); if (p) p->Release(); if (com) CoUninitialize(); }
    Firewall(const Firewall&) = delete;
    Firewall& operator=(const Firewall&) = delete;
};
struct Str { BSTR b; explicit Str(const std::wstring& s) : b(SysAllocString(s.c_str())) {} ~Str() { SysFreeString(b); } Str(const Str&) = delete; Str& operator=(const Str&) = delete; };

/** Each tool, 64-bit and 32-bit, that is on this computer. .NET's tools are in their own folders. */
std::vector<std::pair<std::wstring, std::wstring>> tools() {
    std::vector<std::pair<std::wstring, std::wstring>> out;
    wchar_t win[MAX_PATH] = {};
    GetWindowsDirectoryW(win, MAX_PATH);
    const std::wstring w = win;
    for (const auto& f : rules::fetchers())
        for (const wchar_t* d : {L"\\System32\\", L"\\SysWOW64\\", L"\\", L"\\Microsoft.NET\\Framework64\\v4.0.30319\\", L"\\Microsoft.NET\\Framework\\v4.0.30319\\"}) {
            const std::wstring path = w + d + wide(f);
            if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) out.emplace_back(L"Horus Lockdown: " + path.substr(w.size() + 1), path);
        }
    return out;
}
bool hasRule(const Firewall& f, const std::wstring& name) {
    INetFwRule* r = nullptr;
    const Str n(name);
    if (!f.r || FAILED(f.r->Item(n.b, &r)) || !r) return false;
    VARIANT_BOOL on = VARIANT_FALSE;
    NET_FW_ACTION act = NET_FW_ACTION_ALLOW;
    r->get_Enabled(&on);
    r->get_Action(&act);
    r->Release();
    return on && act == NET_FW_ACTION_BLOCK;
}
bool fetchShut(const Firewall& f) {
    const auto t = tools();
    if (t.empty()) return false;
    for (const auto& [name, path] : t) if (!hasRule(f, name)) return false;
    return true;
}
void openFetch(const Firewall& f) {
    if (!f.r) return;
    for (const auto& [name, path] : tools()) {
        const Str n(name);
        for (int i = 0; i < 8; ++i) {   // one name can stand for several rules
            INetFwRule* r = nullptr;
            if (FAILED(f.r->Item(n.b, &r)) || !r) break;
            r->Release();
            f.r->Remove(n.b);
        }
    }
}
bool shutFetch(const Firewall& f) {
    if (!f.r) return false;
    openFetch(f);
    for (const auto& [name, path] : tools()) {
        INetFwRule* r = nullptr;
        if (FAILED(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwRule), reinterpret_cast<void**>(&r))) || !r) return false;
        const Str n(name), a(path), g(L"Horus Shield");
        r->put_Name(n.b); r->put_ApplicationName(a.b); r->put_Grouping(g.b);
        r->put_Direction(NET_FW_RULE_DIR_OUT); r->put_Action(NET_FW_ACTION_BLOCK); r->put_Profiles(NET_FW_PROFILE2_ALL); r->put_Enabled(VARIANT_TRUE);
        const bool ok = SUCCEEDED(f.r->Add(r));
        r->Release();
        if (!ok) return false;
    }
    return fetchShut(f);
}

// --- the end --------------------------------------------------------------------------------------------------------------
int run(const std::wstring& exe, const std::wstring& args) {
    wchar_t sys[MAX_PATH] = {};
    GetSystemDirectoryW(sys, MAX_PATH);
    const std::wstring path = std::wstring(sys) + L"\\" + exe;
    std::wstring cmd = L"\"" + path + L"\" " + args;
    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(path.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return -1;
    DWORD code = 1;
    WaitForSingleObject(pi.hProcess, 30000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}
/** Where the copy that ends it lives: a folder only an administrator can write, since Windows itself will run it. */
std::filesystem::path endFolder() {
    PWSTR p = nullptr;
    std::filesystem::path out;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &p)) && p) out = std::filesystem::path(p) / L"Horus Shield Lockdown";
    CoTaskMemFree(p);
    return out;
}
bool planEnd(int64_t when) {
    const auto dir = endFolder();
    if (dir.empty()) return false;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    wchar_t me[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, me, MAX_PATH);
    if (!CopyFileW(me, (dir / L"horus-scan.exe").c_str(), FALSE)) return false;
    for (const wchar_t* dll : {L"vcruntime140.dll", L"vcruntime140_1.dll", L"msvcp140.dll"}) CopyFileW((std::filesystem::path(me).parent_path() / dll).c_str(), (dir / dll).c_str(), FALSE);
    const time_t t = static_cast<time_t>(when);
    tm u{};
    gmtime_s(&u, &t);
    wchar_t at[32];
    wcsftime(at, 32, L"%Y-%m-%dT%H:%M:%SZ", &u);
    // at the chosen time; at the next start if the PC was off then
    const std::wstring xml = L"\xFEFF<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><RegistrationInfo><Author>Horus Shield</Author>"
        L"<Description>Ends Horus Lockdown at the time the person chose and puts the settings back.</Description></RegistrationInfo><Triggers><TimeTrigger><StartBoundary>" + std::wstring(at) +
        L"</StartBoundary><Enabled>true</Enabled></TimeTrigger><BootTrigger><Enabled>true</Enabled></BootTrigger><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers><Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>"
        L"<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable>"
        L"<ExecutionTimeLimit>PT10M</ExecutionTimeLimit><Enabled>true</Enabled><RestartOnFailure><Interval>PT1M</Interval><Count>5</Count></RestartOnFailure></Settings><Actions Context=\"Author\"><Exec><Command>\"" +
        (dir / L"horus-scan.exe").wstring() + L"\"</Command><Arguments>--lockdown end</Arguments></Exec></Actions></Task>";
    const auto file = dir / L"end.xml";
    {
        std::ofstream o(file, std::ios::binary | std::ios::trunc);
        o.write(reinterpret_cast<const char*>(xml.data()), static_cast<std::streamsize>(xml.size() * sizeof(wchar_t)));
        if (!o) return false;
    }
    return run(L"schtasks.exe", L"/create /f /tn \"" + std::wstring(kTask) + L"\" /xml \"" + file.wstring() + L"\"") == 0;
}
void forgetEnd() {
    run(L"schtasks.exe", L"/delete /f /tn \"" + std::wstring(kTask) + L"\"");
    const auto dir = endFolder();
    std::error_code ec;
    for (const wchar_t* f : {L"horus-scan.exe", L"vcruntime140.dll", L"vcruntime140_1.dll", L"msvcp140.dll", L"end.xml"}) {
        const auto p = dir / f;   // by name, never a whole folder; what is running now goes at the next start
        if (GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES && !DeleteFileW(p.c_str())) MoveFileExW(p.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
    if (!RemoveDirectoryW(dir.c_str()) && GetFileAttributesW(dir.c_str()) != INVALID_FILE_ATTRIBUTES) MoveFileExW(dir.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
}

// --- one door at a time ---------------------------------------------------------------------------------------------------
bool isOn() { return note(L"on") == "1"; }
int64_t endsAt() { const auto u = note(L"until"); return u ? _strtoi64(u->c_str(), nullptr, 10) : 0; }

/** Is it closed now? Nothing: cannot be told (Defender is not running, or [quick]). */
std::optional<bool> closedNow(const std::string& id, const std::wstring& sid, bool quick) {
    if (id == "network") return netguard::isStealthModeEnabled();
    if (id == "sites") return dnsFiltered();
    if (id == "files") { if (quick) return std::nullopt; const auto v = hardeningNow("enable-cfa"); return v ? std::optional<bool>(v->has && v->value == 1) : std::nullopt; }
    if (id == "fetch") return fetchShut(Firewall());
    bool any = false;
    for (const auto& s : rules::settings()) if (id == s.lock) { any = true; if (!shut(s, valueNow(s, sid))) return false; }
    return any ? std::optional<bool>(true) : std::nullopt;
}

void close(const std::string& id, const std::wstring& sid) {
    const auto already = closedNow(id, sid, false);
    if (already == true) { setNote(lockNote(id), "already"); return; }
    if (id == "files") {
        const auto v = hardeningNow("enable-cfa");
        if (v && setNote(L"before:files", rules::keep({v->has, v->value})) && setNote(lockNote(id), "mine")) hardeningSet("enable-cfa", {true, 1});
        return;
    }
    if (id == "sites" && IsOS(OS_DOMAINMEMBER)) { setNote(lockNote(id), "left"); return; }   // the company's own
    const auto& all = rules::settings();
    for (size_t i = 0; i < all.size(); ++i) {
        if (id != all[i].lock) continue;
        const auto now = valueNow(all[i], sid);
        if (!now || !setNote(valueNote(i), rules::keep(*now))) return;   // what cannot be put back is not changed
    }
    if (!setNote(lockNote(id), "mine")) return;
    if (id == "network") netguard::setStealthMode(true);
    else if (id == "sites") setSafeDns("security");
    else if (id == "fetch") shutFetch(Firewall());
    else for (const auto& s : all) if (id == s.lock) setValue(s, sid, {true, s.set});
}

/** True when it is as it was. A value something else changed since is left as it is. */
bool open(const std::string& id, const std::wstring& sid) {
    const auto whose = note(lockNote(id));
    if (!whose) return true;
    bool ok = true;
    if (*whose == "mine") {
        if (id == "network") ok = netguard::setStealthMode(false) == netguard::Stealth::Done;
        else if (id == "sites") ok = setSafeDns("restore").ok;
        else if (id == "fetch") { const Firewall f; openFetch(f); ok = f.r != nullptr; for (const auto& [name, path] : tools()) ok = ok && !hasRule(f, name); }
        else if (id == "files") {
            const auto was = rules::kept(note(L"before:files").value_or(""));
            const auto now = hardeningNow("enable-cfa");
            ok = was && now && (now->value != 1 || hardeningSet("enable-cfa", {was->has, was->value}));
            if (ok) dropNote(L"before:files");
        } else {
            const auto& all = rules::settings();
            for (size_t i = 0; i < all.size(); ++i) {
                if (id != all[i].lock) continue;
                const auto was = rules::kept(note(valueNote(i)).value_or(""));
                if (!was) continue;
                if (all[i].user) {   // the person's settings are there only while they are signed in: later, at the next sign-in
                    HKEY h = nullptr;
                    if (RegOpenKeyExW(HKEY_USERS, sid.c_str(), 0, KEY_QUERY_VALUE, &h) != ERROR_SUCCESS) { ok = false; continue; }
                    RegCloseKey(h);
                }
                if (shut(all[i], valueNow(all[i], sid)) && !setValue(all[i], sid, *was)) { ok = false; continue; }
                dropNote(valueNote(i));
            }
        }
    }
    if (ok) dropNote(lockNote(id));
    return ok;
}

nlohmann::json text(const horus::Text& t) { return {{"eg", t.eg}, {"ar", t.ar}, {"en", t.en}}; }

std::string report(bool quick, bool ok, const std::string& why) {
    const bool on = isOn();
    const std::wstring sid = wide(note(L"user").value_or(""));
    nlohmann::json doors = nlohmann::json::array();
    for (const auto& l : rules::locks()) {
        State s = State::Open;
        if (const auto whose = note(lockNote(l.id)); on) {
            const auto now = closedNow(l.id, sid, quick);
            if (!whose) s = State::Unavailable;
            else if (*whose == "left") s = State::Unavailable;
            else if (!now) s = quick ? State::Closed : State::Unavailable;
            else if (*now) s = *whose == "already" ? State::AlreadyClosed : State::Closed;
            else s = note(L"ready") == "1" ? State::Opened : State::Failed;
        }
        doors.push_back({{"id", l.id}, {"state", rules::name(s)}, {"title", text(l.title)}, {"cost", text(l.cost)}});
    }
    return nlohmann::json({{"ok", ok}, {"why", why}, {"on", on}, {"until", on ? endsAt() : 0}, {"since", on ? _strtoi64(note(L"since").value_or("0").c_str(), nullptr, 10) : 0}, {"doors", doors}})
        .dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

}  // namespace

std::string status(bool quick) { return report(quick, true, ""); }

std::string on(int hours) {
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    const auto end = rules::until(hours, now);
    if (!end) return report(true, false, "hours must be 0 to 720");
    if (isOn()) {   // already on: only the time changes
        if (!setNote(L"until", std::to_string(*end))) return report(true, false, "administrator rights required");
        if (*end ? !planEnd(*end) : (forgetEnd(), false)) return report(true, false, "the time it ends could not be planned");
        return report(false, true, "");
    }
    const std::wstring sid = userSid();
    if (sid.empty() || !setNote(L"user", utf8(sid)) || !setNote(L"since", std::to_string(now)) || !setNote(L"until", std::to_string(*end))) return report(true, false, "administrator rights required");
    // the way back first: if it cannot be planned, nothing is closed
    if (*end && !planEnd(*end)) return report(true, false, "the time it ends could not be planned");
    dropNote(L"ready");
    if (!setNote(L"on", "1")) return report(true, false, "administrator rights required");
    for (const auto& l : rules::locks()) close(l.id, sid);
    std::string out = report(false, true, "");
    setNote(L"ready", "1");
    return out;
}

std::string off(bool onlyIfOver) {
    if (!isOn()) { if (onlyIfOver) forgetEnd(); return report(true, true, ""); }
    if (onlyIfOver && !rules::over(endsAt(), static_cast<int64_t>(std::time(nullptr)) + 30)) return report(true, true, "not yet");
    if (!setNote(L"ready", "1")) return report(true, false, "administrator rights required");
    const std::wstring sid = wide(note(L"user").value_or(""));
    std::string left;
    for (auto l = rules::locks().rbegin(); l != rules::locks().rend(); ++l) if (!open(l->id, sid)) left += (left.empty() ? "" : ",") + std::string(l->id);
    if (!left.empty()) return report(false, false, "not put back: " + left);   // still remembered: it can be tried again
    for (const wchar_t* n : {L"on", L"ready", L"until", L"since", L"user"}) dropNote(n);
    forgetEnd();
    return report(true, true, "");
}

std::string look() {
    rules::Facts f;
    SHARE_INFO_1* s = nullptr;
    DWORD got = 0, total = 0;
    if (NetShareEnum(nullptr, 1, reinterpret_cast<BYTE**>(&s), MAX_PREFERRED_LENGTH, &got, &total, nullptr) == NERR_Success && s)
        for (DWORD i = 0; i < got; ++i) {
            const std::wstring n = s[i].shi1_netname;
            if (!(s[i].shi1_type & STYPE_SPECIAL) && !n.empty() && n.back() != L'$') f.shares.push_back(utf8(n));
        }
    if (s) NetApiBufferFree(s);
    DWORD v = 1, size = sizeof v;
    f.remoteDesktop = RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server", L"fDenyTSConnections", RRF_RT_REG_DWORD, nullptr, &v, &size) == ERROR_SUCCESS && v == 0;
    for (const HKEY root : {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE}) {
        HKEY k = nullptr;
        if (RegOpenKeyExW(root, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) continue;
        for (DWORD i = 0;; ++i) {
            wchar_t name[256], data[2048];
            DWORD a = 256, b = sizeof data - sizeof(wchar_t), type = 0;
            const LSTATUS st = RegEnumValueW(k, i, name, &a, nullptr, &type, reinterpret_cast<BYTE*>(data), &b);
            if (st == ERROR_NO_MORE_ITEMS) break;
            if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) { if (i > 500) break; continue; }
            data[b / sizeof(wchar_t)] = 0;
            std::wstring low = data;
            for (auto& c : low) c = static_cast<wchar_t>(towlower(c));
            if (low.find(L".vbs") != std::wstring::npos || low.find(L".js\"") != std::wstring::npos || low.find(L".wsf") != std::wstring::npos || low.find(L"wscript") != std::wstring::npos || low.find(L"cscript") != std::wstring::npos) f.scripts.push_back(utf8(name));
        }
        RegCloseKey(k);
    }
    f.managed = IsOS(OS_DOMAINMEMBER) != FALSE;
    f.defender = hardeningNow("enable-cfa").has_value();
    nlohmann::json costs = nlohmann::json::array(), doors = nlohmann::json::array();
    for (const auto& c : rules::costsHere(f)) costs.push_back(text(c));
    for (const auto& l : rules::locks()) doors.push_back({{"id", l.id}, {"title", text(l.title)}, {"cost", text(l.cost)}});
    return nlohmann::json({{"here", costs}, {"doors", doors}}).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

}  // namespace horus::win::lockdown
