// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "collect.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <taskschd.h>
#include <comdef.h>
#include <wbemidl.h>
#include <lm.h>
#include <iphlpapi.h>
#include <wlanapi.h>
#include <sddl.h>
#include <netfw.h>
#include <natupnp.h>
#include <mscat.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <ctime>
#include <regex>
#include <sstream>
#include <thread>
#include <nlohmann/json.hpp>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "wlanapi.lib")
#pragma comment(lib, "ws2_32.lib")

namespace horus::win {

static std::string utf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

static std::wstring wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string expand(const std::string& s) {
    const std::wstring in = wide(s);
    const DWORD n = ExpandEnvironmentStringsW(in.c_str(), nullptr, 0);
    if (n == 0) return s;
    std::wstring out(n, L'\0');
    ExpandEnvironmentStringsW(in.c_str(), out.data(), n);
    if (!out.empty() && out.back() == L'\0') out.pop_back();
    return utf8(out);
}

static std::string systemRoot() {
    wchar_t buf[MAX_PATH] = {};
    const UINT n = GetWindowsDirectoryW(buf, MAX_PATH);
    return n ? utf8(std::wstring(buf, n)) : "C:\\Windows";
}

static std::string sha256(const std::wstring& path) {
    std::ifstream f(std::filesystem::path(path), std::ios::binary);
    if (!f) return {};
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return {};
    std::string out;
    if (BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0) == 0) {
        std::vector<char> buf(1 << 16);
        bool ok = true;
        while (f) {
            f.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            const auto got = f.gcount();
            if (got > 0 && BCryptHashData(h, reinterpret_cast<PUCHAR>(buf.data()), static_cast<ULONG>(got), 0) != 0) { ok = false; break; }
        }
        unsigned char digest[32] = {};
        if (ok && BCryptFinishHash(h, digest, sizeof digest, 0) == 0) {
            static const char* hex = "0123456789abcdef";
            for (unsigned char b : digest) { out += hex[b >> 4]; out += hex[b & 15]; }
        }
        BCryptDestroyHash(h);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return out;
}

/** Windows' own files are mostly signed in a catalog (.cat) rather than inside the file, as
 *  Get-AuthenticodeSignature in v0.7 also handled. Returns the catalog that lists this file's hash, or empty. */
static std::wstring catalogFor(const std::wstring& path, std::wstring* memberTag) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return {};
    std::wstring out;
    HCATADMIN admin = nullptr;
    // SHA-256 catalogs first (current Windows), then SHA-1 (older catalogs)
    for (const wchar_t* alg : {BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA1_ALGORITHM}) {
        if (!CryptCATAdminAcquireContext2(&admin, nullptr, alg, nullptr, 0)) continue;
        DWORD n = 0;
        SetFilePointer(f, 0, nullptr, FILE_BEGIN);
        CryptCATAdminCalcHashFromFileHandle2(admin, f, &n, nullptr, 0);
        std::vector<BYTE> hash(n);
        SetFilePointer(f, 0, nullptr, FILE_BEGIN);
        if (n && CryptCATAdminCalcHashFromFileHandle2(admin, f, &n, hash.data(), 0)) {
            HCATINFO info = CryptCATAdminEnumCatalogFromHash(admin, hash.data(), n, 0, nullptr);
            if (info) {
                CATALOG_INFO ci = {};
                ci.cbStruct = sizeof ci;
                if (CryptCATCatalogInfoFromContext(info, &ci, 0)) {
                    out = ci.wszCatalogFile;
                    static const wchar_t* hex = L"0123456789ABCDEF";
                    memberTag->clear();
                    for (BYTE b : hash) { *memberTag += hex[b >> 4]; *memberTag += hex[b & 15]; }
                }
                CryptCATAdminReleaseCatalogContext(admin, info, 0);
            }
        }
        CryptCATAdminReleaseContext(admin, 0);
        if (!out.empty()) break;
    }
    CloseHandle(f);
    return out;
}

/** Authenticode from the file (embedded or catalog): no revocation lookup over the network, no UI. */
static std::string signature(const std::wstring& path, std::string* signer) {
    WINTRUST_FILE_INFO fi = {};
    fi.cbStruct = sizeof fi;
    fi.pcwszFilePath = path.c_str();
    WINTRUST_DATA wd = {};
    wd.cbStruct = sizeof wd;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    std::wstring tag;
    const std::wstring cat = catalogFor(path, &tag);
    WINTRUST_CATALOG_INFO ci = {};
    if (!cat.empty()) {
        // a file whose hash is in a Windows catalog: verify the catalog's signature for this member
        ci.cbStruct = sizeof ci;
        ci.pcwszCatalogFilePath = cat.c_str();
        ci.pcwszMemberFilePath = path.c_str();
        ci.pcwszMemberTag = tag.c_str();
        wd.dwUnionChoice = WTD_CHOICE_CATALOG;
        wd.pCatalog = &ci;
    }
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG r = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wd);
    if (signer && r == ERROR_SUCCESS) {
        if (auto* prov = WTHelperProvDataFromStateData(wd.hWVTStateData)) {
            if (auto* sgn = WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0)) {
                if (auto* cert = WTHelperGetProvCertFromChain(sgn, 0)) {
                    wchar_t name[256] = {};
                    CertGetNameStringW(cert->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, 256);
                    *signer = utf8(name);
                }
            }
        }
    }
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wd);
    switch (r) {
        case ERROR_SUCCESS: return "Valid";
        case TRUST_E_NOSIGNATURE: case TRUST_E_SUBJECT_FORM_UNKNOWN: case TRUST_E_PROVIDER_UNKNOWN: return "NotSigned";
        case TRUST_E_BAD_DIGEST: return "HashMismatch";
        case CERT_E_UNTRUSTEDROOT: case CERT_E_CHAINING: return "UnknownRoot";
        case TRUST_E_EXPLICIT_DISTRUST: return "Distrusted";
        case CERT_E_EXPIRED: return "Expired";
        default: return "Untrusted";
    }
}

std::string fileSha256(const std::wstring& path) { return sha256(path); }

bool bytesSigned(const std::string& b) {
    // no certificate in its headers: not signed, and nothing needs to be written
    auto u32 = [&](size_t at) { uint32_t v = 0; if (at + 4 <= b.size()) std::memcpy(&v, b.data() + at, 4); return v; };
    const size_t nt = u32(60), opt = nt + 24;
    if (b.size() < 64 || nt > b.size() - 64 || u32(nt) != 0x4550) return false;
    const size_t dir = opt + ((u32(opt) & 0xFFFF) == 0x20b ? 112 : 96) + 4 * 8;
    if (!u32(dir) || !u32(dir + 4)) return false;
    wchar_t folder[MAX_PATH] = {}, file[MAX_PATH] = {};
    if (!GetTempPathW(MAX_PATH, folder) || !GetTempFileNameW(folder, L"hzs", 0, file)) return false;   // ends in .tmp
    bool ok = false;
    HANDLE h = CreateFileW(file, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD done = 0;
        ok = WriteFile(h, b.data(), static_cast<DWORD>(b.size()), &done, nullptr) && done == b.size();
        CloseHandle(h);
    }
    if (ok) ok = signature(file, nullptr) == "Valid";
    DeleteFileW(file);
    return ok;
}

FileInfo fileInfo(const std::string& pathIn) {
    FileInfo f;
    f.path = pathIn;
    if (pathIn.empty()) return f;
    std::wstring p = wide(pathIn);
    // a bare program name (notepad) is looked up the way Windows starts it
    if (p.find(L'\\') == std::wstring::npos) {
        wchar_t found[MAX_PATH] = {};
        if (SearchPathW(nullptr, p.c_str(), L".exe", MAX_PATH, found, nullptr)) { p = found; f.path = utf8(p); }
    }
    const DWORD attr = GetFileAttributesW(p.c_str());
    f.exists = attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
    if (!f.exists) return f;
    f.signature = signature(p, &f.signer);
    f.sha256 = sha256(p);
    // Horus's own programs, only in the folder this one runs from
    static const std::string here = [] {
        wchar_t exe[MAX_PATH] = {};
        const DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
        return n > 0 && n < MAX_PATH ? utf8(std::wstring(exe, n)) : std::string();
    }();
    f.own = horus::isOwnProgram(utf8(p), here);
    return f;
}

static void readRun(HKEY root, const wchar_t* sub, REGSAM view, const char* rootName, const char* runAs, std::vector<Autostart>& out) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | view, &k) != ERROR_SUCCESS) return;
    const std::string sr = systemRoot();
    for (DWORD i = 0;; ++i) {
        wchar_t name[16384]; DWORD nameLen = 16384;
        DWORD type = 0, size = 0;
        LONG r = RegEnumValueW(k, i, name, &nameLen, nullptr, &type, nullptr, &size);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) continue;
        std::wstring data(size / sizeof(wchar_t) + 1, L'\0');
        nameLen = 16384; DWORD sz = static_cast<DWORD>(data.size() * sizeof(wchar_t));
        if (RegEnumValueW(k, i, name, &nameLen, nullptr, &type, reinterpret_cast<LPBYTE>(data.data()), &sz) != ERROR_SUCCESS) continue;
        data.resize(wcsnlen(data.c_str(), data.size()));
        Autostart a;
        a.kind = "run";
        a.name = utf8(std::wstring(name, nameLen));
        a.where = std::string(rootName) + "\\" + utf8(sub) + (view == KEY_WOW64_32KEY ? " (32-bit)" : "");
        a.command = utf8(data);
        a.runAs = runAs;
        a.file = fileInfo(exeFromCommand(expand(a.command), sr));
        out.push_back(a);
    }
    RegCloseKey(k);
}

static void readStartup(int csidl, const char* runAs, std::vector<Autostart>& out) {
    wchar_t dir[MAX_PATH] = {};
    if (SHGetFolderPathW(nullptr, csidl, nullptr, SHGFP_TYPE_CURRENT, dir) != S_OK) return;
    std::error_code ec;
    for (const auto& e : std::filesystem::directory_iterator(dir, ec)) {
        if (!e.is_regular_file(ec)) continue;
        const std::string name = utf8(e.path().filename().wstring());
        if (lower(name) == "desktop.ini") continue;
        Autostart a;
        a.kind = "startup";
        a.name = name;
        a.where = utf8(dir);
        a.command = utf8(e.path().wstring());
        a.runAs = runAs;
        a.file = fileInfo(a.command);
        out.push_back(a);
    }
}

std::vector<Autostart> runKeysAndStartup() {
    std::vector<Autostart> out;
    const wchar_t* keys[] = {L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"};
    for (const wchar_t* k : keys) {
        readRun(HKEY_CURRENT_USER, k, 0, "HKCU", "Current user", out);
        readRun(HKEY_LOCAL_MACHINE, k, KEY_WOW64_64KEY, "HKLM", "All users", out);
        readRun(HKEY_LOCAL_MACHINE, k, KEY_WOW64_32KEY, "HKLM", "All users", out);
    }
    readStartup(CSIDL_STARTUP, "Current user", out);
    readStartup(CSIDL_COMMON_STARTUP, "All users", out);
    return out;
}

std::vector<Autostart> services() {
    std::vector<Autostart> out;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return out;
    DWORD need = 0, count = 0, resume = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, nullptr, 0, &need, &count, &resume, nullptr);
    std::vector<BYTE> buf(need + 4096);
    resume = 0;
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf.data(), static_cast<DWORD>(buf.size()), &need, &count, &resume, nullptr)) {
        auto* s = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
        const std::string sr = systemRoot();
        const std::string winDir = lower(sr) + "\\";
        for (DWORD i = 0; i < count; ++i) {
            SC_HANDLE svc = OpenServiceW(scm, s[i].lpServiceName, SERVICE_QUERY_CONFIG);
            if (!svc) continue;
            DWORD n = 0;
            QueryServiceConfigW(svc, nullptr, 0, &n);
            std::vector<BYTE> cb(n + 64);
            auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cb.data());
            if (QueryServiceConfigW(svc, cfg, static_cast<DWORD>(cb.size()), &n) && cfg->lpBinaryPathName) {
                Autostart a;
                a.kind = "service";
                a.name = utf8(s[i].lpServiceName);
                a.where = "Services";
                a.command = utf8(cfg->lpBinaryPathName);
                a.runAs = cfg->lpServiceStartName ? utf8(cfg->lpServiceStartName) : "LocalSystem";
                const std::string exe = exeFromCommand(expand(a.command), sr);
                // Windows' own services are checked by Windows; only third-party programs are read here
                if (lower(exe).rfind(winDir, 0) != 0) { a.file = fileInfo(exe); out.push_back(a); }
            }
            CloseServiceHandle(svc);
        }
    }
    CloseServiceHandle(scm);
    return out;
}

namespace {
template <class T> struct Com {
    T* p = nullptr;
    ~Com() { if (p) p->Release(); }
    T** put() { return &p; }
    T* operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};
struct Bstr {
    BSTR b = nullptr;
    ~Bstr() { SysFreeString(b); }
    BSTR* put() { return &b; }
    std::wstring str() const { return b ? std::wstring(b, SysStringLen(b)) : std::wstring(); }
};
}  // namespace

static void readTaskFolder(ITaskFolder* folder, const std::string& sr, std::vector<Autostart>& out, int depth) {
    if (depth > 16) return;
    Bstr path;
    folder->get_Path(path.put());
    const std::wstring fp = path.str();
    // Windows' own tasks live under \Microsoft\ and are left out, as v0.7 did
    if (_wcsicmp(fp.c_str(), L"\\Microsoft") == 0 || _wcsnicmp(fp.c_str(), L"\\Microsoft\\", 11) == 0) return;

    Com<IRegisteredTaskCollection> tasks;
    if (SUCCEEDED(folder->GetTasks(TASK_ENUM_HIDDEN, tasks.put())) && tasks) {
        LONG n = 0;
        tasks->get_Count(&n);
        for (LONG i = 1; i <= n; ++i) {
            Com<IRegisteredTask> t;
            if (FAILED(tasks->get_Item(_variant_t(i), t.put())) || !t) continue;
            Bstr tpath;
            t->get_Path(tpath.put());
            VARIANT_BOOL enabled = VARIANT_TRUE;
            t->get_Enabled(&enabled);
            Com<ITaskDefinition> def;
            if (FAILED(t->get_Definition(def.put())) || !def) continue;
            std::string runAs;
            Com<IPrincipal> pr;
            if (SUCCEEDED(def->get_Principal(pr.put())) && pr) {
                Bstr uid, gid;
                pr->get_UserId(uid.put());
                pr->get_GroupId(gid.put());
                runAs = utf8(uid.str().empty() ? gid.str() : uid.str());
                TASK_RUNLEVEL_TYPE lvl = TASK_RUNLEVEL_LUA;
                pr->get_RunLevel(&lvl);
                if (lvl == TASK_RUNLEVEL_HIGHEST) runAs += " (highest)";
            }
            if (runAs.empty()) runAs = "Current user";
            Com<IActionCollection> acts;
            if (FAILED(def->get_Actions(acts.put())) || !acts) continue;
            LONG na = 0;
            acts->get_Count(&na);
            for (LONG a = 1; a <= na; ++a) {
                Com<IAction> act;
                if (FAILED(acts->get_Item(a, act.put())) || !act) continue;
                TASK_ACTION_TYPE type;
                if (FAILED(act->get_Type(&type)) || type != TASK_ACTION_EXEC) continue;   // COM handlers are for a later phase
                Com<IExecAction> ex;
                if (FAILED(act->QueryInterface(IID_IExecAction, reinterpret_cast<void**>(ex.put()))) || !ex) continue;
                Bstr prog, args;
                ex->get_Path(prog.put());
                ex->get_Arguments(args.put());
                std::string p = utf8(prog.str());
                // the program field may be quoted or hold variables
                std::string cmd = p.find(' ') != std::string::npos && p.front() != '"' ? "\"" + p + "\"" : p;
                if (!args.str().empty()) cmd += " " + utf8(args.str());
                Autostart s;
                s.kind = "task";
                s.name = utf8(tpath.str());
                s.where = std::string("Task Scheduler") + (enabled == VARIANT_FALSE ? " (disabled)" : "");
                s.command = cmd;
                s.runAs = runAs;
                s.file = fileInfo(exeFromCommand(expand(cmd), sr));
                out.push_back(s);
            }
        }
    }
    Com<ITaskFolderCollection> subs;
    if (SUCCEEDED(folder->GetFolders(0, subs.put())) && subs) {
        LONG n = 0;
        subs->get_Count(&n);
        for (LONG i = 1; i <= n; ++i) {
            Com<ITaskFolder> sub;
            if (SUCCEEDED(subs->get_Item(_variant_t(i), sub.put())) && sub) readTaskFolder(sub.p, sr, out, depth + 1);
        }
    }
}

/** A WMI property as text: scalars give one value, string arrays give each element. */
static std::vector<std::string> wmiValues(IWbemClassObject* o, const wchar_t* name) {
    std::vector<std::string> out;
    VARIANT v;
    VariantInit(&v);
    if (FAILED(o->Get(name, 0, &v, nullptr, nullptr))) return out;
    if ((v.vt & VT_ARRAY) && v.parray) {
        LONG lo = 0, hi = -1;
        SafeArrayGetLBound(v.parray, 1, &lo);
        SafeArrayGetUBound(v.parray, 1, &hi);
        for (LONG i = lo; i <= hi; ++i) {
            VARIANT e;
            VariantInit(&e);
            const VARTYPE t = static_cast<VARTYPE>(v.vt & ~VT_ARRAY);
            if (t == VT_BSTR) {
                BSTR b = nullptr;
                if (SUCCEEDED(SafeArrayGetElement(v.parray, &i, &b)) && b) { out.push_back(utf8(std::wstring(b, SysStringLen(b)))); SysFreeString(b); }
            } else if (t == VT_I4 || t == VT_UI4 || t == VT_INT || t == VT_UINT) {
                long n = 0;
                if (SUCCEEDED(SafeArrayGetElement(v.parray, &i, &n))) out.push_back(std::to_string(n));
            }
            VariantClear(&e);
        }
    } else if (v.vt != VT_NULL && v.vt != VT_EMPTY) {
        VARIANT s;
        VariantInit(&s);
        if (SUCCEEDED(VariantChangeType(&s, &v, VARIANT_ALPHABOOL, VT_BSTR)) && s.bstrVal) out.push_back(utf8(std::wstring(s.bstrVal, SysStringLen(s.bstrVal))));
        VariantClear(&s);
    }
    VariantClear(&v);
    return out;
}

/** Runs a WQL query; calls [each] for every object. False when the namespace or class is not there. */
template <class F>
static bool wmiQuery(IWbemLocator* loc, const wchar_t* ns, const wchar_t* wql, F each) {
    Com<IWbemServices> svc;
    if (FAILED(loc->ConnectServer(_bstr_t(ns), nullptr, nullptr, nullptr, 0, nullptr, nullptr, svc.put())) || !svc) return false;
    CoSetProxyBlanket(svc.p, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    Com<IEnumWbemClassObject> en;
    if (FAILED(svc->ExecQuery(_bstr_t(L"WQL"), _bstr_t(wql), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, en.put())) || !en) return false;
    bool any = false;
    for (;;) {
        Com<IWbemClassObject> o;
        ULONG got = 0;
        if (en->Next(WBEM_INFINITE, 1, o.put(), &got) != WBEM_S_NO_ERROR || got == 0) break;
        any = true;
        each(o.p);
    }
    return any;
}

static std::string first(const std::vector<std::string>& v) { return v.empty() ? std::string() : v.front(); }
static bool truthy(const std::vector<std::string>& v) { const std::string s = lower(first(v)); return s == "true" || s == "1"; }

struct ComInit {
    HRESULT hr;
    ComInit() : hr(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {
        CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
    }
    ~ComInit() { if (SUCCEEDED(hr)) CoUninitialize(); }
};

AvState antivirus() {
    AvState s;
    ComInit com;
    Com<IWbemLocator> loc;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, reinterpret_cast<void**>(loc.put()))) || !loc) return s;
    const wchar_t* def = L"ROOT\\Microsoft\\Windows\\Defender";
    s.defenderRead = wmiQuery(loc.p, def, L"SELECT * FROM MSFT_MpComputerStatus", [&](IWbemClassObject* o) {
        s.realTime = truthy(wmiValues(o, L"RealTimeProtectionEnabled"));
        s.amService = truthy(wmiValues(o, L"AMServiceEnabled"));
        const auto t = wmiValues(o, L"IsTamperProtected");
        if (!t.empty()) s.tamper = truthy(t);
        const std::string age = first(wmiValues(o, L"AntivirusSignatureAge"));
        if (!age.empty()) s.signatureAgeDays = std::atoi(age.c_str());
    });
    wmiQuery(loc.p, def, L"SELECT * FROM MSFT_MpPreference", [&](IWbemClassObject* o) {
        for (const wchar_t* k : {L"ExclusionPath", L"ExclusionProcess"})
            for (auto& v : wmiValues(o, k)) { if (v.rfind("N/A", 0) == 0) s.exclusionsHidden = true; else s.exclusions.push_back(v); }
        for (auto& v : wmiValues(o, L"ExclusionExtension")) {
            if (v.rfind("N/A", 0) == 0) { s.exclusionsHidden = true; continue; }
            s.exclusions.push_back("*." + (v.rfind(".", 0) == 0 ? v.substr(1) : v));
        }
    });
    wmiQuery(loc.p, def, L"SELECT * FROM MSFT_MpThreat", [&](IWbemClassObject* o) {
        const bool active = truthy(wmiValues(o, L"IsActive")), ran = truthy(wmiValues(o, L"DidThreatExecute"));
        s.threats.push_back(first(wmiValues(o, L"ThreatName")) + "  active=" + (active ? "True" : "False") + "  executed=" + (ran ? "True" : "False"));
        if (active || ran) ++s.activeThreats;
    });
    // Security Center: client Windows only. productState byte 2 = 0x10/0x11 when on, byte 1 = 0x00 when up to date.
    s.securityCenterRead = wmiQuery(loc.p, L"ROOT\\SecurityCenter2", L"SELECT * FROM AntiVirusProduct", [&](IWbemClassObject* o) {
        AvProduct p;
        p.name = first(wmiValues(o, L"displayName"));
        const unsigned long st = std::strtoul(first(wmiValues(o, L"productState")).c_str(), nullptr, 10);
        p.enabled = ((st >> 12) & 0xF) == 1;
        p.upToDate = ((st >> 4) & 0xF) == 0;
        const std::string exe = lower(first(wmiValues(o, L"pathToSignedProductExe")));
        p.isDefender = lower(p.name).find("defender") != std::string::npos || exe.find("windowsdefender") != std::string::npos;
        s.products.push_back(p);
    });
    return s;
}

static std::string regString(HKEY k, const wchar_t* name) {
    DWORD sz = 0;
    if (RegGetValueW(k, nullptr, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, nullptr, &sz) != ERROR_SUCCESS || sz < 2) return {};
    std::wstring w(sz / sizeof(wchar_t), L'\0');
    if (RegGetValueW(k, nullptr, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, w.data(), &sz) != ERROR_SUCCESS) return {};
    w.resize(wcsnlen(w.c_str(), w.size()));
    return utf8(w);
}

std::vector<horus::intel::InstalledApp> installedApps() {
    std::vector<horus::intel::InstalledApp> out;
    std::set<std::string> seen;
    const struct { HKEY root; REGSAM view; } where[] = {{HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY}, {HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY}, {HKEY_CURRENT_USER, 0}};
    for (const auto& w : where) {
        HKEY base = nullptr;
        if (RegOpenKeyExW(w.root, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", 0, KEY_READ | w.view, &base) != ERROR_SUCCESS) continue;
        for (DWORD i = 0;; ++i) {
            wchar_t sub[256];
            DWORD n = 256;
            const LONG r = RegEnumKeyExW(base, i, sub, &n, nullptr, nullptr, nullptr, nullptr);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r != ERROR_SUCCESS) continue;
            HKEY k = nullptr;
            if (RegOpenKeyExW(base, sub, 0, KEY_READ | w.view, &k) != ERROR_SUCCESS) continue;
            horus::intel::InstalledApp a;
            a.name = regString(k, L"DisplayName");
            a.version = regString(k, L"DisplayVersion");
            a.publisher = regString(k, L"Publisher");
            a.location = regString(k, L"InstallLocation");
            RegCloseKey(k);
            if (a.name.empty() || !seen.insert(lower(a.name) + "|" + a.version).second) continue;
            out.push_back(a);
        }
        RegCloseKey(base);
    }
    return out;
}

static std::string sidString(PSID sid) {
    LPWSTR s = nullptr;
    std::string out;
    if (sid && ConvertSidToStringSidW(sid, &s)) { out = utf8(s); LocalFree(s); }
    return out;
}

std::vector<horus::sys::Account> accounts(std::string* currentSid) {
    std::vector<horus::sys::Account> out;
    HANDLE tok = nullptr;
    if (currentSid && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        DWORD n = 0;
        GetTokenInformation(tok, TokenUser, nullptr, 0, &n);
        std::vector<BYTE> b(n);
        if (GetTokenInformation(tok, TokenUser, b.data(), n, &n)) *currentSid = sidString(reinterpret_cast<TOKEN_USER*>(b.data())->User.Sid);
        CloseHandle(tok);
    }
    // the Administrators group's name in this Windows language, from its well-known SID
    std::wstring group;
    PSID adm = nullptr;
    if (ConvertStringSidToSidW(L"S-1-5-32-544", &adm)) {
        wchar_t name[256], dom[256];
        DWORD nl = 256, dl = 256;
        SID_NAME_USE use;
        if (LookupAccountSidW(nullptr, adm, name, &nl, dom, &dl, &use)) group = name;
        LocalFree(adm);
    }
    std::set<std::string> adminSids;
    if (!group.empty()) {
        LOCALGROUP_MEMBERS_INFO_2* m = nullptr;
        DWORD read = 0, total = 0;
        if (NetLocalGroupGetMembers(nullptr, group.c_str(), 2, reinterpret_cast<LPBYTE*>(&m), MAX_PREFERRED_LENGTH, &read, &total, nullptr) == NERR_Success && m) {
            for (DWORD i = 0; i < read; ++i) {
                const std::string sid = sidString(m[i].lgrmi2_sid);
                adminSids.insert(sid);
                // members that are not local users (domain users and groups, Microsoft accounts' groups) are listed as they are
                horus::sys::Account a;
                a.name = utf8(m[i].lgrmi2_domainandname ? m[i].lgrmi2_domainandname : L"");
                a.sid = sid;
                a.admin = true;
                out.push_back(a);
            }
            NetApiBufferFree(m);
        }
    }
    USER_INFO_1* u = nullptr;
    DWORD read = 0, total = 0, resume = 0;
    if (NetUserEnum(nullptr, 1, FILTER_NORMAL_ACCOUNT, reinterpret_cast<LPBYTE*>(&u), MAX_PREFERRED_LENGTH, &read, &total, &resume) == NERR_Success && u) {
        for (DWORD i = 0; i < read; ++i) {
            BYTE sidBuf[SECURITY_MAX_SID_SIZE];
            DWORD sl = sizeof sidBuf, dl = 256;
            wchar_t dom[256];
            SID_NAME_USE use;
            std::string sid;
            if (LookupAccountNameW(nullptr, u[i].usri1_name, sidBuf, &sl, dom, &dl, &use)) sid = sidString(sidBuf);
            horus::sys::Account* a = nullptr;
            for (auto& x : out) if (x.sid == sid) a = &x;
            if (!a) { out.push_back({}); a = &out.back(); a->name = utf8(dom) + "\\" + utf8(u[i].usri1_name); a->sid = sid; }
            a->enabled = !(u[i].usri1_flags & UF_ACCOUNTDISABLE);
            a->passwordNotRequired = (u[i].usri1_flags & UF_PASSWD_NOTREQD) != 0;
            a->admin = adminSids.count(sid) > 0;
        }
        NetApiBufferFree(u);
    }
    return out;
}

static std::string regAny(HKEY root, const wchar_t* sub, const wchar_t* name, REGSAM view) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | view, &k) != ERROR_SUCCESS) return {};
    std::string v = regString(k, name);
    RegCloseKey(k);
    return v;
}
static DWORD regDword(HKEY root, const wchar_t* sub, const wchar_t* name, REGSAM view) {
    DWORD v = 0, sz = sizeof v;
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | view, &k) != ERROR_SUCCESS) return 0;
    RegGetValueW(k, nullptr, name, RRF_RT_REG_DWORD, nullptr, &v, &sz);
    RegCloseKey(k);
    return v;
}

/** For each subkey of [sub] that has the value [name], (subkey, value). */
static std::vector<std::pair<std::string, std::string>> subkeysWith(const wchar_t* sub, const wchar_t* name, REGSAM view) {
    std::vector<std::pair<std::string, std::string>> out;
    HKEY base = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | view, &base) != ERROR_SUCCESS) return out;
    for (DWORD i = 0;; ++i) {
        wchar_t n[256];
        DWORD len = 256;
        const LONG r = RegEnumKeyExW(base, i, n, &len, nullptr, nullptr, nullptr, nullptr);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) continue;
        HKEY k = nullptr;
        if (RegOpenKeyExW(base, n, 0, KEY_READ | view, &k) != ERROR_SUCCESS) continue;
        const std::string v = regString(k, name);
        RegCloseKey(k);
        if (!v.empty()) out.emplace_back(utf8(n), v);
    }
    RegCloseKey(base);
    return out;
}

horus::sys::Hijacks hijacks() {
    horus::sys::Hijacks h;
    const wchar_t* wl = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    h.winlogonShell = regAny(HKEY_LOCAL_MACHINE, wl, L"Shell", KEY_WOW64_64KEY);
    h.winlogonUserinit = regAny(HKEY_LOCAL_MACHINE, wl, L"Userinit", KEY_WOW64_64KEY);
    h.userShell = regAny(HKEY_CURRENT_USER, wl, L"Shell", 0);
    const wchar_t* win = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows";
    for (REGSAM view : {KEY_WOW64_64KEY, KEY_WOW64_32KEY}) {
        const std::string dlls = regAny(HKEY_LOCAL_MACHINE, win, L"AppInit_DLLs", view);
        if (regDword(HKEY_LOCAL_MACHINE, win, L"LoadAppInit_DLLs", view) && !dlls.empty()) {
            h.loadAppInit = true;
            h.appInitDlls += (h.appInitDlls.empty() ? "" : "; ") + dlls;
        }
    }
    for (REGSAM view : {KEY_WOW64_64KEY, KEY_WOW64_32KEY}) {
        for (auto& d : subkeysWith(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options", L"Debugger", view))
            if (std::find(h.ifeoDebuggers.begin(), h.ifeoDebuggers.end(), d) == h.ifeoDebuggers.end()) h.ifeoDebuggers.push_back(d);
        for (auto& d : subkeysWith(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit", L"MonitorProcess", view))
            if (std::find(h.silentExit.begin(), h.silentExit.end(), d) == h.silentExit.end()) h.silentExit.push_back(d);
    }
    return h;
}

std::vector<horus::sys::WmiConsumer> wmiConsumers() {
    std::vector<horus::sys::WmiConsumer> out;
    ComInit com;
    Com<IWbemLocator> loc;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, reinterpret_cast<void**>(loc.put()))) || !loc) return out;
    wmiQuery(loc.p, L"ROOT\\subscription", L"SELECT * FROM CommandLineEventConsumer", [&](IWbemClassObject* o) {
        std::string cmd = first(wmiValues(o, L"CommandLineTemplate"));
        if (cmd.empty()) cmd = first(wmiValues(o, L"ExecutablePath"));
        out.push_back({"CommandLineEventConsumer", first(wmiValues(o, L"Name")), cmd});
    });
    wmiQuery(loc.p, L"ROOT\\subscription", L"SELECT * FROM ActiveScriptEventConsumer", [&](IWbemClassObject* o) {
        std::string text = first(wmiValues(o, L"ScriptText"));
        if (text.empty()) text = first(wmiValues(o, L"ScriptFileName"));
        out.push_back({"ActiveScriptEventConsumer", first(wmiValues(o, L"Name")), text});
    });
    return out;
}

static std::string hex(const BYTE* p, DWORD n) {
    static const char* h = "0123456789ABCDEF";
    std::string s;
    for (DWORD i = 0; i < n; ++i) { s += h[p[i] >> 4]; s += h[p[i] & 15]; }
    return s;
}

static std::string ftDate(const FILETIME& ft) {
    SYSTEMTIME t;
    if (!FileTimeToSystemTime(&ft, &t)) return {};
    char b[16];
    std::snprintf(b, sizeof b, "%04u-%02u-%02u", t.wYear, t.wMonth, t.wDay);
    return b;
}

static std::string certName(PCCERT_CONTEXT c, DWORD flags) {
    const DWORD n = CertNameToStrW(X509_ASN_ENCODING, flags ? &c->pCertInfo->Issuer : &c->pCertInfo->Subject, CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG, nullptr, 0);
    std::wstring w(n, L'\0');
    CertNameToStrW(X509_ASN_ENCODING, flags ? &c->pCertInfo->Issuer : &c->pCertInfo->Subject, CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG, w.data(), n);
    w.resize(wcsnlen(w.c_str(), w.size()));
    return utf8(w);
}

/** SHA-1 thumbprints in Microsoft's Trusted Root Program, from the CTL Windows keeps for root auto-update. Empty when missing. */
static std::set<std::string> programRoots() {
    std::set<std::string> out;
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SystemCertificates\\AuthRoot\\AutoUpdate", 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return out;
    DWORD sz = 0;
    if (RegGetValueW(k, nullptr, L"EncodedCtl", RRF_RT_REG_BINARY, nullptr, nullptr, &sz) == ERROR_SUCCESS && sz) {
        std::vector<BYTE> b(sz);
        if (RegGetValueW(k, nullptr, L"EncodedCtl", RRF_RT_REG_BINARY, nullptr, b.data(), &sz) == ERROR_SUCCESS) {
            if (PCCTL_CONTEXT ctl = CertCreateCTLContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, b.data(), sz)) {
                for (DWORD i = 0; i < ctl->pCtlInfo->cCTLEntry; ++i) {
                    const auto& id = ctl->pCtlInfo->rgCTLEntry[i].SubjectIdentifier;
                    out.insert(hex(id.pbData, id.cbData));
                }
                CertFreeCTLContext(ctl);
            }
        }
    }
    RegCloseKey(k);
    return out;
}

horus::net::State netState() {
    horus::net::State st;
    // hosts
    {
        std::ifstream f(std::filesystem::path(systemRoot()) / "System32" / "drivers" / "etc" / "hosts");
        std::string line;
        while (std::getline(f, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            const auto hash = line.find('#');
            if (hash != std::string::npos) line = line.substr(0, hash);
            const auto a = line.find_first_not_of(" \t"), b = line.find_last_not_of(" \t");
            if (a != std::string::npos) st.hosts.push_back(line.substr(a, b - a + 1));
        }
    }
    // proxy (this user)
    {
        const wchar_t* is = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
        HKEY k = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, is, 0, KEY_READ, &k) == ERROR_SUCCESS) {
            DWORD v = 0, sz = sizeof v;
            if (RegGetValueW(k, nullptr, L"ProxyEnable", RRF_RT_REG_DWORD, nullptr, &v, &sz) == ERROR_SUCCESS) st.proxyEnable = v != 0;
            st.proxyServer = regString(k, L"ProxyServer");
            st.autoConfigUrl = regString(k, L"AutoConfigURL");
            RegCloseKey(k);
        }
    }
    // DNS servers of adapters that are up
    {
        ULONG len = 16384;
        std::vector<BYTE> buf(len);
        if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &len) ==
                ERROR_BUFFER_OVERFLOW) {
            buf.resize(len);
        }
        if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &len) == NO_ERROR) {
            std::set<std::string> seen;
            for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()); a; a = a->Next) {
                if (a->OperStatus != IfOperStatusUp) continue;
                for (auto* d = a->FirstDnsServerAddress; d; d = d->Next) {
                    // inet_ntop needs no WSAStartup (WSAAddressToString does)
                    char s[64] = {};
                    const auto* sa = d->Address.lpSockaddr;
                    const char* ok = nullptr;
                    if (sa->sa_family == AF_INET) ok = inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, s, sizeof s);
                    else if (sa->sa_family == AF_INET6) ok = inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr, s, sizeof s);
                    if (ok) {
                        const std::string x = s;
                        if (x.rfind("fec0", 0) != 0 && seen.insert(x).second) st.dnsServers.push_back(x);
                    }
                }
            }
        }
    }
    // DNS cache (MSFT_DNSClientCache) and connections
    {
        ComInit com;
        Com<IWbemLocator> loc;
        if (SUCCEEDED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, reinterpret_cast<void**>(loc.put()))) && loc)
            wmiQuery(loc.p, L"ROOT\\StandardCimv2", L"SELECT Entry FROM MSFT_DNSClientCache", [&](IWbemClassObject* o) {
                const std::string e = first(wmiValues(o, L"Entry"));
                if (!e.empty()) st.dnsCache.push_back(e);
            });
    }
    for (int fam : {AF_INET, AF_INET6}) {
        DWORD sz = 0;
        GetExtendedTcpTable(nullptr, &sz, FALSE, fam, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        std::vector<BYTE> b(sz + 1024);
        sz = static_cast<DWORD>(b.size());
        if (GetExtendedTcpTable(b.data(), &sz, FALSE, fam, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) != NO_ERROR) continue;
        auto procName = [](DWORD pid) {
            std::string n = std::to_string(pid);
            if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
                wchar_t p[MAX_PATH];
                DWORD len = MAX_PATH;
                if (QueryFullProcessImageNameW(h, 0, p, &len)) n = utf8(std::filesystem::path(std::wstring(p, len)).filename().wstring());
                CloseHandle(h);
            }
            return n;
        };
        if (fam == AF_INET) {
            auto* t = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(b.data());
            for (DWORD i = 0; i < t->dwNumEntries; ++i) {
                const auto& r = t->table[i];
                if (r.dwState != MIB_TCP_STATE_ESTAB) continue;
                in_addr a;
                a.S_un.S_addr = r.dwRemoteAddr;
                char ip[32];
                inet_ntop(AF_INET, &a, ip, sizeof ip);
                st.connections.push_back({procName(r.dwOwningPid), ip, ntohs(static_cast<u_short>(r.dwRemotePort))});
            }
        } else {
            auto* t = reinterpret_cast<MIB_TCP6TABLE_OWNER_PID*>(b.data());
            for (DWORD i = 0; i < t->dwNumEntries; ++i) {
                const auto& r = t->table[i];
                if (r.dwState != MIB_TCP_STATE_ESTAB) continue;
                char ip[64];
                inet_ntop(AF_INET6, r.ucRemoteAddr, ip, sizeof ip);
                st.connections.push_back({procName(r.dwOwningPid), ip, ntohs(static_cast<u_short>(r.dwRemotePort))});
            }
        }
    }
    // saved Wi-Fi networks (the WLAN service is absent on servers and some desktops)
    {
        HANDLE wl = nullptr;
        DWORD ver = 0;
        if (WlanOpenHandle(2, nullptr, &ver, &wl) == ERROR_SUCCESS) {
            st.wifiAvailable = true;
            WLAN_INTERFACE_INFO_LIST* ifs = nullptr;
            if (WlanEnumInterfaces(wl, nullptr, &ifs) == ERROR_SUCCESS) {
                std::set<std::string> seen;
                for (DWORD i = 0; i < ifs->dwNumberOfItems; ++i) {
                    WLAN_PROFILE_INFO_LIST* pl = nullptr;
                    if (WlanGetProfileList(wl, &ifs->InterfaceInfo[i].InterfaceGuid, nullptr, &pl) != ERROR_SUCCESS) continue;
                    for (DWORD j = 0; j < pl->dwNumberOfItems; ++j) {
                        LPWSTR xml = nullptr;
                        DWORD flags = 0;
                        if (WlanGetProfile(wl, &ifs->InterfaceInfo[i].InterfaceGuid, pl->ProfileInfo[j].strProfileName, nullptr, &xml, &flags, nullptr) != ERROR_SUCCESS) continue;
                        const std::string x = utf8(xml);
                        WlanFreeMemory(xml);
                        auto tag = [&](const char* t) {
                            const std::string o = std::string("<") + t + ">", c = std::string("</") + t + ">";
                            const auto a = x.find(o), b = a == std::string::npos ? a : x.find(c, a);
                            return a == std::string::npos || b == std::string::npos ? std::string() : x.substr(a + o.size(), b - a - o.size());
                        };
                        horus::net::WifiProfile p{utf8(pl->ProfileInfo[j].strProfileName), tag("authentication"), tag("encryption"), tag("connectionMode")};
                        if (seen.insert(p.name).second) st.wifi.push_back(p);
                    }
                    WlanFreeMemory(pl);
                }
                WlanFreeMemory(ifs);
            }
            WlanCloseHandle(wl, nullptr);
        }
    }
    // trusted roots, judged against Microsoft's program list; roots Windows itself ships are marked built in
    {
        static const std::set<std::string> windowsOwn = {
            "A43489159A520F0D93D032CCAF37E7FE20A8B419",   // Microsoft Root Authority
            "245C97DF7514E7CF2DF8BE72AE957B9E04741E85",   // Copyright (c) 1997 Microsoft Corp.
            "CDD4EEAE6000AC7F40C3802C171E30148030C072",   // Microsoft Root Certificate Authority
            "3B1EFD3A66EA28B16697394703A72CA340A05BD5",   // Microsoft Root Certificate Authority 2010
            "8F43288AD272F3103B6FB1428485EA3014C0BCFE",   // Microsoft Root Certificate Authority 2011
            "7F88CD7223F3C813818C994614A89C99FA3B5247",   // Microsoft Authenticode(tm) Root Authority
            "18F7C1FCC3090203FD5BAA2F861A754976C8DD25",   // NO LIABILITY ACCEPTED, (c)97 VeriSign, Inc.
            "BE36A4562FB2EE05DBB3D32323ADF445084ED656",   // Thawte Timestamping CA
            "06F1AA330B927B753A40E68CDF22E34BCBEF3352",   // Microsoft ECC Product Root Certificate Authority 2018
            "92B46C76E13054E104F230517E6E504D43AB10B5",   // Symantec Enterprise Mobile Root for Microsoft
        };
        const auto program = programRoots();
        const struct { DWORD where; const char* name; } stores[] = {{CERT_SYSTEM_STORE_LOCAL_MACHINE, "LocalMachine\\Root"}, {CERT_SYSTEM_STORE_CURRENT_USER, "CurrentUser\\Root"}};
        for (const auto& s : stores) {
            HCERTSTORE h = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, s.where | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, L"Root");
            if (!h) continue;
            for (PCCERT_CONTEXT c = nullptr; (c = CertEnumCertificatesInStore(h, c)) != nullptr;) {
                BYTE sha1[20];
                DWORD n = sizeof sha1;
                if (!CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, sha1, &n)) continue;
                horus::net::RootCert r;
                r.store = s.name;
                r.thumbprint = hex(sha1, n);
                r.subject = certName(c, 0);
                r.issuer = certName(c, 1);
                r.notBefore = ftDate(c->pCertInfo->NotBefore);
                r.notAfter = ftDate(c->pCertInfo->NotAfter);
                if (!program.empty()) r.inProgram = program.count(r.thumbprint) > 0;
                r.builtIn = windowsOwn.count(r.thumbprint) > 0;
                st.roots.push_back(r);
            }
            CertCloseStore(h, 0);
        }
    }
    return st;
}

std::vector<horus::home::Device> homeDevices() {
    std::vector<horus::home::Device> out;
    std::set<std::string> gws;
    PMIB_IPFORWARD_TABLE2 rt = nullptr;
    if (GetIpForwardTable2(AF_INET, &rt) == NO_ERROR) {
        for (ULONG i = 0; i < rt->NumEntries; ++i) {
            const auto& r = rt->Table[i];
            if (r.DestinationPrefix.PrefixLength != 0) continue;
            char ip[32];
            inet_ntop(AF_INET, &r.NextHop.Ipv4.sin_addr, ip, sizeof ip);
            if (std::string(ip) != "0.0.0.0") gws.insert(ip);
        }
        FreeMibTable(rt);
    }
    PMIB_IPNET_TABLE2 nt = nullptr;
    if (GetIpNetTable2(AF_INET, &nt) == NO_ERROR) {
        for (ULONG i = 0; i < nt->NumEntries; ++i) {
            const auto& r = nt->Table[i];
            if (r.State != NlnsReachable && r.State != NlnsStale && r.State != NlnsDelay && r.State != NlnsProbe && r.State != NlnsPermanent) continue;
            if (r.PhysicalAddressLength != 6) continue;
            const BYTE* m = r.PhysicalAddress;
            const bool zero = !(m[0] | m[1] | m[2] | m[3] | m[4] | m[5]), bcast = (m[0] & m[1] & m[2] & m[3] & m[4] & m[5]) == 0xFF;
            const bool mcast = m[0] == 0x01 && m[1] == 0x00 && m[2] == 0x5E;
            if (zero || bcast || mcast) continue;
            char ip[32];
            inet_ntop(AF_INET, &r.Address.Ipv4.sin_addr, ip, sizeof ip);
            const std::string s = ip;
            if (s.rfind("224.", 0) == 0 || s.rfind("239.", 0) == 0 || s.rfind("255.", 0) == 0 || (s.size() > 4 && s.compare(s.size() - 4, 4, ".255") == 0)) continue;
            char mac[24];
            std::snprintf(mac, sizeof mac, "%02X-%02X-%02X-%02X-%02X-%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
            out.push_back({s, mac, gws.count(s) > 0});
        }
        FreeMibTable(nt);
    }
    return out;
}

HomeSnapshot scanHomeActive(const horus::intel::Pack& pack) {
    HomeSnapshot snap;
    auto isPrivateV4 = [](uint32_t hostOrder) {
        const uint8_t a = static_cast<uint8_t>((hostOrder >> 24) & 0xFF);
        const uint8_t b = static_cast<uint8_t>((hostOrder >> 16) & 0xFF);
        return a == 10 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31);
    };
    // 1. Find default IPv4 gateway
    std::string gwIp;
    uint32_t gwHost = 0;
    PMIB_IPFORWARD_TABLE2 rt = nullptr;
    if (GetIpForwardTable2(AF_INET, &rt) == NO_ERROR) {
        for (ULONG i = 0; i < rt->NumEntries; ++i) {
            const auto& r = rt->Table[i];
            if (r.DestinationPrefix.PrefixLength != 0) continue;
            const uint32_t h = ntohl(r.NextHop.Ipv4.sin_addr.s_addr);
            if (h == 0) continue;
            char ip[32];
            inet_ntop(AF_INET, &r.NextHop.Ipv4.sin_addr, ip, sizeof ip);
            gwIp = ip;
            gwHost = h;
            if (isPrivateV4(h)) break;
        }
        FreeMibTable(rt);
    }

    // 2. Bounded parallel SendARP sweep across gateway's /24 private subnet (strictly local LAN only)
    if (!gwIp.empty() && isPrivateV4(gwHost)) {
        const uint32_t netBase = gwHost & 0xFFFFFF00u;
        std::atomic<int> nextHost{1};
        std::vector<std::thread> workers;
        for (int t = 0; t < 16; ++t) {
            workers.emplace_back([&]() {
                for (;;) {
                    const int h = nextHost.fetch_add(1);
                    if (h > 254) break;
                    IPAddr dest = htonl(netBase | static_cast<uint32_t>(h));
                    ULONG mac[2] = {};
                    ULONG len = 6;
                    SendARP(dest, 0, mac, &len);
                }
            });
        }
        for (auto& w : workers) w.join();
    }

    // 3. Read refreshed neighbour table and identify router
    snap.devices = homeDevices();
    snap.router.ip = gwIp;
    for (const auto& d : snap.devices) {
        if (d.gateway || (!gwIp.empty() && d.ip == gwIp)) {
            snap.router.ip = d.ip;
            snap.router.mac = horus::home::normalizeMac(d.mac);
            snap.router.vendor = horus::home::vendor(d.mac, pack);
            break;
        }
    }

    // 4. Read active DNS servers & connected Wi-Fi (if on Wi-Fi)
    const auto ns = netState();
    snap.router.dns = ns.dnsServers;
    // Active Wi-Fi interface query via WLAN API (best effort; absent on Ethernet/servers)
    {
        DWORD ver = 0;
        HANDLE wl = nullptr;
        if (WlanOpenHandle(2, nullptr, &ver, &wl) == ERROR_SUCCESS) {
            PWLAN_INTERFACE_INFO_LIST il = nullptr;
            if (WlanEnumInterfaces(wl, nullptr, &il) == ERROR_SUCCESS && il) {
                for (DWORD i = 0; i < il->dwNumberOfItems; ++i) {
                    if (il->InterfaceInfo[i].isState != wlan_interface_state_connected) continue;
                    DWORD sz = 0;
                    PWLAN_CONNECTION_ATTRIBUTES attr = nullptr;
                    if (WlanQueryInterface(wl, &il->InterfaceInfo[i].InterfaceGuid, wlan_intf_opcode_current_connection, nullptr, &sz, reinterpret_cast<PVOID*>(&attr), nullptr) == ERROR_SUCCESS && attr) {
                        const auto& ssid = attr->wlanAssociationAttributes.dot11Ssid;
                        snap.router.wifiName.assign(reinterpret_cast<const char*>(ssid.ucSSID), ssid.uSSIDLength);
                        const auto auth = attr->wlanSecurityAttributes.dot11AuthAlgorithm;
                        snap.router.wifiAuth = auth == DOT11_AUTH_ALGO_80211_OPEN ? "Open"
                                             : auth == DOT11_AUTH_ALGO_80211_SHARED_KEY ? "WEP"
                                             : auth == DOT11_AUTH_ALGO_WPA || auth == DOT11_AUTH_ALGO_WPA_PSK ? "WPA-PSK"
                                             : auth == DOT11_AUTH_ALGO_RSNA || auth == DOT11_AUTH_ALGO_RSNA_PSK ? "WPA2-Personal"
                                             : "WPA3/Modern";
                        WlanFreeMemory(attr);
                        break;
                    }
                }
                WlanFreeMemory(il);
            }
            WlanCloseHandle(wl, nullptr);
        }
    }

    // 5. Probe private gateway IP only for exposed router management ports (non-blocking 350ms timeout)
    if (!snap.router.ip.empty() && isPrivateV4(gwHost)) {
        WSADATA wsa{};
        const bool wsaOk = WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
        if (wsaOk) {
            for (int port : {22, 23, 80, 443, 7547}) {
                SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (s == INVALID_SOCKET) continue;
                u_long nb = 1;
                ioctlsocket(s, FIONBIO, &nb);
                sockaddr_in sa{};
                sa.sin_family = AF_INET;
                sa.sin_port = htons(static_cast<u_short>(port));
                inet_pton(AF_INET, snap.router.ip.c_str(), &sa.sin_addr);
                connect(s, reinterpret_cast<sockaddr*>(&sa), sizeof sa);
                fd_set wfds;
                FD_ZERO(&wfds);
                FD_SET(s, &wfds);
                timeval tv{0, 350000};
                if (select(0, nullptr, &wfds, nullptr, &tv) > 0) {
                    int err = 0;
                    int len = sizeof err;
                    if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len) == 0 && err == 0)
                        snap.router.openPorts.push_back(port);
                }
                closesocket(s);
            }
            WSACleanup();
        }
    }
    return snap;
}

LiveNetSnapshot liveNetState() {
    LiveNetSnapshot out;
    auto pidPath = [](DWORD pid) -> std::string {
        if (pid == 0 || pid == 4) return "System";
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!h) return {};
        wchar_t buf[MAX_PATH * 2] = {};
        DWORD sz = static_cast<DWORD>(std::size(buf));
        std::string res;
        if (QueryFullProcessImageNameW(h, 0, buf, &sz)) res = utf8(std::wstring(buf, sz));
        CloseHandle(h);
        return res;
    };
    auto baseName = [](const std::string& p) -> std::string {
        const auto s = p.find_last_of("\\/");
        return s == std::string::npos ? p : p.substr(s + 1);
    };
    auto isRiskyPort = [](int p) {
        switch (p) {
            case 21: case 22: case 23: case 135: case 139: case 445:
            case 1433: case 3306: case 3389: case 5432: case 5900: case 5985: case 5986:
                return true;
            default: return false;
        }
    };

    // Collect currently Horus-blocked exe paths (lowercase) from Windows Firewall
    std::set<std::string> blockedPaths;
    {
        ComInit com;   // first, so that it closes COM after the pointers below let go (the other order crashed)
        Com<INetFwPolicy2> pol;
        if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2), reinterpret_cast<void**>(pol.put()))) && pol) {
            Com<INetFwRules> rules;
            if (SUCCEEDED(pol->get_Rules(rules.put())) && rules) {
                Com<IUnknown> unk;
                Com<IEnumVARIANT> en;
                if (SUCCEEDED(rules->get__NewEnum(unk.put())) && unk && SUCCEEDED(unk->QueryInterface(IID_IEnumVARIANT, reinterpret_cast<void**>(en.put()))) && en) {
                    for (;;) {
                        VARIANT v;
                        VariantInit(&v);
                        ULONG got = 0;
                        if (en->Next(1, &v, &got) != S_OK || got == 0) { VariantClear(&v); break; }
                        if (v.vt == VT_DISPATCH && v.pdispVal) {
                            Com<INetFwRule> r;
                            if (SUCCEEDED(v.pdispVal->QueryInterface(__uuidof(INetFwRule), reinterpret_cast<void**>(r.put()))) && r) {
                                BSTR nm = nullptr, app = nullptr;
                                VARIANT_BOOL enab = VARIANT_FALSE;
                                r->get_Name(&nm);
                                r->get_Enabled(&enab);
                                r->get_ApplicationName(&app);
                                if (enab == VARIANT_TRUE && nm && app && std::wstring(nm).rfind(L"HorusBlock Out: ", 0) == 0) {
                                    std::string p = utf8(app);
                                    for (char& c : p) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                                    blockedPaths.insert(p);
                                }
                                if (nm) SysFreeString(nm);
                                if (app) SysFreeString(app);
                            }
                        }
                        VariantClear(&v);
                    }
                }
            }
        }
    }

    std::map<std::string, LiveAppConn> byApp;
    std::set<int> seenListen;
    DWORD sz = 0;
    GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    std::vector<BYTE> buf(sz + 4096);
    sz = static_cast<DWORD>(buf.size());
    if (GetExtendedTcpTable(buf.data(), &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
        const auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
            const auto& row = tbl->table[i];
            if (row.dwState == MIB_TCP_STATE_LISTEN) {
                if (row.dwLocalAddr != 0) continue;   // 0.0.0.0 only (exposed to LAN/external)
                const int lp = ntohs(static_cast<u_short>(row.dwLocalPort));
                if (lp <= 0 || !seenListen.insert(lp).second) continue;
                const std::string p = pidPath(row.dwOwningPid);
                out.listening.push_back({lp, p.empty() ? ("PID " + std::to_string(row.dwOwningPid)) : baseName(p), isRiskyPort(lp)});
            } else if (row.dwState == MIB_TCP_STATE_ESTAB) {
                const uint32_t rem = ntohl(row.dwRemoteAddr);
                if (rem == 0 || ((rem >> 24) & 0xFF) == 127) continue;   // skip loopback
                char rip[32];
                in_addr ia{};
                ia.s_addr = row.dwRemoteAddr;
                inet_ntop(AF_INET, &ia, rip, sizeof rip);
                const int rp = ntohs(static_cast<u_short>(row.dwRemotePort));
                const std::string p = pidPath(row.dwOwningPid);
                if (p.empty() || p == "System") continue;
                std::string key = p;
                for (char& c : key) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                auto& entry = byApp[key];
                if (entry.path.empty()) {
                    entry.path = p;
                    entry.name = baseName(p);
                    entry.blocked = blockedPaths.count(key) > 0;
                }
                const std::string ep = std::string(rip) + ":" + std::to_string(rp);
                if (entry.remotes.size() < 6 && std::find(entry.remotes.begin(), entry.remotes.end(), ep) == entry.remotes.end())
                    entry.remotes.push_back(ep);
            }
        }
    }
    for (auto& [_, a] : byApp) out.apps.push_back(std::move(a));
    // Also surface any Horus-blocked apps that currently have 0 active connections so the user can Unblock them!
    for (const auto& bp : blockedPaths) {
        if (byApp.count(bp)) continue;
        LiveAppConn a;
        a.path = bp;
        a.name = baseName(bp);
        a.blocked = true;
        out.apps.push_back(std::move(a));
    }
    std::sort(out.listening.begin(), out.listening.end(), [](const OpenPort& a, const OpenPort& b) {
        if (a.risky != b.risky) return a.risky > b.risky;
        return a.port < b.port;
    });
    return out;
}

namespace {
struct UpnpJob {
    std::vector<horus::home::PortMapping> maps;
    bool router = false;
    volatile LONG done = 0;
};
DWORD WINAPI upnpThread(LPVOID p) {
    auto* job = static_cast<UpnpJob*>(p);
    {
        ComInit com;   // first: it must outlive the pointers below
        Com<IUPnPNAT> nat;
        if (SUCCEEDED(CoCreateInstance(__uuidof(UPnPNAT), nullptr, CLSCTX_INPROC_SERVER, __uuidof(IUPnPNAT), reinterpret_cast<void**>(nat.put()))) && nat) {
            Com<IStaticPortMappingCollection> col;
            // finds the router with SSDP on the local network and asks it over UPnP; nothing leaves the home network
            if (SUCCEEDED(nat->get_StaticPortMappingCollection(col.put())) && col) {
                job->router = true;
                Com<IUnknown> unk;
                Com<IEnumVARIANT> en;
                if (SUCCEEDED(col->get__NewEnum(unk.put())) && unk && SUCCEEDED(unk->QueryInterface(IID_IEnumVARIANT, reinterpret_cast<void**>(en.put()))) && en) {
                    for (;;) {
                        VARIANT v;
                        VariantInit(&v);
                        ULONG got = 0;
                        if (en->Next(1, &v, &got) != S_OK || !got) break;
                        Com<IStaticPortMapping> m;
                        if (v.vt == VT_DISPATCH && v.pdispVal) v.pdispVal->QueryInterface(__uuidof(IStaticPortMapping), reinterpret_cast<void**>(m.put()));
                        VariantClear(&v);
                        if (!m) continue;
                        long ext = 0, in = 0;
                        VARIANT_BOOL on = VARIANT_TRUE;
                        Bstr proto, client, desc;
                        m->get_ExternalPort(&ext);
                        m->get_InternalPort(&in);
                        m->get_Enabled(&on);
                        m->get_Protocol(proto.put());
                        m->get_InternalClient(client.put());
                        m->get_Description(desc.put());
                        job->maps.push_back({utf8(proto.str()), std::to_string(ext), utf8(client.str()), std::to_string(in), utf8(desc.str()), on != VARIANT_FALSE});
                    }
                }
            }
        }
    }
    InterlockedExchange(&job->done, 1);
    return 0;
}
}  // namespace

std::vector<horus::home::PortMapping> portMappings(bool* routerAnswered, bool* timedOut) {
    auto* job = new UpnpJob();   // left to the thread if it outlives the wait
    HANDLE t = CreateThread(nullptr, 0, upnpThread, job, 0, nullptr);
    std::vector<horus::home::PortMapping> out;
    if (!t) { delete job; return out; }
    const bool finished = WaitForSingleObject(t, 20000) == WAIT_OBJECT_0;
    CloseHandle(t);
    if (timedOut) *timedOut = !finished;
    if (!finished) return out;   // the router did not answer in time; the job stays with its thread
    out = job->maps;
    if (routerAnswered) *routerAnswered = job->router;
    delete job;
    return out;
}

static std::string slurpFile(const std::filesystem::path& p) {
    std::ifstream f(p, std::ios::binary);
    std::ostringstream s;
    s << f.rdbuf();
    return s.str();
}

static std::wstring knownFolder(REFKNOWNFOLDERID id) {
    wchar_t* p = nullptr;
    std::wstring d;
    if (SHGetKnownFolderPath(id, 0, nullptr, &p) == S_OK) d = p;
    CoTaskMemFree(p);
    return d;
}

/** A manifest's name, resolved from _locales when it is a __MSG_key__ placeholder. */
static std::string extName(const nlohmann::json& m, const std::filesystem::path& dir) {
    std::string n = m.value("name", std::string());
    if (n.rfind("__MSG_", 0) == 0 && n.size() > 8) {
        const std::string key = lower(n.substr(6, n.size() - 8));
        const std::string loc = m.value("default_locale", std::string("en"));
        try {
            const auto msgs = nlohmann::json::parse(slurpFile(dir / "_locales" / loc / "messages.json"));
            for (const auto& [k, v] : msgs.items())
                if (lower(k) == key && v.contains("message")) return v["message"].get<std::string>();
        } catch (...) {}
    }
    return n;
}

std::vector<horus::files::Extension> extensions() {
    std::vector<horus::files::Extension> out;
    const std::wstring local = knownFolder(FOLDERID_LocalAppData), roaming = knownFolder(FOLDERID_RoamingAppData);
    const struct { const char* browser; std::filesystem::path root; bool single; } roots[] = {
        {"Chrome", std::filesystem::path(local) / L"Google\\Chrome\\User Data", false},
        {"Edge", std::filesystem::path(local) / L"Microsoft\\Edge\\User Data", false},
        {"Brave", std::filesystem::path(local) / L"BraveSoftware\\Brave-Browser\\User Data", false},
        {"Opera", std::filesystem::path(roaming) / L"Opera Software\\Opera Stable", true},
    };
    std::error_code ec;
    for (const auto& r : roots) {
        std::vector<std::filesystem::path> profiles;
        if (r.single) profiles.push_back(r.root);
        else
            for (const auto& e : std::filesystem::directory_iterator(r.root, ec)) {
                const std::wstring n = e.path().filename().wstring();
                if (e.is_directory(ec) && (n == L"Default" || n.rfind(L"Profile ", 0) == 0)) profiles.push_back(e.path());
            }
        for (const auto& prof : profiles) {
            std::map<std::string, nlohmann::json> settings;
            for (const wchar_t* f : {L"Preferences", L"Secure Preferences"}) {
                try {
                    const auto j = nlohmann::json::parse(slurpFile(prof / f));
                    if (j.contains("extensions") && j["extensions"].contains("settings"))
                        for (const auto& [id, s] : j["extensions"]["settings"].items()) settings[id].update(s);
                } catch (...) {}
            }
            for (const auto& [id, s] : settings) {
                horus::files::Extension x;
                x.browser = r.browser;
                x.profile = utf8(prof.filename().wstring());
                x.id = id;
                x.location = s.value("location", 1);
                x.fromStore = s.value("from_webstore", false);
                x.builtIn = x.location == 5 || x.location == 10;
                nlohmann::json m = s.contains("manifest") ? s["manifest"] : nlohmann::json::object();
                std::filesystem::path dir;
                const std::string p = s.value("path", std::string());
                if (!p.empty()) {
                    std::filesystem::path pp = std::filesystem::u8path(p);
                    dir = pp.is_absolute() ? pp : prof / L"Extensions" / pp;
                    try { m = nlohmann::json::parse(slurpFile(dir / L"manifest.json")); } catch (...) {}
                }
                if (m.empty()) continue;   // a settings entry without its files (removed or never installed)
                x.name = extName(m, dir);
                x.version = m.value("version", std::string());
                for (const char* key : {"permissions", "host_permissions"})
                    if (m.contains(key) && m[key].is_array())
                        for (const auto& v : m[key]) if (v.is_string()) x.permissions.push_back(v.get<std::string>());
                static const std::regex operaOwn(R"(^(opera|Rich Hints Agent|Aria|Opera AI))", std::regex::icase);
                if (std::string(r.browser) == "Opera" && std::regex_search(x.name, operaOwn)) x.builtIn = true;
                out.push_back(x);
            }
        }
    }
    // Firefox
    for (const auto& e : std::filesystem::directory_iterator(std::filesystem::path(roaming) / L"Mozilla\\Firefox\\Profiles", ec)) {
        try {
            const auto j = nlohmann::json::parse(slurpFile(e.path() / L"extensions.json"));
            if (!j.contains("addons")) continue;
            for (const auto& a : j["addons"]) {
                if (a.value("type", std::string()) != "extension") continue;
                horus::files::Extension x;
                x.browser = "Firefox";
                x.profile = utf8(e.path().filename().wstring());
                x.id = a.value("id", std::string());
                x.version = a.value("version", std::string());
                x.name = a.contains("defaultLocale") && a["defaultLocale"].is_object() ? a["defaultLocale"].value("name", x.id) : x.id;
                const std::string loc = a.value("location", std::string());
                x.builtIn = loc.rfind("app-system", 0) == 0 || loc == "app-builtin" || (x.id.size() > 12 && x.id.compare(x.id.size() - 12, 12, "@mozilla.org") == 0) ||
                            (x.id.size() > 12 && x.id.compare(x.id.size() - 12, 12, "@mozilla.com") == 0);
                x.location = loc == "app-temporary" ? 4 : 1;
                if (a.contains("userPermissions") && a["userPermissions"].is_object())
                    for (const char* key : {"permissions", "origins"})
                        if (a["userPermissions"].contains(key) && a["userPermissions"][key].is_array())
                            for (const auto& v : a["userPermissions"][key]) if (v.is_string()) x.permissions.push_back(v.get<std::string>());
                out.push_back(x);
            }
        } catch (...) {}
    }
    return out;
}

std::vector<horus::files::ForcedExtension> forcedExtensions() {
    std::vector<horus::files::ForcedExtension> out;
    const struct { const char* browser; const wchar_t* key; } pol[] = {
        {"Chrome", L"Software\\Policies\\Google\\Chrome\\ExtensionInstallForcelist"},
        {"Edge", L"Software\\Policies\\Microsoft\\Edge\\ExtensionInstallForcelist"},
        {"Brave", L"Software\\Policies\\BraveSoftware\\Brave\\ExtensionInstallForcelist"},
    };
    for (const auto& p : pol)
        for (const auto& [root, name] : {std::pair<HKEY, const char*>{HKEY_LOCAL_MACHINE, "HKLM"}, {HKEY_CURRENT_USER, "HKCU"}}) {
            HKEY k = nullptr;
            if (RegOpenKeyExW(root, p.key, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) continue;
            for (DWORD i = 0;; ++i) {
                wchar_t vn[256], data[2048];
                DWORD vl = 256, dl = sizeof data, type = 0;
                const LONG rc = RegEnumValueW(k, i, vn, &vl, nullptr, &type, reinterpret_cast<LPBYTE>(data), &dl);
                if (rc == ERROR_NO_MORE_ITEMS) break;
                if (rc != ERROR_SUCCESS || type != REG_SZ) continue;
                const std::string v = utf8(std::wstring(data, wcsnlen(data, dl / sizeof(wchar_t))));
                const auto semi = v.find(';');
                out.push_back({p.browser, v.substr(0, semi), semi == std::string::npos ? "" : v.substr(semi + 1), name});
            }
            RegCloseKey(k);
        }
    return out;
}

std::vector<horus::files::RunningProgram> runningPrograms() {
    std::vector<horus::files::RunningProgram> out;
    ComInit com;
    Com<IWbemLocator> loc;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, reinterpret_cast<void**>(loc.put()))) || !loc) return out;
    std::vector<horus::files::RunningProgram> raw;
    wmiQuery(loc.p, L"ROOT\\CIMV2", L"SELECT ProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process", [&](IWbemClassObject* o) {
        horus::files::RunningProgram p;
        p.pid = std::atoi(first(wmiValues(o, L"ProcessId")).c_str());
        p.name = first(wmiValues(o, L"Name"));
        p.commandLine = first(wmiValues(o, L"CommandLine"));
        p.file.path = first(wmiValues(o, L"ExecutablePath"));
        raw.push_back(p);
    });
    // only programs from folders any program can write to are read further (signature and hash)
    for (auto& p : raw) {
        if (p.file.path.empty() || !userWritable(p.file.path)) continue;
        p.file = fileInfo(p.file.path);
        out.push_back(p);
    }
    return out;
}

std::vector<horus::files::RecentFile> recentFiles(int days) {
    std::vector<horus::files::RecentFile> out;
    const std::wstring dirs[] = {knownFolder(FOLDERID_Downloads), knownFolder(FOLDERID_RoamingAppData), knownFolder(FOLDERID_LocalAppData) + L"\\Temp",
                                 knownFolder(FOLDERID_Public), knownFolder(FOLDERID_ProgramData)};
    static const std::set<std::string> exts = {".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".scr", ".msi", ".hta"};
    const auto cutoff = std::filesystem::file_time_type::clock::now() - std::chrono::hours(24 * days);
    std::set<std::wstring> seen;
    for (const auto& d : dirs) {
        if (d.empty()) continue;
        std::error_code ec;
        std::filesystem::recursive_directory_iterator it(d, std::filesystem::directory_options::skip_permission_denied, ec), end;
        for (; it != end && out.size() < 200; it.increment(ec)) {
            if (ec) { ec.clear(); continue; }
            if (it.depth() > 4) { it.disable_recursion_pending(); continue; }
            if (!it->is_regular_file(ec)) continue;
            const std::string ext = lower(utf8(it->path().extension().wstring()));
            if (!exts.count(ext)) continue;
            const auto t = it->last_write_time(ec);
            if (ec || t < cutoff) continue;
            if (it->file_size(ec) > 200ull * 1024 * 1024) continue;   // installers this big are not hashed
            if (!seen.insert(it->path().wstring()).second) continue;
            horus::files::RecentFile r;
            r.file = fileInfo(utf8(it->path().wstring()));
            const auto sys = std::chrono::clock_cast<std::chrono::system_clock>(t);
            const std::time_t tt = std::chrono::system_clock::to_time_t(sys);
            char b[16];
            std::tm tm{};
            localtime_s(&tm, &tt);
            std::strftime(b, sizeof b, "%Y-%m-%d", &tm);
            r.modified = b;
            out.push_back(r);
        }
    }
    return out;
}

horus::intel::OsInfo osInfo() {
    horus::intel::OsInfo os;
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        os.build = std::atoi(regString(k, L"CurrentBuildNumber").c_str());
        DWORD ubr = 0, sz = sizeof ubr;
        if (RegGetValueW(k, nullptr, L"UBR", RRF_RT_REG_DWORD, nullptr, &ubr, &sz) == ERROR_SUCCESS) os.ubr = static_cast<int>(ubr);
        os.editionId = regString(k, L"EditionID");
        os.productName = regString(k, L"ProductName");
        os.installationType = regString(k, L"InstallationType");
        os.displayVersion = regString(k, L"DisplayVersion");
        RegCloseKey(k);
    }
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\WindowsSelfHost\\Applicability", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        os.insider = !regString(k, L"BranchName").empty();
        RegCloseKey(k);
    }
    return os;
}

std::string today() {
    SYSTEMTIME t;
    GetLocalTime(&t);
    char b[16];
    std::snprintf(b, sizeof b, "%04u-%02u-%02u", t.wYear, t.wMonth, t.wDay);
    return b;
}

horus::intel::KernelProtection kernelProtection() {
    horus::intel::KernelProtection kp;
    DWORD v = 0, sz = sizeof v;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config", L"VulnerableDriverBlocklistEnable", RRF_RT_REG_DWORD, nullptr, &v,
                     &sz) == ERROR_SUCCESS)
        kp.blocklist = v != 0;
    ComInit com;
    Com<IWbemLocator> loc;
    if (SUCCEEDED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, reinterpret_cast<void**>(loc.put()))) && loc) {
        wmiQuery(loc.p, L"ROOT\\Microsoft\\Windows\\DeviceGuard", L"SELECT SecurityServicesRunning FROM Win32_DeviceGuard", [&](IWbemClassObject* o) {
            bool on = false;
            for (const auto& x : wmiValues(o, L"SecurityServicesRunning")) on = on || x == "2";
            kp.hvci = on;
        });
    }
    return kp;
}

std::vector<horus::intel::DriverItem> drivers() {
    std::vector<horus::intel::DriverItem> out;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return out;
    DWORD need = 0, count = 0, resume = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL, nullptr, 0, &need, &count, &resume, nullptr);
    std::vector<BYTE> buf(need + 4096);
    resume = 0;
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL, buf.data(), static_cast<DWORD>(buf.size()), &need, &count, &resume, nullptr)) {
        auto* s = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
        const std::string sr = systemRoot();
        for (DWORD i = 0; i < count; ++i) {
            SC_HANDLE svc = OpenServiceW(scm, s[i].lpServiceName, SERVICE_QUERY_CONFIG);
            if (!svc) continue;
            DWORD n = 0;
            QueryServiceConfigW(svc, nullptr, 0, &n);
            std::vector<BYTE> cb(n + 64);
            auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cb.data());
            if (QueryServiceConfigW(svc, cfg, static_cast<DWORD>(cb.size()), &n)) {
                horus::intel::DriverItem d;
                d.name = utf8(s[i].lpServiceName);
                d.running = s[i].ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING;
                std::string bin = cfg->lpBinaryPathName ? utf8(cfg->lpBinaryPathName) : "";
                // an empty image path means the default place for a driver of that name
                const std::string path = bin.empty() ? sr + "\\System32\\drivers\\" + d.name + ".sys" : exeFromCommand(expand(bin), sr);
                d.file = fileInfo(path);
                // a driver whose file is gone is a leftover, not loaded; keep it only when it is running (then the path is wrong, not empty)
                if (d.file.exists || d.running) out.push_back(d);
            }
            CloseServiceHandle(svc);
        }
    }
    CloseServiceHandle(scm);
    return out;
}

void firewall(std::vector<FirewallProfile>& profiles, std::vector<FirewallRule>& inboundAllow) {
    ComInit com;
    Com<INetFwPolicy2> pol;
    if (FAILED(CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2), reinterpret_cast<void**>(pol.put()))) || !pol) return;
    const std::pair<NET_FW_PROFILE_TYPE2, const char*> kinds[] = {
        {NET_FW_PROFILE2_DOMAIN, "Domain"}, {NET_FW_PROFILE2_PRIVATE, "Private"}, {NET_FW_PROFILE2_PUBLIC, "Public"}};
    for (const auto& [k, name] : kinds) {
        FirewallProfile p;
        p.name = name;
        VARIANT_BOOL on = VARIANT_TRUE;
        if (SUCCEEDED(pol->get_FirewallEnabled(k, &on))) p.enabled = on != VARIANT_FALSE;
        NET_FW_ACTION in = NET_FW_ACTION_BLOCK;
        if (SUCCEEDED(pol->get_DefaultInboundAction(k, &in))) p.inboundBlocked = in == NET_FW_ACTION_BLOCK;
        profiles.push_back(p);
    }
    Com<INetFwRules> rules;
    if (FAILED(pol->get_Rules(rules.put())) || !rules) return;
    Com<IUnknown> unk;
    if (FAILED(rules->get__NewEnum(unk.put())) || !unk) return;
    Com<IEnumVARIANT> en;
    if (FAILED(unk->QueryInterface(IID_IEnumVARIANT, reinterpret_cast<void**>(en.put()))) || !en) return;
    for (;;) {
        VARIANT v;
        VariantInit(&v);
        ULONG got = 0;
        if (en->Next(1, &v, &got) != S_OK || got == 0) break;
        Com<INetFwRule> r;
        if (v.vt == VT_DISPATCH && v.pdispVal) v.pdispVal->QueryInterface(__uuidof(INetFwRule), reinterpret_cast<void**>(r.put()));
        VariantClear(&v);
        if (!r) continue;
        NET_FW_RULE_DIRECTION dir;
        NET_FW_ACTION act;
        VARIANT_BOOL en2 = VARIANT_FALSE;
        if (FAILED(r->get_Direction(&dir)) || dir != NET_FW_RULE_DIR_IN) continue;
        if (FAILED(r->get_Action(&act)) || act != NET_FW_ACTION_ALLOW) continue;
        if (FAILED(r->get_Enabled(&en2)) || en2 == VARIANT_FALSE) continue;
        Bstr name, app, ports, group;
        r->get_Name(name.put());
        r->get_ApplicationName(app.put());
        r->get_LocalPorts(ports.put());
        r->get_Grouping(group.put());
        long prof = 0, proto = 0;
        r->get_Profiles(&prof);
        r->get_Protocol(&proto);
        FirewallRule fr;
        fr.name = utf8(name.str());
        fr.program = expand(utf8(app.str()));
        fr.ports = utf8(ports.str());
        fr.builtIn = !group.str().empty();
        if ((prof & 7) == 7 || prof == NET_FW_PROFILE2_ALL) fr.profiles = "Any";
        else {
            std::string p;
            if (prof & NET_FW_PROFILE2_DOMAIN) p += "Domain,";
            if (prof & NET_FW_PROFILE2_PRIVATE) p += "Private,";
            if (prof & NET_FW_PROFILE2_PUBLIC) p += "Public,";
            if (!p.empty()) p.pop_back();
            fr.profiles = p;
        }
        fr.protocol = proto == 6 ? "TCP" : proto == 17 ? "UDP" : proto == 256 ? "Any" : std::to_string(proto);
        inboundAllow.push_back(fr);
    }
}

std::vector<Autostart> scheduledTasks() {
    std::vector<Autostart> out;
    const HRESULT init = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    {
        Com<ITaskService> svc;
        if (SUCCEEDED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_ITaskService, reinterpret_cast<void**>(svc.put()))) &&
            SUCCEEDED(svc->Connect(_variant_t(), _variant_t(), _variant_t(), _variant_t()))) {
            Com<ITaskFolder> root;
            if (SUCCEEDED(svc->GetFolder(_bstr_t(L"\\"), root.put())) && root) readTaskFolder(root.p, systemRoot(), out, 0);
        }
    }
    if (SUCCEEDED(init)) CoUninitialize();
    return out;
}

}  // namespace horus::win
