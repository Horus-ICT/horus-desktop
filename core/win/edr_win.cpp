// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "edr_win.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <wintrust.h>
#include <softpub.h>
#include <shlobj.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <unordered_map>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "shell32.lib")

namespace horus::win::edr {

namespace {

using NtSuspendFn = LONG(NTAPI*)(HANDLE);
using NtQueryInfoFn = NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);

std::string narrow(const std::wstring& w) {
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

std::string baseName(const std::string& p) {
    const size_t pos = p.find_last_of("\\/");
    return pos == std::string::npos ? p : p.substr(pos + 1);
}

std::string lowerStr(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool isSignedCached(const std::string& path) {
    if (path.empty()) return false;
    static std::mutex mu;
    static std::unordered_map<std::string, bool> cache;
    const std::string key = lowerStr(path);
    {
        std::lock_guard<std::mutex> g(mu);
        const auto it = cache.find(key);
        if (it != cache.end()) return it->second;
    }
    const std::wstring wp = wide(path);
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof fi;
    fi.pcwszFilePath = wp.c_str();
    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof wd;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG st = WinVerifyTrust(nullptr, &action, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &wd);
    const bool ok = (st == ERROR_SUCCESS);
    {
        std::lock_guard<std::mutex> g(mu);
        if (cache.size() > 2048) cache.clear();
        cache[key] = ok;
    }
    return ok;
}

std::string readProcessCommandLine(HANDLE proc) {
    static NtQueryInfoFn queryFn = reinterpret_cast<NtQueryInfoFn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (!queryFn || !proc) return {};
    PROCESS_BASIC_INFORMATION pbi{};
    ULONG retLen = 0;
    if (queryFn(proc, ProcessBasicInformation, &pbi, sizeof pbi, &retLen) != 0 || !pbi.PebBaseAddress) return {};

    PEB peb{};
    SIZE_T got = 0;
    if (!ReadProcessMemory(proc, pbi.PebBaseAddress, &peb, sizeof peb, &got) || !peb.ProcessParameters) return {};

    RTL_USER_PROCESS_PARAMETERS params{};
    if (!ReadProcessMemory(proc, peb.ProcessParameters, &params, sizeof params, &got)) return {};
    if (params.CommandLine.Length == 0 || !params.CommandLine.Buffer) return {};

    const USHORT cappedBytes = (std::min)(params.CommandLine.Length, static_cast<USHORT>(2048));
    std::wstring buf(cappedBytes / sizeof(wchar_t), L'\0');
    if (!ReadProcessMemory(proc, params.CommandLine.Buffer, buf.data(), cappedBytes, &got)) return {};
    return narrow(buf);
}

std::wstring knownFolder(REFKNOWNFOLDERID id) {
    wchar_t* p = nullptr;
    std::wstring out;
    if (SHGetKnownFolderPath(id, 0, nullptr, &p) == S_OK && p) out = p;
    if (p) CoTaskMemFree(p);
    return out;
}

std::string isoNow() {
    SYSTEMTIME t{};
    GetSystemTime(&t);
    char iso[32];
    std::snprintf(iso, sizeof iso, "%04u-%02u-%02uT%02u:%02u:%02uZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    return iso;
}

}  // namespace

bool freezeProcess(uint32_t pid, bool freeze) {
    if (pid == 0 || pid == 4 || pid == GetCurrentProcessId()) return false;
    HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    wchar_t pathBuf[MAX_PATH * 2] = {};
    DWORD sz = static_cast<DWORD>(sizeof(pathBuf) / sizeof(pathBuf[0]));
    if (QueryFullProcessImageNameW(h, 0, pathBuf, &sz)) {
        const std::string exe = baseName(narrow(std::wstring(pathBuf, sz)));
        if (horus::behavior::isProtectedSystemProcess(exe)) {
            CloseHandle(h);
            return false;
        }
    }
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto fn = reinterpret_cast<NtSuspendFn>(GetProcAddress(ntdll, freeze ? "NtSuspendProcess" : "NtResumeProcess"));
    const bool ok = fn && (fn(h) == 0);
    CloseHandle(h);
    return ok;
}

std::vector<horus::edr::ProcessSnapshot> collectProcesses() {
    std::vector<horus::edr::ProcessSnapshot> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;

    struct RawProc { uint32_t pid, ppid; std::string name; };
    std::vector<RawProc> raws;
    std::unordered_map<uint32_t, std::string> names;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) {
        do {
            std::string n = narrow(pe.szExeFile);
            names[pe.th32ProcessID] = n;
            raws.push_back({pe.th32ProcessID, pe.th32ParentProcessID, std::move(n)});
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    out.reserve(raws.size());
    for (const auto& r : raws) {
        horus::edr::ProcessSnapshot ps;
        ps.pid = r.pid;
        ps.parentPid = r.ppid;
        ps.name = r.name;
        const auto pit = names.find(r.ppid);
        if (pit != names.end()) ps.parentName = pit->second;

        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, r.pid);
        if (!h) h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, r.pid);
        if (h) {
            wchar_t pbuf[MAX_PATH * 2] = {};
            DWORD psz = static_cast<DWORD>(sizeof(pbuf) / sizeof(pbuf[0]));
            if (QueryFullProcessImageNameW(h, 0, pbuf, &psz)) {
                ps.path = narrow(std::wstring(pbuf, psz));
                ps.signedBinary = isSignedCached(ps.path);
            }
            ps.commandLine = readProcessCommandLine(h);
            CloseHandle(h);
        }
        out.push_back(std::move(ps));
    }
    return out;
}

horus::edr::EwmaBaseline loadBaseline(const std::filesystem::path& path) {
    horus::edr::EwmaBaseline base;
    try {
        std::ifstream f(path, std::ios::binary);
        if (!f) return base;
        std::ostringstream ss;
        ss << f.rdbuf();
        const auto j = nlohmann::json::parse(ss.str());
        if (!j.is_object() || !j.contains("apps") || !j["apps"].is_object()) return base;
        for (auto it = j["apps"].begin(); it != j["apps"].end(); ++it) {
            if (!it.value().is_object()) continue;
            horus::edr::AppProfile p;
            p.ewmaScore = it.value().value("ewmaScore", 0.0);
            p.ewmaFileRate = it.value().value("ewmaFileRate", 0.0);
            p.seenCount = it.value().value("seenCount", 0u);
            p.seenDays = it.value().value("seenDays", 0u);
            p.firstSeenDay = it.value().value("firstSeenDay", 0ull);
            p.lastSeenDay = it.value().value("lastSeenDay", 0ull);
            base.apps[it.key()] = p;
        }
    } catch (...) {}
    return base;
}

void saveBaseline(const std::filesystem::path& path, const horus::edr::EwmaBaseline& base) {
    try {
        nlohmann::json apps = nlohmann::json::object();
        for (const auto& [k, p] : base.apps) {
            apps[k] = {
                {"ewmaScore", p.ewmaScore},
                {"ewmaFileRate", p.ewmaFileRate},
                {"seenCount", p.seenCount},
                {"seenDays", p.seenDays},
                {"firstSeenDay", p.firstSeenDay},
                {"lastSeenDay", p.lastSeenDay}
            };
        }
        std::error_code ec;
        std::filesystem::create_directories(path.parent_path(), ec);
        std::ofstream(path, std::ios::binary) << nlohmann::json({{"apps", apps}}).dump();
    } catch (...) {}
}

bool isAutoFreezeEnabled(const std::filesystem::path& configPath) {
    try {
        std::ifstream f(configPath, std::ios::binary);
        if (!f) return true;   // default ON for confirmed ransomware burst & shadow-copy deletion
        std::ostringstream ss;
        ss << f.rdbuf();
        const auto j = nlohmann::json::parse(ss.str());
        return j.value("autoFreeze", true);
    } catch (...) { return true; }
}

void setAutoFreezeEnabled(const std::filesystem::path& configPath, bool enabled) {
    try {
        std::error_code ec;
        std::filesystem::create_directories(configPath.parent_path(), ec);
        std::ofstream(configPath, std::ios::binary) << nlohmann::json({{"autoFreeze", enabled}}).dump(2);
    } catch (...) {}
}

void appendEdrEvent(const std::filesystem::path& logPath,
                    uint32_t pid,
                    const std::string& procName,
                    const std::string& procPath,
                    int score,
                    bool frozen,
                    const std::string& key,
                    const horus::Text& title,
                    const horus::Text& reason,
                    const std::vector<std::string>& evidence) {
    try {
        std::error_code ec;
        std::filesystem::create_directories(logPath.parent_path(), ec);
        if (std::filesystem::file_size(logPath, ec) > 512 * 1024) {
            std::filesystem::rename(logPath, logPath.parent_path() / L"edr_events.old.jsonl", ec);
        }
        nlohmann::json j = {
            {"at", isoNow()},
            {"pid", pid},
            {"name", procName},
            {"path", procPath},
            {"score", score},
            {"frozen", frozen},
            {"key", key},
            {"title", {{"eg", title.eg}, {"ar", title.ar}, {"en", title.en}}},
            {"reason", {{"eg", reason.eg}, {"ar", reason.ar}, {"en", reason.en}}},
            {"evidence", evidence}
        };
        std::ofstream(logPath, std::ios::binary | std::ios::app) << j.dump() << "\n";
    } catch (...) {}
}

double sampleFileEntropy(const std::filesystem::path& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0.0;
    std::vector<uint8_t> buf(8192);
    DWORD got = 0;
    const BOOL ok = ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr);
    CloseHandle(h);
    if (!ok || got < 64) return 0.0;
    return horus::edr::shannonEntropy(buf.data(), got);
}

uint32_t findTopWriterProcess(std::string* outName, std::string* outPath) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    uint32_t bestPid = 0;
    ULONGLONG bestScore = 0;
    std::string bestName, bestPath;
    const DWORD selfPid = GetCurrentProcessId();

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) {
        do {
            const uint32_t pid = pe.th32ProcessID;
            if (pid <= 4 || pid == selfPid) continue;
            const std::string name = narrow(pe.szExeFile);
            if (horus::behavior::isProtectedSystemProcess(name)) continue;
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (!h) continue;
            IO_COUNTERS io{};
            if (GetProcessIoCounters(h, &io) && io.WriteTransferCount > 0) {
                wchar_t pbuf[MAX_PATH * 2] = {};
                DWORD psz = static_cast<DWORD>(sizeof(pbuf) / sizeof(pbuf[0]));
                std::string p;
                if (QueryFullProcessImageNameW(h, 0, pbuf, &psz)) p = narrow(std::wstring(pbuf, psz));
                const bool signedBin = isSignedCached(p);
                // Strongly weight unsigned processes writing rapidly during a ransomware burst
                const ULONGLONG weight = io.WriteTransferCount * (signedBin ? 1ULL : 8ULL);
                if (weight > bestScore) {
                    bestScore = weight;
                    bestPid = pid;
                    bestName = name;
                    bestPath = p;
                }
            }
            CloseHandle(h);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    if (outName) *outName = bestName;
    if (outPath) *outPath = bestPath;
    return bestPid;
}

void watchRansomwareFolders(const std::atomic<bool>& stopFlag,
                            const std::atomic<bool>& pausedFlag,
                            const std::filesystem::path& homeDir,
                            std::function<void(const horus::edr::BurstVerdict&, uint32_t frozenPid, const std::string& frozenName)> onBurst) {
    struct DirWatch {
        std::filesystem::path dir;
        HANDLE hDir = INVALID_HANDLE_VALUE;
        HANDLE hEvent = nullptr;
        OVERLAPPED ov{};
        std::vector<BYTE> buf;
    };

    const REFKNOWNFOLDERID folders[3] = {FOLDERID_Documents, FOLDERID_Desktop, FOLDERID_Pictures};
    std::vector<DirWatch> watches;
    for (int i = 0; i < 3; ++i) {
        const std::wstring d = knownFolder(folders[i]);
        if (d.empty()) continue;
        HANDLE hd = CreateFileW(d.c_str(), FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
        if (hd == INVALID_HANDLE_VALUE) continue;
        DirWatch w;
        w.dir = d;
        w.hDir = hd;
        w.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        w.buf.resize(16384);
        w.ov.hEvent = w.hEvent;
        if (ReadDirectoryChangesW(w.hDir, w.buf.data(), static_cast<DWORD>(w.buf.size()), TRUE,
                                  FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
                                  nullptr, &w.ov, nullptr)) {
            watches.push_back(std::move(w));
        } else {
            CloseHandle(w.hEvent);
            CloseHandle(w.hDir);
        }
    }
    if (watches.empty()) return;

    // Load Horus bait path if present
    std::string baitLower;
    try {
        std::ifstream bf(homeDir / L"bait.json", std::ios::binary);
        if (bf) {
            std::ostringstream ss;
            ss << bf.rdbuf();
            baitLower = lowerStr(nlohmann::json::parse(ss.str()).value("path", std::string()));
        }
    } catch (...) {}

    horus::edr::BurstTracker tracker;
    ULONGLONG lastAlertMs = 0;

    std::vector<HANDLE> events;
    events.reserve(watches.size());
    for (const auto& w : watches) events.push_back(w.hEvent);

    while (!stopFlag) {
        const DWORD wait = WaitForMultipleObjects(static_cast<DWORD>(events.size()), events.data(), FALSE, 300);
        if (stopFlag) break;
        if (wait < WAIT_OBJECT_0 || wait >= WAIT_OBJECT_0 + events.size()) continue;
        const size_t idx = static_cast<size_t>(wait - WAIT_OBJECT_0);
        auto& w = watches[idx];
        DWORD bytes = 0;
        if (GetOverlappedResult(w.hDir, &w.ov, &bytes, FALSE) && bytes > 0 && !pausedFlag) {
            const BYTE* ptr = w.buf.data();
            for (;;) {
                const auto* fni = reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(ptr);
                const std::wstring rel(fni->FileName, fni->FileNameLength / sizeof(wchar_t));
                const std::filesystem::path full = w.dir / rel;
                const std::string fullUtf8 = narrow(full.wstring());
                const bool renamed = (fni->Action == FILE_ACTION_RENAMED_NEW_NAME);
                const bool isBait = (!baitLower.empty() && lowerStr(fullUtf8) == baitLower);
                const double ent = (fni->Action == FILE_ACTION_MODIFIED || renamed) ? sampleFileEntropy(full) : 0.0;

                const ULONGLONG nowMs = GetTickCount64();
                const auto v = tracker.observe({nowMs, fullUtf8, renamed, isBait, ent});
                if (v.triggered && (lastAlertMs == 0 || nowMs - lastAlertMs >= 30000)) {
                    lastAlertMs = nowMs;
                    uint32_t frozenPid = 0;
                    std::string frozenName, frozenPath;
                    if (v.autoFreeze && isAutoFreezeEnabled(homeDir / L"edr_config.json")) {
                        const uint32_t cand = findTopWriterProcess(&frozenName, &frozenPath);
                        if (cand != 0 && freezeProcess(cand, true)) {
                            frozenPid = cand;
                        }
                    }
                    appendEdrEvent(homeDir / L"edr_events.jsonl", frozenPid, frozenName, frozenPath,
                                   100, frozenPid != 0, v.baitTouched ? "edr-bait-touched" : "edr-ransomware-burst",
                                   v.title, v.reason, v.evidence);
                    if (onBurst) onBurst(v, frozenPid, frozenName);
                }
                if (fni->NextEntryOffset == 0) break;
                ptr += fni->NextEntryOffset;
            }
        }
        ResetEvent(w.hEvent);
        w.ov = OVERLAPPED{};
        w.ov.hEvent = w.hEvent;
        ReadDirectoryChangesW(w.hDir, w.buf.data(), static_cast<DWORD>(w.buf.size()), TRUE,
                              FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
                              nullptr, &w.ov, nullptr);
    }

    for (auto& w : watches) {
        CancelIo(w.hDir);
        CloseHandle(w.hEvent);
        CloseHandle(w.hDir);
    }
}

}  // namespace horus::win::edr
