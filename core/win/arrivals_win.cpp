// See arrivals_win.h.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "arrivals_win.h"

#include "horus/arrivals.h"
#include "collect.h"
#include "filemodel_win.h"

#include <windows.h>
#include <shlobj.h>

#include <deque>
#include <filesystem>
#include <memory>
#include <set>

namespace horus::win {
namespace {

std::string narrow(const std::wstring& w) {
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}
std::wstring widen(const std::string& s) {
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

struct Folder {
    std::filesystem::path dir;
    HANDLE h = INVALID_HANDLE_VALUE, event = nullptr;
    OVERLAPPED ov{};
    std::vector<DWORD> buf = std::vector<DWORD>(16384);
    bool open(const std::filesystem::path& d) {
        dir = d;
        h = CreateFileW(d.c_str(), FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        return event && listen();
    }
    bool listen() {
        ResetEvent(event);
        ov = OVERLAPPED{};
        ov.hEvent = event;
        return ReadDirectoryChangesW(h, buf.data(), static_cast<DWORD>(buf.size() * sizeof(DWORD)), TRUE,
                                     FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE, nullptr, &ov, nullptr) != 0;
    }
    ~Folder() {
        if (h != INVALID_HANDLE_VALUE) { DWORD n = 0; if (CancelIo(h)) GetOverlappedResult(h, &ov, &n, TRUE); CloseHandle(h); }
        if (event) CloseHandle(event);
    }
};

/** -1 while it is gone, a folder, only in the cloud, or held by the program that writes it. */
int64_t sizeNow(const std::string& path) {
    const std::wstring p = widen(path);
    const DWORD a = GetFileAttributesW(p.c_str());
    if (a == INVALID_FILE_ATTRIBUTES || (a & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE))) return -1;
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return -1;
    LARGE_INTEGER n{};
    const bool ok = GetFileSizeEx(h, &n) != 0;
    CloseHandle(h);
    return ok ? n.QuadPart : -1;
}

}  // namespace

void watchArrivals(const std::atomic<bool>& stop, const std::atomic<bool>& paused, const std::function<const horus::intel::Pack&()>& pack,
                   const std::function<void(const horus::guard::Alert&)>& alert) {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    std::vector<std::unique_ptr<Folder>> folders;
    for (const auto& id : {FOLDERID_Downloads, FOLDERID_Desktop}) {
        PWSTR p = nullptr;
        if (SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, nullptr, &p) == S_OK) { auto f = std::make_unique<Folder>(); if (f->open(p)) folders.push_back(std::move(f)); }
        CoTaskMemFree(p);
    }
    if (folders.empty()) return;
    std::vector<HANDLE> events;
    for (const auto& f : folders) events.push_back(f->event);

    horus::av::FileHooks os;
    os.hash = [](const std::filesystem::path& p) { return fileSha256(p.wstring()); };
    os.signedOk = [](const std::filesystem::path& p) { return fileInfo(narrow(p.wstring())).signature == "Valid"; };
    os.signedBytes = [](const std::string& b) { return bytesSigned(b); };
    os.model = &fileModel();
    os.fromWeb = [](const std::filesystem::path& p) { return GetFileAttributesW((p.wstring() + L":Zone.Identifier").c_str()) != INVALID_FILE_ATTRIBUTES; };

    horus::arrivals::Waiting waiting;
    std::set<std::string> told;   // a file's SHA-256 and place: the same file is not told twice
    while (!stop) {
        const DWORD w = WaitForMultipleObjects(static_cast<DWORD>(events.size()), events.data(), FALSE, waiting.count() ? 500 : 1000);
        if (stop) break;
        const uint64_t now = GetTickCount64();
        if (w < WAIT_OBJECT_0 + events.size()) {
            Folder& f = *folders[w - WAIT_OBJECT_0];
            DWORD bytes = 0;
            if (GetOverlappedResult(f.h, &f.ov, &bytes, FALSE) && bytes > 0 && !paused) {
                const BYTE* at = reinterpret_cast<const BYTE*>(f.buf.data());
                for (;;) {
                    const auto* n = reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(at);
                    const std::filesystem::path full = f.dir / std::wstring(n->FileName, n->FileNameLength / sizeof(wchar_t));
                    if (n->Action != FILE_ACTION_REMOVED && n->Action != FILE_ACTION_RENAMED_OLD_NAME && !horus::arrivals::unfinished(narrow(full.filename().wstring())))
                        waiting.note(narrow(full.wstring()), now);
                    if (!n->NextEntryOffset) break;
                    at += n->NextEntryOffset;
                }
            }
            if (!f.listen()) Sleep(1000);   // the folder went away or moved; the next round tries again
        }
        if (!waiting.count()) continue;
        for (const auto& path : waiting.ready(now, sizeNow)) {
            if (stop || paused) break;
            const std::filesystem::path p = widen(path);
            std::error_code ec;
            if (std::filesystem::file_size(p, ec) > 200ull * 1024 * 1024 || ec) continue;
            const std::string name = narrow(p.filename().wstring());
            const auto look = horus::av::lookAt(p, name, pack(), os);
            if (const auto a = horus::arrivals::alertFor(path, name, look); a && told.insert(look.sha256 + path).second) alert(*a);
            if (told.size() > 2000) told.clear();
        }
    }
}

}  // namespace horus::win
