// horus-guard.exe: the Horus Shield guard. A tray icon that looks every few seconds at what changed (camera or microphone
// use, new start-up programs, remote sessions, contact with known attacker servers) and at new files in Downloads and on the Desktop, and says so in a Windows notification.
// It only reads; it sends nothing anywhere; it runs as the person, never elevated. Alerts are also written, one JSON per
// line, to %LOCALAPPDATA%\HorusShield\guard.log so the app (and the CI test) can show them.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/guard.h"
#include "horus/usb.h"
#include "horus/dataleak.h"
#include "horus/netguard.h"
#include "horus/edr.h"
#include "../core/win/guard_win.h"
#include "../core/win/intel_win.h"
#include "../core/win/usb_win.h"
#include "../core/win/netguard_win.h"
#include "../core/win/edr_win.h"
#include "../core/win/arrivals_win.h"

#include <windows.h>
#include <shellapi.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_set>

namespace {

constexpr UINT WM_TRAY = WM_APP + 1, WM_ALERT = WM_APP + 2;
constexpr UINT ID_OPEN = 1, ID_PAUSE = 2, ID_EXIT = 3;

HWND g_wnd = nullptr;
NOTIFYICONDATAW g_icon{};
std::atomic<bool> g_paused{false}, g_stop{false};
int g_lang = 0;   // 0 Egyptian, 1 MSA, 2 English (ui.json, as the app)
std::mutex g_lock;
std::vector<horus::guard::Alert> g_pending;
std::vector<horus::edr::ProcessSnapshot> g_started;   // programs seen starting since the last look (g_lock)
std::shared_future<std::shared_ptr<const horus::intel::Pack>> g_pack;   // read and verified once, in the background

std::wstring wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}
std::filesystem::path home() { return std::filesystem::path(horus::win::intel::cacheDir()).parent_path(); }
const std::string& pick(const horus::Text& t) { return g_lang == 1 ? t.ar : g_lang == 2 ? t.en : t.eg; }
const wchar_t* say(const wchar_t* eg, const wchar_t* ar, const wchar_t* en) { return g_lang == 1 ? ar : g_lang == 2 ? en : eg; }

void readLanguage() {
    std::ifstream f(home() / L"ui.json", std::ios::binary);
    std::stringstream s;
    s << f.rdbuf();
    try {
        const std::string l = nlohmann::json::parse(s.str()).value("lang", std::string());
        g_lang = l == "ar" ? 1 : l == "en" ? 2 : l == "eg" ? 0 : (PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_ARABIC ? 0 : 2);
    } catch (...) { g_lang = PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_ARABIC ? 0 : 2; }
}

void logAlert(const horus::guard::Alert& a) {
    SYSTEMTIME t;
    GetSystemTime(&t);
    char iso[32];
    std::snprintf(iso, sizeof iso, "%04u-%02u-%02uT%02u:%02u:%02uZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    const char* sev = a.sev == horus::Sev::Crit ? "crit" : a.sev == horus::Sev::High ? "high" : a.sev == horus::Sev::Med ? "med" : "low";
    nlohmann::json j = {{"at", iso}, {"key", a.key}, {"sev", sev}, {"title", {{"eg", a.title.eg}, {"ar", a.title.ar}, {"en", a.title.en}}},
                        {"body", {{"eg", a.body.eg}, {"ar", a.body.ar}, {"en", a.body.en}}}, {"evidence", a.evidence}};
    std::error_code ec;
    std::filesystem::create_directories(home(), ec);
    const auto p = home() / L"guard.log";
    if (std::filesystem::file_size(p, ec) > 1024 * 1024) std::filesystem::rename(p, home() / L"guard.old.log", ec);   // keep it small
    std::ofstream(p, std::ios::binary | std::ios::app) << j.dump() << "\n";
}

void notify(const horus::guard::Alert& a) {
    NOTIFYICONDATAW n = g_icon;
    n.uFlags = NIF_INFO;
    wcsncpy_s(n.szInfoTitle, wide(pick(a.title)).c_str(), _TRUNCATE);
    wcsncpy_s(n.szInfo, wide(pick(a.body)).c_str(), _TRUNCATE);
    n.dwInfoFlags = (a.sev == horus::Sev::Crit || a.sev == horus::Sev::High) ? NIIF_WARNING : NIIF_INFO;
    Shell_NotifyIconW(NIM_MODIFY, &n);
}

void watch(DWORD intervalMs, uint64_t copyOldSec) {
    const auto pack = g_pack.get();
    horus::guard::Snapshot before = horus::win::guardSnapshot(*pack, true);
    horus::guard::CopyWatch copies;
    DWORD prevDrives = GetLogicalDrives();
    wchar_t sysDir[MAX_PATH] = {};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    const std::filesystem::path hostsPath = std::filesystem::path(sysDir) / L"drivers" / L"etc" / L"hosts";
    std::error_code hec;
    auto prevHostsTime = std::filesystem::last_write_time(hostsPath, hec);
    ULONGLONG lastC2 = GetTickCount64();
    horus::netguard::ArpWatchState arpState;
    ULONGLONG lastArpAlert = 0, lastBssidLook = 0;
    std::string bssid, lastArpKey;
    const auto edrBasePath = home() / L"edr_baseline.json";
    const auto edrLogPath = home() / L"edr_events.jsonl";
    const auto edrCfgPath = home() / L"edr_config.json";
    auto edrBase = horus::win::edr::loadBaseline(edrBasePath);
    std::unordered_set<uint32_t> alertedPids;
    ULONGLONG lastBaseSave = GetTickCount64();
    while (!g_stop) {
        for (DWORD waited = 0; waited < intervalMs && !g_stop; waited += 250) Sleep(250);
        if (g_stop) break;
        if (g_paused) continue;
        const bool c2 = GetTickCount64() - lastC2 >= 300000;   // the network state every 5 minutes, the rest every look
        if (c2) lastC2 = GetTickCount64();
        horus::guard::Snapshot now = horus::win::guardSnapshot(*pack, c2);
        if (!c2) now.c2 = before.c2;
        auto alerts = horus::guard::compare(before, now);
        before = std::move(now);
        if (auto gone = horus::guard::copiesGone(copies, horus::win::restoreCopies(), static_cast<uint64_t>(std::time(nullptr)), copyOldSec)) alerts.push_back(std::move(*gone));
        // Real-time Behavioral EDR v2 (EWMA baseline learning + LOLBin / shadow-copy / InfoStealer guard)
        {
            const uint64_t nowSec = static_cast<uint64_t>(std::time(nullptr));
            const bool autoFreezeOn = horus::win::edr::isAutoFreezeEnabled(edrCfgPath);
            // programs running now, and those that started since the last look: a command that deletes the restore copies ends
            // within a second. Those already ended are judged, never learned from.
            auto procs = horus::win::edr::collectProcesses();
            {
                std::unordered_set<uint32_t> here;
                for (const auto& p : procs) here.insert(p.pid);
                std::vector<horus::edr::ProcessSnapshot> started;
                { std::lock_guard<std::mutex> g(g_lock); started.swap(g_started); }
                for (auto& p : started) if (!here.count(p.pid)) { horus::win::edr::fillSignature(p); p.ended = true; procs.push_back(std::move(p)); }
            }
            for (const auto& proc : procs) {
                const auto v = horus::edr::evaluateProcess(proc, edrBase, nowSec);
                if (v.action == horus::edr::Action::Learn) {
                    if (!proc.ended) horus::edr::updateBaseline(edrBase, proc, v.score, nowSec);
                } else if (v.action == horus::edr::Action::AutoFreeze || v.action == horus::edr::Action::FreezeRecommend) {
                    if (alertedPids.insert(proc.pid).second) {
                        bool frozen = false;
                        if (v.action == horus::edr::Action::AutoFreeze && autoFreezeOn && !proc.ended) {
                            frozen = horus::win::edr::freezeProcess(proc.pid, true);
                        }
                        horus::win::edr::appendEdrEvent(edrLogPath, proc.pid, proc.name, proc.path,
                                                        v.score, frozen, v.key, v.title, v.reason, v.evidence);
                        horus::guard::Alert a;
                        a.key = "edr:" + v.key;
                        a.sev = (v.action == horus::edr::Action::AutoFreeze) ? horus::Sev::Crit : horus::Sev::High;
                        a.title = v.title;
                        a.body = v.reason;
                        a.evidence = v.evidence;
                        if (frozen) a.evidence.push_back("Frozen, as you chose: " + proc.name + " (PID " + std::to_string(proc.pid) + ")");
                        if (proc.ended) a.evidence.push_back("It had already ended when the guard looked");
                        alerts.push_back(std::move(a));
                    }
                }
            }
            if (alertedPids.size() > 512) alertedPids.clear();
            if (GetTickCount64() - lastBaseSave >= 300000) {
                lastBaseSave = GetTickCount64();
                horus::win::edr::saveBaseline(edrBasePath, edrBase);
            }
        }
        // Real-time ARP Spoofing / MITM Guard (GetIpNetTable2, zero-overhead local read)
        {
            // the access point is asked for only when the router's address differs from last time: that is when it matters
            const ULONGLONG tickMs = GetTickCount64();
            const auto arp = horus::win::netguard::collectArpTable();
            std::string gw;
            for (const auto& e : arp) if (e.gateway) { gw = horus::home::normalizeMac(e.mac); break; }
            if ((!gw.empty() && gw != arpState.lastGatewayMac) || tickMs - lastBssidLook >= 30000) { bssid = horus::win::netguard::collectWifiCurrent(gw).bssid; lastBssidLook = tickMs; }
            auto arpHits = horus::netguard::checkArpMitm(arp, "", tickMs / 1000, arpState, bssid);
            // a shared address is for the network page, not a notification; the same attack is told once, not every minute
            std::erase_if(arpHits, [](const horus::Finding& f) { return f.key == "arp-shared"; });
            const std::string arpNow = arpHits.empty() ? std::string() : arpHits[0].key + gw;
            if (arpHits.empty() && arpState.takenBy.empty()) lastArpKey.clear();
            if (!arpHits.empty() && arpNow != lastArpKey && (lastArpAlert == 0 || tickMs - lastArpAlert >= 60000 || arpHits[0].sev == horus::Sev::Crit)) {
                lastArpKey = arpNow;
                lastArpAlert = tickMs;
                for (const auto& f : arpHits) {
                    horus::guard::Alert a;
                    a.key = "net:" + f.key;
                    a.sev = f.sev;
                    a.title = f.title;
                    a.body = f.todo;
                    a.evidence = f.evidence;
                    alerts.push_back(std::move(a));
                }
            }
        }
        // Real-time hosts file tamper guard (catches banking/DNS redirection attacks)
        std::error_code curHec;
        const auto curHostsTime = std::filesystem::last_write_time(hostsPath, curHec);
        if (!curHec && curHostsTime != prevHostsTime) {
            prevHostsTime = curHostsTime;
            std::ifstream hi(hostsPath, std::ios::binary);
            if (hi) {
                std::ostringstream hs;
                hs << hi.rdbuf();
                const auto hits = horus::dataleak::auditHosts(hs.str());
                if (!hits.empty()) {
                    horus::guard::Alert a;
                    a.key = "hosts-tamper";
                    a.sev = horus::Sev::High;
                    a.title = {"تم تعديل ملف hosts بتحويلات مشبوهة!", "تم تعديل ملف hosts بتحويلات مشبوهة!", "Windows hosts file modified with suspicious redirects!"};
                    a.body = {"افتح Horus Shield › فحص تسريب البيانات والبنك الآمن للمراجعة فورًا.", "افتح Horus Shield › فحص تسريب البيانات والبنك الآمن للمراجعة فورًا.", "Open Horus Shield -> Data-Leak & Safe Banking Audit to inspect immediately."};
                    a.evidence = hits;
                    alerts.push_back(std::move(a));
                }
            }
        }
        // Instant USB Shield: when a new removable drive appears, scan its root immediately
        const DWORD curDrives = GetLogicalDrives();
        const DWORD added = curDrives & ~prevDrives;
        prevDrives = curDrives;
        if (added) {
            bool hasRemovable = false;
            for (int d = 0; d < 26; ++d) {
                if (!(added & (1u << d))) continue;
                wchar_t root[4] = {static_cast<wchar_t>(L'A' + d), L':', L'\\', L'\0'};
                if (GetDriveTypeW(root) == DRIVE_REMOVABLE) { hasRemovable = true; break; }
            }
            if (hasRemovable) {
                for (const auto& f : horus::usb::check(horus::win::usbEntries(), *pack)) {
                    horus::guard::Alert a;
                    a.key = "usb:" + f.key;
                    a.sev = f.sev;
                    a.title = f.title;
                    a.body = f.todo;
                    a.evidence = f.evidence;
                    alerts.push_back(std::move(a));
                }
            }
        }
        if (alerts.empty()) continue;
        for (const auto& a : alerts) logAlert(a);
        {
            std::lock_guard<std::mutex> g(g_lock);
            g_pending.insert(g_pending.end(), alerts.begin(), alerts.end());
        }
        PostMessageW(g_wnd, WM_ALERT, 0, 0);
    }
}

void openApp() {
    wchar_t exe[MAX_PATH];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    const auto app = std::filesystem::path(exe).parent_path() / L"HorusShield.exe";
    ShellExecuteW(nullptr, L"open", app.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_ALERT) {
        std::vector<horus::guard::Alert> a;
        {
            std::lock_guard<std::mutex> g(g_lock);
            a.swap(g_pending);
        }
        if (!a.empty()) notify(a.size() == 1 ? a[0] : *std::max_element(a.begin(), a.end(), [](auto& x, auto& y) { return x.sev < y.sev; }));
        return 0;
    }
    if (m == WM_TRAY) {
        if (LOWORD(l) == NIN_BALLOONUSERCLICK || LOWORD(l) == WM_LBUTTONDBLCLK) openApp();
        if (LOWORD(l) == WM_RBUTTONUP || LOWORD(l) == WM_CONTEXTMENU) {
            readLanguage();
            HMENU menu = CreatePopupMenu();
            AppendMenuW(menu, MF_STRING, ID_OPEN, say(L"افتح Horus Shield", L"افتح Horus Shield", L"Open Horus Shield"));
            AppendMenuW(menu, MF_STRING | (g_paused ? MF_CHECKED : 0), ID_PAUSE, say(L"وقّف المراقبة مؤقتًا", L"أوقف المراقبة مؤقتًا", L"Pause watching"));
            AppendMenuW(menu, MF_STRING, ID_EXIT, say(L"اقفل الحارس", L"أغلق الحارس", L"Close the guard"));
            POINT p;
            GetCursorPos(&p);
            SetForegroundWindow(h);
            const UINT c = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | (g_lang != 2 ? TPM_LAYOUTRTL : 0), p.x, p.y, 0, h, nullptr);
            DestroyMenu(menu);
            if (c == ID_OPEN) openApp();
            if (c == ID_PAUSE) {
                g_paused = !g_paused;
                wcsncpy_s(g_icon.szTip, g_paused
                    ? say(L"حارس Horus متوقف مؤقتًا", L"حارس Horus متوقف مؤقتًا", L"Horus guard is paused")
                    : say(L"حارس Horus شغال", L"حارس Horus يعمل", L"Horus guard is watching"), _TRUNCATE);
                Shell_NotifyIconW(NIM_MODIFY, &g_icon);
            }
            if (c == ID_EXIT) DestroyWindow(h);
        }
        return 0;
    }
    if (m == WM_DESTROY) {
        g_stop = true;
        Shell_NotifyIconW(NIM_DELETE, &g_icon);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, LPWSTR, int) {
    // one guard per person
    HANDLE one = CreateMutexW(nullptr, TRUE, L"Local\\HorusShieldGuard");
    if (GetLastError() == ERROR_ALREADY_EXISTS) return 0;
    DWORD interval = 5000;
    uint64_t copyOld = 1800;
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    for (int i = 1; argv && i + 1 < argc; ++i) {   // CI only
        if (std::wcscmp(argv[i], L"--interval-ms") == 0) interval = (std::max)(500ul, static_cast<DWORD>(_wtoi(argv[i + 1])));
        if (std::wcscmp(argv[i], L"--copy-old-s") == 0) copyOld = static_cast<uint64_t>((std::max)(1, _wtoi(argv[i + 1])));
    }
    readLanguage();

    WNDCLASSW wc{};
    wc.lpfnWndProc = proc;
    wc.hInstance = inst;
    wc.lpszClassName = L"HorusShieldGuard";
    RegisterClassW(&wc);
    g_wnd = CreateWindowW(wc.lpszClassName, L"Horus Shield guard", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, inst, nullptr);

    g_icon.cbSize = sizeof g_icon;
    g_icon.hWnd = g_wnd;
    g_icon.uID = 1;
    g_icon.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    g_icon.uCallbackMessage = WM_TRAY;
    g_icon.hIcon = static_cast<HICON>(LoadImageW(inst, MAKEINTRESOURCEW(101), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
    if (!g_icon.hIcon) g_icon.hIcon = LoadIconW(nullptr, IDI_SHIELD);
    wcsncpy_s(g_icon.szTip, say(L"حارس Horus شغال", L"حارس Horus يعمل", L"Horus guard is watching"), _TRUNCATE);
    Shell_NotifyIconW(NIM_ADD, &g_icon);
    g_icon.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &g_icon);

    g_pack = std::async(std::launch::async, [] { return std::shared_ptr<const horus::intel::Pack>(std::make_shared<horus::intel::Pack>(horus::win::intel::loadCached())); }).share();
    std::thread t(watch, interval, copyOld);
    std::thread starts([] {
        horus::win::edr::watchStarts(g_stop, g_paused, [](horus::edr::ProcessSnapshot&& p) {
            std::lock_guard<std::mutex> g(g_lock);
            if (g_started.size() < 2000) g_started.push_back(std::move(p));
        });
    });
    std::thread files([] {   // new files in Downloads and on the Desktop
        horus::win::watchArrivals(g_stop, g_paused, []() -> const horus::intel::Pack& { return *g_pack.get(); }, [](const horus::guard::Alert& a) {
            logAlert(a);
            {
                std::lock_guard<std::mutex> g(g_lock);
                g_pending.push_back(a);
            }
            PostMessageW(g_wnd, WM_ALERT, 0, 0);
        });
    });
    std::thread rWatch([&] {
        horus::win::edr::watchRansomwareFolders(g_stop, g_paused, home(),
            [](const horus::edr::BurstVerdict& v) {
                horus::guard::Alert a;
                a.key = v.baitTouched ? "edr:bait-touched" : "edr:ransomware-burst";
                a.sev = horus::Sev::Crit;
                a.title = v.title;
                a.body = v.reason;
                a.evidence = v.evidence;
                logAlert(a);
                {
                    std::lock_guard<std::mutex> g(g_lock);
                    g_pending.push_back(std::move(a));
                }
                PostMessageW(g_wnd, WM_ALERT, 0, 0);
            });
    });
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    g_stop = true;
    t.join();
    files.join();
    starts.join();
    rWatch.join();
    if (one) CloseHandle(one);
    return 0;
}
