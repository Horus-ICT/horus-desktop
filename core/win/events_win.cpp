// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "events_win.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winevt.h>

#include <string>

#pragma comment(lib, "wevtapi.lib")

namespace horus::win {

static std::string utf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

/** Calls [each] with the XML of every matching event, newest first, up to [max]. Returns false when the log cannot be opened. */
template <class F>
static bool query(const wchar_t* log, const std::wstring& ids, int days, int max, F each) {
    const std::wstring xpath = L"*[System[(" + ids + L") and TimeCreated[timediff(@SystemTime) <= " + std::to_wstring(static_cast<long long>(days) * 86400000LL) + L"]]]";
    EVT_HANDLE q = EvtQuery(nullptr, log, xpath.c_str(), EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!q) return false;
    int n = 0;
    EVT_HANDLE batch[32];
    DWORD got = 0;
    while (n < max && EvtNext(q, 32, batch, 5000, 0, &got)) {
        for (DWORD i = 0; i < got; ++i) {
            if (n < max) {
                DWORD used = 0, props = 0;
                EvtRender(nullptr, batch[i], EvtRenderEventXml, 0, nullptr, &used, &props);
                std::wstring buf(used / sizeof(wchar_t) + 1, L'\0');
                if (EvtRender(nullptr, batch[i], EvtRenderEventXml, static_cast<DWORD>(buf.size() * sizeof(wchar_t)), buf.data(), &used, &props)) {
                    buf.resize(wcsnlen(buf.c_str(), buf.size()));
                    each(utf8(buf));
                    ++n;
                }
            }
            EvtClose(batch[i]);
        }
    }
    EvtClose(q);
    return true;
}

static std::wstring ids(std::initializer_list<int> list) {
    std::wstring s;
    for (int i : list) s += (s.empty() ? L"" : L" or ") + std::wstring(L"EventID=") + std::to_wstring(i);
    return s;
}

horus::events::Logs eventLogs(int days) {
    using horus::events::fromXml;
    horus::events::Logs l;
    l.days = days;
    l.securityReadable = query(L"Security", ids({1102}), days, 20, [&](const std::string& x) { l.cleared.push_back(fromXml(x, "Security")); });
    query(L"Security", ids({4625}), days, 5000, [&](const std::string& x) {
        ++l.failedLogons;
        if (l.failedSample.size() < 50) l.failedSample.push_back(fromXml(x, "Security"));
    });
    query(L"Security", ids({4720, 4732}), days, 100, [&](const std::string& x) { l.accounts.push_back(fromXml(x, "Security")); });
    query(L"System", ids({104}), days, 20, [&](const std::string& x) { l.cleared.push_back(fromXml(x, "System")); });
    query(L"System", ids({7045}), days, 100, [&](const std::string& x) { l.newServices.push_back(fromXml(x, "System")); });
    query(L"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", ids({21, 25}), days, 50,
          [&](const std::string& x) { l.rdp.push_back(fromXml(x, "RDP")); });
    for (const wchar_t* log : {L"Microsoft-Windows-PowerShell/Operational", L"PowerShellCore/Operational"})
        query(log, ids({4104}), days, 3000, [&](const std::string& x) { l.scriptBlocks.push_back(fromXml(x, "PowerShell")); });
    return l;
}

}  // namespace horus::win
