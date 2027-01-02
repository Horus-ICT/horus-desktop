// The main screen: verdict, score and findings from the newest report; scans run horus-scan.exe (read only) and, for a full
// scan, ask Windows to start it as administrator. The screens themselves never run elevated; their one network call is the
// online link check, made only while the person has turned it on (header requests to the link, its domain to rdap.org).
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "pch.h"
#include "MainWindow.xaml.h"
#include "horus/update.h"
#include "horus/dataleak.h"
#include "../core/win/intel_win.h"
#include "../core/win/net_win.h"
#include "../core/win/image_win.h"
#include "../core/win/netguard_win.h"
#include "horus/edr.h"
#include "../core/win/edr_win.h"
#if __has_include("MainWindow.g.cpp")
#include "MainWindow.g.cpp"
#endif

#include <shlobj.h>
#include <commdlg.h>
#include <tlhelp32.h>
#include <ctime>
#include <nlohmann/json.hpp>

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Media;
using namespace Microsoft::UI::Xaml::Automation;
namespace fs = std::filesystem;
using horus::ui::T;

namespace
{
    std::wstring wide(const std::string& s)
    {
        if (s.empty()) return {};
        const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
        std::wstring w(n, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
        return w;
    }

    fs::path appDir()
    {
        wchar_t* p = nullptr;
        fs::path d;
        if (SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &p) == S_OK) d = fs::path(p) / L"HorusShield";
        CoTaskMemFree(p);
        return d;
    }

    std::string slurp(const fs::path& p)
    {
        std::ifstream f(p, std::ios::binary);
        std::ostringstream s;
        s << f.rdbuf();
        return s.str();
    }

    /** "2026-12-18T00:31:50Z" as local time "2026-12-18 02:31". */
    std::wstring localTime(const std::wstring& iso)
    {
        SYSTEMTIME u{}, l{};
        if (iso.size() < 19 || swscanf_s(iso.c_str(), L"%hu-%hu-%huT%hu:%hu:%hu", &u.wYear, &u.wMonth, &u.wDay, &u.wHour, &u.wMinute, &u.wSecond) != 6) return iso;
        if (!SystemTimeToTzSpecificLocalTime(nullptr, &u, &l)) return iso;
        wchar_t b[32];
        swprintf_s(b, L"%04u-%02u-%02u %02u:%02u", l.wYear, l.wMonth, l.wDay, l.wHour, l.wMinute);
        return b;
    }

    /** A text from the report: {"eg","ar","en"}, or a plain string in reports saved before the three languages (shown as it is). */
    HorusShield::implementation::Text3 text3(const nlohmann::json& v)
    {
        if (v.is_string()) { const auto w = wide(v.get<std::string>()); return { w, w, w }; }
        if (!v.is_object()) return {};
        return { wide(v.value("eg", std::string())), wide(v.value("ar", std::string())), wide(v.value("en", std::string())) };
    }

    SolidColorBrush brush(uint8_t r, uint8_t g, uint8_t b) { return SolidColorBrush(Windows::UI::Color{ 255, r, g, b }); }
    SolidColorBrush resBrush(wchar_t const* key)
    {
        return Application::Current().Resources().Lookup(box_value(key)).as<SolidColorBrush>();
    }
    void setBrushColor(wchar_t const* key, uint8_t r, uint8_t g, uint8_t b)
    {
        auto res = Application::Current().Resources();
        if (res.HasKey(box_value(key)))
        {
            if (auto br = res.Lookup(box_value(key)).try_as<SolidColorBrush>())
                br.Color(Windows::UI::Color{ 255, r, g, b });
        }
    }
    /** Wraps an LTR URL or Windows path in Unicode LRI/PDI so RTL Arabic text never scrambles slashes or colons. */
    std::wstring bidiLtr(std::wstring const& s) { return L"\u2066" + s + L"\u2069"; }
    /** Sets explicit Primary CTA (Electrum Gold on dark, Royal Navy on light) hover/pressed brushes on a Button's own ResourceDictionary (WinUI 3 safe). */
    void setGoldHover(Button const& b, bool primary, bool light = false)
    {
        auto r = b.Resources();
        if (primary)
        {
            if (light)
            {
                r.Insert(box_value(L"ButtonBackgroundPointerOver"), brush(0x1E, 0x32, 0x57));
                r.Insert(box_value(L"ButtonBackgroundPressed"), brush(0x0C, 0x16, 0x28));
                r.Insert(box_value(L"ButtonForegroundPointerOver"), brush(0xFF, 0xFF, 0xFF));
                r.Insert(box_value(L"ButtonForegroundPressed"), brush(0xFF, 0xFF, 0xFF));
                r.Insert(box_value(L"ButtonBorderBrushPointerOver"), brush(0x1E, 0x32, 0x57));
                r.Insert(box_value(L"ButtonBorderBrushPressed"), brush(0x0C, 0x16, 0x28));
            }
            else
            {
                r.Insert(box_value(L"ButtonBackgroundPointerOver"), brush(0xF0, 0xD2, 0x89));
                r.Insert(box_value(L"ButtonBackgroundPressed"), brush(0xC9, 0x9D, 0x3B));
                r.Insert(box_value(L"ButtonForegroundPointerOver"), brush(0x16, 0x11, 0x05));
                r.Insert(box_value(L"ButtonForegroundPressed"), brush(0x16, 0x11, 0x05));
                r.Insert(box_value(L"ButtonBorderBrushPointerOver"), brush(0xF0, 0xD2, 0x89));
                r.Insert(box_value(L"ButtonBorderBrushPressed"), brush(0xC9, 0x9D, 0x3B));
            }
        }
        else
        {
            r.Remove(box_value(L"ButtonBackgroundPointerOver"));
            r.Remove(box_value(L"ButtonBackgroundPressed"));
            r.Remove(box_value(L"ButtonForegroundPointerOver"));
            r.Remove(box_value(L"ButtonForegroundPressed"));
            r.Remove(box_value(L"ButtonBorderBrushPointerOver"));
            r.Remove(box_value(L"ButtonBorderBrushPressed"));
        }
    }

    /** The newest report horus-scan.exe saved (it keeps the newest 12). */
    HorusShield::implementation::Report loadNewest()
    {
        HorusShield::implementation::Report r;
        std::error_code ec;
        std::vector<fs::path> files;
        for (const auto& e : fs::directory_iterator(appDir() / L"reports", ec))
            if (e.path().extension() == L".json") files.push_back(e.path());
        std::sort(files.begin(), files.end());
        if (files.empty()) return r;
        try
        {
            const auto j = nlohmann::json::parse(slurp(files.back()));
            r.status = wide(j["verdict"].value("status", std::string()));
            r.scannedAt = wide(j.value("scannedAt", std::string()));
            r.score = j["score"].value("value", -1);
            if (j["score"].contains("previous") && j["score"]["previous"].is_number()) r.previous = j["score"]["previous"].get<int>();
            for (const auto& a : j["allowed"]) r.allowed.push_back(text3(a));
            for (const auto& f : j["findings"])
            {
                HorusShield::implementation::Finding x;
                x.key = wide(f.value("key", std::string()));
                x.sev = wide(f.value("sev", std::string()));
                x.ioc = f.value("ioc", false);
                x.title = text3(f["title"]);
                x.why = text3(f["why"]);
                x.todo = text3(f["todo"]);
                for (const auto& e : f["evidence"]) x.evidence.push_back(wide(e.get<std::string>()));
                r.findings.push_back(std::move(x));
            }
            r.loaded = true;
        }
        catch (...) {}
        return r;
    }
}

namespace winrt::HorusShield::implementation
{
    MainWindow::MainWindow()
    {
        InitializeComponent();
        Title(L"Horus Shield");
        {
            wchar_t exe[MAX_PATH] = {};
            GetModuleFileNameW(nullptr, exe, MAX_PATH);
            const auto ico = fs::path(exe).parent_path() / L"HorusShield.ico";
            if (fs::exists(ico)) AppWindow().SetIcon(ico.wstring());
        }
        // as large as 1120 x 820 but never larger than the screen's work area (1366 x 768 laptops are common)
        {
            auto area = Microsoft::UI::Windowing::DisplayArea::GetFromWindowId(AppWindow().Id(), Microsoft::UI::Windowing::DisplayAreaFallback::Primary);
            const auto wa = area.WorkArea();
            const int w = (std::min)(1120, static_cast<int>(wa.Width * 0.92)), h = (std::min)(820, static_cast<int>(wa.Height * 0.92));
            AppWindow().MoveAndResize({ wa.X + (wa.Width - w) / 2, wa.Y + (wa.Height - h) / 2, w, h });
            if (Microsoft::UI::Windowing::AppWindowTitleBar::IsCustomizationSupported())
            {
                auto tb = AppWindow().TitleBar();
                const Windows::UI::Color bg{ 255, 0x09, 0x11, 0x22 };
                const Windows::UI::Color fg{ 255, 0xE6, 0xC1, 0x6C };
                const Windows::UI::Color fgDim{ 255, 0x8F, 0x9C, 0xB5 };
                const Windows::UI::Color hov{ 255, 0x18, 0x27, 0x44 };
                tb.BackgroundColor(bg);
                tb.InactiveBackgroundColor(bg);
                tb.ForegroundColor(fg);
                tb.InactiveForegroundColor(fgDim);
                tb.ButtonBackgroundColor(bg);
                tb.ButtonInactiveBackgroundColor(bg);
                tb.ButtonForegroundColor(fg);
                tb.ButtonInactiveForegroundColor(fgDim);
                tb.ButtonHoverBackgroundColor(hov);
                tb.ButtonHoverForegroundColor(Windows::UI::Color{ 255, 0xF1, 0xF4, 0xF9 });
                tb.ButtonPressedBackgroundColor(Windows::UI::Color{ 255, 0x24, 0x34, 0x54 });
                tb.ButtonPressedForegroundColor(fg);
            }
        }
        for (auto const& b : { ScanButton(), LinkCheckButton(), MsgCheckButton(), HelpEvidence() }) setGoldHover(b, true);

        // the saved language, else Egyptian Arabic on an Arabic Windows and English otherwise (as the Android app)
        m_lang = (PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_ARABIC) ? horus::ui::EG : horus::ui::EN;
        try
        {
            const auto j = nlohmann::json::parse(slurp(appDir() / L"ui.json"));
            const std::string l = j.value("lang", std::string());
            m_lang = l == "ar" ? horus::ui::AR : l == "en" ? horus::ui::EN : l == "eg" ? horus::ui::EG : m_lang;
            m_online = j.value("online", false) == true;
            m_kids = j.value("kids", false) == true;
            m_light = j.value("theme", std::string()) == "light";
        }
        catch (...) {}
        LoadLockdown(true);
        m_report = loadNewest();
        LangBox().SelectedIndex(static_cast<int>(m_lang));
        LinkOnline().IsOn(m_online);
        KidsSwitch().IsOn(m_kids);
        if (Packaged())
        {
            // Store package: the guard starts with Windows through the package's StartupTask, which the person controls
            // here and in Windows Settings > Apps > Startup
            GuardInit();   // asynchronous: never block the UI thread on a WinRT call
        }
        else
        {
            // the guard is on when its start-with-Windows value is there (the switch writes and removes it)
            HKEY k = nullptr;
            if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS)
            {
                GuardSwitch().IsOn(RegQueryValueExW(k, L"Horus Shield guard", nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS);
                RegCloseKey(k);
            }
        }
        try { m_baitPath = wide(nlohmann::json::parse(slurp(appDir() / L"bait.json")).value("path", std::string())); } catch (...) {}
        LoadTrustedDevices();
        m_ready = true;
        ApplyTheme();
        ApplyLanguage();
        // Handle Windows Explorer right-click "Scan with Horus Shield" (--scan-file "<path>")
        {
            int wargc = 0;
            LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
            if (wargv)
            {
                for (int i = 1; i + 1 < wargc; ++i)
                {
                    if (std::wcscmp(wargv[i], L"--scan-file") == 0)
                    {
                        std::wstring target = wargv[i + 1];
                        if (!target.empty())
                        {
                            ShowPage(5);
                            ScanFilePath(target);
                        }
                        break;
                    }
                }
                LocalFree(wargv);
            }
        }
    }

    void MainWindow::ApplyTheme()
    {
        Root().RequestedTheme(m_light ? ElementTheme::Light : ElementTheme::Dark);
        if (m_light)
        {
            // Warm Papyrus Light Royal Pigments (matches Horus Mobile Light Mode)
            setBrushColor(L"HorusBgBrush", 0xF5, 0xF1, 0xE6);
            setBrushColor(L"HorusSidebarBrush", 0xEA, 0xE3, 0xD2);
            setBrushColor(L"HorusSurfaceBrush", 0xFF, 0xFD, 0xF7);
            setBrushColor(L"HorusElevatedBrush", 0xED, 0xE6, 0xD4);
            setBrushColor(L"HorusBorderBrush", 0xE3, 0xDA, 0xC5);
            setBrushColor(L"HorusGoldBrush", 0x9A, 0x6F, 0x12);
            setBrushColor(L"HorusOnGoldBrush", 0xFF, 0xFF, 0xFF);
            setBrushColor(L"HorusFaienceBrush", 0x16, 0x7B, 0x71);
            setBrushColor(L"HorusCarnelianBrush", 0xB8, 0x38, 0x2C);
            setBrushColor(L"HorusDangerBgBrush", 0xFC, 0xEC, 0xEA);
            setBrushColor(L"HorusTextBrush", 0x12, 0x1B, 0x2E);
            setBrushColor(L"HorusText2Brush", 0x3D, 0x4A, 0x63);
            setBrushColor(L"HorusMutedBrush", 0x64, 0x72, 0x8A);
            setBrushColor(L"ToggleSwitchFillOn", 0x16, 0x7B, 0x71);
            setBrushColor(L"ToggleSwitchFillOnPointerOver", 0x1E, 0x92, 0x86);
            setBrushColor(L"ToggleSwitchFillOnPressed", 0x11, 0x62, 0x5A);
            setBrushColor(L"ButtonBackgroundPointerOver", 0xE4, 0xDB, 0xC5);
            setBrushColor(L"ButtonBackgroundPressed", 0xD8, 0xCD, 0xB4);
            setBrushColor(L"ButtonForegroundPointerOver", 0x12, 0x1B, 0x2E);
            setBrushColor(L"ButtonForegroundPressed", 0x12, 0x1B, 0x2E);
            setBrushColor(L"ButtonBorderBrushPointerOver", 0x9A, 0x6F, 0x12);
            setBrushColor(L"ButtonBorderBrushPressed", 0x7E, 0x59, 0x0D);
        }
        else
        {
            // Lapis Obsidian Dark Royal Pigments
            setBrushColor(L"HorusBgBrush", 0x09, 0x11, 0x22);
            setBrushColor(L"HorusSidebarBrush", 0x06, 0x0C, 0x1A);
            setBrushColor(L"HorusSurfaceBrush", 0x11, 0x1D, 0x35);
            setBrushColor(L"HorusElevatedBrush", 0x18, 0x27, 0x44);
            setBrushColor(L"HorusBorderBrush", 0x24, 0x34, 0x54);
            setBrushColor(L"HorusGoldBrush", 0xE6, 0xC1, 0x6C);
            setBrushColor(L"HorusOnGoldBrush", 0x16, 0x11, 0x05);
            setBrushColor(L"HorusFaienceBrush", 0x2E, 0xA8, 0x9C);
            setBrushColor(L"HorusCarnelianBrush", 0xE5, 0x6B, 0x5E);
            setBrushColor(L"HorusDangerBgBrush", 0x2A, 0x1A, 0x22);
            setBrushColor(L"HorusTextBrush", 0xF1, 0xF4, 0xF9);
            setBrushColor(L"HorusText2Brush", 0xC7, 0xD0, 0xDF);
            setBrushColor(L"HorusMutedBrush", 0x8F, 0x9C, 0xB5);
            setBrushColor(L"ToggleSwitchFillOn", 0x2E, 0xA8, 0x9C);
            setBrushColor(L"ToggleSwitchFillOnPointerOver", 0x3B, 0xB9, 0xAC);
            setBrushColor(L"ToggleSwitchFillOnPressed", 0x24, 0x8B, 0x81);
            setBrushColor(L"ButtonBackgroundPointerOver", 0x21, 0x33, 0x58);
            setBrushColor(L"ButtonBackgroundPressed", 0x16, 0x24, 0x40);
            setBrushColor(L"ButtonForegroundPointerOver", 0xF1, 0xF4, 0xF9);
            setBrushColor(L"ButtonForegroundPressed", 0xF1, 0xF4, 0xF9);
            setBrushColor(L"ButtonBorderBrushPointerOver", 0xE6, 0xC1, 0x6C);
            setBrushColor(L"ButtonBorderBrushPressed", 0xC9, 0x9D, 0x3B);
        }
        if (Microsoft::UI::Windowing::AppWindowTitleBar::IsCustomizationSupported())
        {
            auto tb = AppWindow().TitleBar();
            const Windows::UI::Color bg = m_light ? Windows::UI::Color{ 255, 0xF5, 0xF1, 0xE6 } : Windows::UI::Color{ 255, 0x09, 0x11, 0x22 };
            const Windows::UI::Color fg = m_light ? Windows::UI::Color{ 255, 0x9A, 0x6F, 0x12 } : Windows::UI::Color{ 255, 0xE6, 0xC1, 0x6C };
            const Windows::UI::Color fgDim = m_light ? Windows::UI::Color{ 255, 0x64, 0x72, 0x8A } : Windows::UI::Color{ 255, 0x8F, 0x9C, 0xB5 };
            const Windows::UI::Color hov = m_light ? Windows::UI::Color{ 255, 0xE4, 0xDB, 0xC5 } : Windows::UI::Color{ 255, 0x18, 0x27, 0x44 };
            const Windows::UI::Color hovFg = m_light ? Windows::UI::Color{ 255, 0x12, 0x1B, 0x2E } : Windows::UI::Color{ 255, 0xF1, 0xF4, 0xF9 };
            tb.BackgroundColor(bg);
            tb.InactiveBackgroundColor(bg);
            tb.ForegroundColor(fg);
            tb.InactiveForegroundColor(fgDim);
            tb.ButtonBackgroundColor(bg);
            tb.ButtonInactiveBackgroundColor(bg);
            tb.ButtonForegroundColor(fg);
            tb.ButtonInactiveForegroundColor(fgDim);
            tb.ButtonHoverBackgroundColor(hov);
            tb.ButtonHoverForegroundColor(hovFg);
            tb.ButtonPressedBackgroundColor(m_light ? Windows::UI::Color{ 255, 0xD8, 0xCD, 0xB4 } : Windows::UI::Color{ 255, 0x24, 0x34, 0x54 });
            tb.ButtonPressedForegroundColor(fg);
        }
        for (auto const& b : { ScanButton(), NetScanButton(), LinkCheckButton(), MsgCheckButton(), HelpEvidence(), QuickAvBtn(), PostureScanBtn(), VaultSnapBtn(), AdBlockOnBtn(), DataLeakScanBtn() }) setGoldHover(b, true, m_light);
    }

    void MainWindow::OnThemeToggle(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (!m_ready) return;
        m_light = !m_light;
        SaveLanguage();
        ApplyTheme();
        ApplyLanguage();
    }

    void MainWindow::OnLang(Windows::Foundation::IInspectable const&, SelectionChangedEventArgs const&)
    {
        if (!m_ready) return;
        const int i = LangBox().SelectedIndex();
        if (i < 0 || i > 2) return;
        m_lang = static_cast<horus::ui::Lang>(i);
        SaveLanguage();
        ApplyLanguage();
    }

    void MainWindow::SaveLanguage()
    {
        std::error_code ec;
        fs::create_directories(appDir(), ec);
        std::ofstream o(appDir() / L"ui.json", std::ios::binary | std::ios::trunc);
        o << "{\"lang\":\"" << (m_lang == horus::ui::AR ? "ar" : m_lang == horus::ui::EN ? "en" : "eg") << "\",\"online\":" << (m_online ? "true" : "false")
          << ",\"kids\":" << (m_kids ? "true" : "false") << ",\"theme\":\"" << (m_light ? "light" : "dark") << "\"}";
    }

    void MainWindow::OnTabPc(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { ShowPage(0); }
    void MainWindow::OnTabShield(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { ShowPage(5); LoadLockdown(true); RenderGuardLog(); RenderFileScan(); RenderAvScan(); RenderQuarantine(); RenderPosture(); RenderBehavior(); }
    void MainWindow::OnTabNet(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { ShowPage(4); RenderNetShield(); RenderHomeNet(); RenderLiveNet(); }
    void MainWindow::OnTabMsg(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { ShowPage(1); }
    void MainWindow::OnTabLink(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { ShowPage(2); }
    void MainWindow::OnTabHelp(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { ShowPage(3); }

    void MainWindow::LoadTrustedDevices()
    {
        m_trustedMacs.clear();
        try
        {
            const auto j = nlohmann::json::parse(slurp(appDir() / L"trusted_devices.json"));
            if (j.is_array()) for (const auto& s : j) if (s.is_string()) m_trustedMacs.insert(s.get<std::string>());
        }
        catch (...) {}
    }

    void MainWindow::SaveTrustedDevices()
    {
        std::error_code ec;
        fs::create_directories(appDir(), ec);
        nlohmann::json j = nlohmann::json::array();
        for (const auto& m : m_trustedMacs) j.push_back(m);
        std::ofstream o(appDir() / L"trusted_devices.json", std::ios::binary | std::ios::trunc);
        o << j.dump();
    }

    void MainWindow::OnOpenRouter(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_routerIp.empty()) return;
        const std::wstring url = L"http://" + m_routerIp + L"/";
        ShellExecuteW(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }

    void MainWindow::OnNetScan(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_netBusy) return;
        m_netBusy = true;
        NetBusy().IsActive(true);
        NetScanButton().IsEnabled(false);
        NetStatus().Text(T(m_lang, horus::ui::S_NetScanning));
        auto self = get_strong();
        RunScanner(L"--home-scan", [self](int) {
            self->m_netBusy = false;
            self->NetBusy().IsActive(false);
            self->NetScanButton().IsEnabled(true);
            self->NetStatus().Text(L"");
            self->RenderNetShield();
            self->RenderHomeNet();
        });
    }

    void MainWindow::RenderHomeNet()
    {
        using namespace horus::ui;
        auto devList = NetDevicesList();
        devList.Children().Clear();
        auto rBody = RouterBody();
        rBody.Children().Clear();
        m_routerIp.clear();

        nlohmann::json j;
        bool loaded = false;
        try
        {
            const auto raw = slurp(appDir() / L"home.json");
            if (!raw.empty()) { j = nlohmann::json::parse(raw); loaded = j.is_object(); }
        }
        catch (...) {}

        if (!loaded)
        {
            RouterCard().Visibility(Visibility::Collapsed);
            OpenRouterButton().IsEnabled(false);
            TextBlock empty;
            empty.Text(T(m_lang, S_NetEmpty));
            empty.Foreground(resBrush(L"HorusMutedBrush"));
            devList.Children().Append(empty);
            return;
        }

        // 1. Router Security Card + Auto-Detected Egyptian Router Hardening Guide
        if (j.contains("router") && j["router"].is_object())
        {
            const auto& rt = j["router"];
            const std::string ip = rt.value("ip", std::string());
            const std::string mac = rt.value("mac", std::string());
            const std::string vend = rt.value("vendor", std::string());
            const std::string wifi = rt.value("wifiName", std::string());
            const std::string auth = rt.value("wifiAuth", std::string());
            m_routerIp = wide(ip);
            OpenRouterButton().IsEnabled(!m_routerIp.empty());
            RouterCard().Visibility(Visibility::Visible);
            rBody.FlowDirection(m_lang == EN ? FlowDirection::LeftToRight : FlowDirection::RightToLeft);

            // Auto-detected Egyptian router hardening & MAC-blocking guide (WE ZTE / Huawei / TP-Link / Generic)
            const auto guide = horus::netguard::routerGuideForVendor(vend, ip);
            auto pickText = [this](const horus::Text& t) {
                return wide(m_lang == AR ? t.ar : m_lang == EN ? t.en : t.eg);
            };
            RouterGuideBox().Header(box_value(pickText(guide.modelLabel)));
            RouterGuideSteps().Text(pickText(guide.steps));

            TextBlock hdr;
            hdr.Text(T(m_lang, S_NetRouterTitle));
            hdr.FontSize(16);
            hdr.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            hdr.Foreground(resBrush(L"HorusGoldBrush"));
            rBody.Children().Append(hdr);

            if (!ip.empty())
            {
                TextBlock meta;
                std::wstring line = bidiLtr(wide(ip));
                if (!mac.empty()) line += L"  •  " + bidiLtr(wide(mac));
                if (!vend.empty()) line += L"  •  " + wide(vend);
                meta.Text(line);
                meta.FontSize(13);
                meta.Foreground(resBrush(L"HorusTextBrush"));
                meta.IsTextSelectionEnabled(true);
                rBody.Children().Append(meta);
            }
            if (!wifi.empty())
            {
                TextBlock wf;
                wf.Text(std::wstring(T(m_lang, S_NetWifi)) + wide(wifi) + (auth.empty() ? L"" : L" (" + wide(auth) + L")"));
                wf.FontSize(13);
                wf.Foreground(resBrush(L"HorusText2Brush"));
                rBody.Children().Append(wf);
            }
            if (rt.contains("dns") && rt["dns"].is_array() && !rt["dns"].empty())
            {
                std::wstring dnsStr;
                for (const auto& d : rt["dns"]) if (d.is_string()) dnsStr += (dnsStr.empty() ? L"" : L", ") + wide(d.get<std::string>());
                TextBlock dt;
                dt.Text(std::wstring(T(m_lang, S_NetDns)) + bidiLtr(dnsStr));
                dt.FontSize(12);
                dt.Foreground(resBrush(L"HorusMutedBrush"));
                dt.IsTextSelectionEnabled(true);
                rBody.Children().Append(dt);
            }
            if (rt.contains("openPorts") && rt["openPorts"].is_array() && !rt["openPorts"].empty())
            {
                std::wstring ps;
                bool risky = false;
                for (const auto& p : rt["openPorts"])
                {
                    const int pn = p.get<int>();
                    if (pn == 23 || pn == 7547 || pn == 22) risky = true;
                    ps += (ps.empty() ? L"" : L", ") + std::to_wstring(pn);
                }
                TextBlock pt;
                pt.Text(std::wstring(T(m_lang, S_NetPorts)) + ps);
                pt.FontSize(13);
                pt.Foreground(risky ? resBrush(L"HorusCarnelianBrush") : resBrush(L"HorusText2Brush"));
                rBody.Children().Append(pt);
            }
            else
            {
                TextBlock ok;
                ok.Text(T(m_lang, S_NetNoPorts));
                ok.FontSize(12);
                ok.Foreground(resBrush(L"HorusFaienceBrush"));
                rBody.Children().Append(ok);
            }
            if (j.contains("findings") && j["findings"].is_array())
            {
                for (const auto& f : j["findings"])
                {
                    const auto title = text3(f["title"]);
                    const auto todo = text3(f["todo"]);
                    TextBlock ft;
                    ft.Text(L"⚠ " + title[m_lang] + L" — " + todo[m_lang]);
                    ft.FontSize(13);
                    ft.TextWrapping(TextWrapping::Wrap);
                    ft.Foreground(resBrush(L"HorusCarnelianBrush"));
                    rBody.Children().Append(ft);
                }
            }
        }

        // 2. Connected Home Wi-Fi Devices Radar (Zero-Panic Classifier)
        if (j.contains("devices") && j["devices"].is_array())
        {
            const auto& devs = j["devices"];
            NetDevicesTitle().Text(std::wstring(T(m_lang, S_NetDevicesTitle)) + L" (" + std::to_wstring(devs.size()) + L")");
            for (const auto& d : devs)
            {
                const std::string ip = d.value("ip", std::string());
                const std::string mac = d.value("mac", std::string());
                const std::string vend = d.value("vendor", std::string());
                const bool isGw = d.value("gateway", false);
                const bool isCam = d.value("camera", false);
                const auto cls = horus::netguard::classifyDevice({ip, mac, isGw}, isCam ? "Hikvision" : vend, m_trustedMacs);
                const bool trusted = (cls == horus::netguard::DeviceClass::Gateway || cls == horus::netguard::DeviceClass::Trusted);
                const bool randomPhone = (cls == horus::netguard::DeviceClass::RandomMacPhone);

                auto accent = isGw ? resBrush(L"HorusGoldBrush")
                            : (cls == horus::netguard::DeviceClass::CameraIoT) ? brush(0xE5, 0xA9, 0x3B)
                            : trusted ? resBrush(L"HorusFaienceBrush")
                            : randomPhone ? brush(0x4E, 0xA8, 0xDE)
                            : resBrush(L"HorusCarnelianBrush");

                Border card;
                card.Background(resBrush(L"HorusSurfaceBrush"));
                card.BorderBrush(accent);
                card.BorderThickness(ThicknessHelper::FromLengths(4, 0, 0, 0));
                card.CornerRadius(CornerRadiusHelper::FromUniformRadius(12));
                card.Padding(ThicknessHelper::FromLengths(14, 10, 14, 10));

                Grid row;
                row.FlowDirection(m_lang == EN ? FlowDirection::LeftToRight : FlowDirection::RightToLeft);
                ColumnDefinition c0, c1;
                c0.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
                c1.Width(GridLengthHelper::Auto());
                row.ColumnDefinitions().Append(c0);
                row.ColumnDefinitions().Append(c1);

                StackPanel info;
                info.Spacing(3);
                TextBlock badge;
                badge.Text(T(m_lang, isGw ? S_NetRouterBadge
                                   : (cls == horus::netguard::DeviceClass::CameraIoT) ? S_NetCameraBadge
                                   : trusted ? S_NetTrustedBadge
                                   : randomPhone ? S_NetRandomMacBadge
                                   : S_NetUnknownBadge));
                badge.FontSize(11);
                badge.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
                badge.Foreground(accent);
                TextBlock main;
                main.Text(bidiLtr(wide(ip)) + L"   •   " + bidiLtr(wide(mac)));
                main.FontSize(14);
                main.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
                main.Foreground(resBrush(L"HorusTextBrush"));
                main.IsTextSelectionEnabled(true);
                info.Children().Append(badge);
                info.Children().Append(main);
                if (randomPhone)
                {
                    TextBlock hint;
                    hint.Text(T(m_lang, S_NetRandomMacHint));
                    hint.FontSize(12);
                    hint.TextWrapping(TextWrapping::Wrap);
                    hint.Foreground(resBrush(L"HorusMutedBrush"));
                    info.Children().Append(hint);
                }
                else if (!vend.empty())
                {
                    TextBlock vt;
                    vt.Text(wide(vend));
                    vt.FontSize(12);
                    vt.Foreground(resBrush(L"HorusMutedBrush"));
                    info.Children().Append(vt);
                }
                Grid::SetColumn(info, 0);
                row.Children().Append(info);

                if (!isGw && !mac.empty())
                {
                    Button tb;
                    tb.Content(box_value(T(m_lang, trusted ? S_NetUntrustBtn : S_NetTrustBtn)));
                    tb.Style(Application::Current().Resources().Lookup(box_value(L"SecondaryLapisButtonStyle")).as<Style>());
                    tb.Padding(ThicknessHelper::FromLengths(12, 6, 12, 6));
                    tb.FontSize(12);
                    tb.VerticalAlignment(VerticalAlignment::Center);
                    auto self = get_strong();
                    tb.Click([self, mac, trusted](IInspectable const&, RoutedEventArgs const&) {
                        if (trusted) self->m_trustedMacs.erase(mac);
                        else self->m_trustedMacs.insert(mac);
                        self->SaveTrustedDevices();
                        self->RenderHomeNet();
                    });
                    Grid::SetColumn(tb, 1);
                    row.Children().Append(tb);
                }
                card.Child(row);
                devList.Children().Append(card);
            }
        }
    }

    void MainWindow::RenderNetShield()
    {
        using namespace horus::ui;
        auto list = NetShieldList();
        list.Children().Clear();

        // Refresh PC Stealth Mode state
        m_stealthOn = horus::win::netguard::isStealthModeEnabled();
        StealthModeButton().Content(box_value(T(m_lang, m_stealthOn ? S_StealthOffBtn : S_StealthOnBtn)));
        StealthModeStatus().Text(T(m_lang, m_stealthOn ? S_StealthActive : S_StealthInactive));
        StealthModeStatus().Foreground(m_stealthOn ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusMutedBrush"));

        // 1. Collect live ARP table, Wi-Fi attributes & nearby BSSIDs, and DHCP/DNS
        const auto arp = horus::win::netguard::collectArpTable();
        std::string gwMac;
        for (const auto& e : arp) { if (e.gateway) { gwMac = e.mac; break; } }
        const auto wifi = horus::win::netguard::collectWifiCurrent(gwMac);
        const auto dhcpDns = horus::win::netguard::collectDhcpDns();

        std::vector<horus::Finding> allFindings;
        // Algorithm 1: ARP Spoofing / MITM
        auto arpF = horus::netguard::checkArpMitm(arp, wifi.ssid, GetTickCount64() / 1000, m_arpState, wifi.bssid);
        allFindings.insert(allFindings.end(), arpF.begin(), arpF.end());

        // Algorithm 2: Mesh-Aware Evil Twin & Encryption Downgrade (pinned per SSID in wifi_pins.json)
        bool dualBandRoam = false;
        if (!wifi.ssid.empty() && !wifi.bssid.empty())
        {
            const auto pinPath = appDir() / L"wifi_pins.json";
            nlohmann::json pins = nlohmann::json::object();
            try
            {
                const auto raw = slurp(pinPath);
                if (!raw.empty()) { auto p = nlohmann::json::parse(raw); if (p.is_object()) pins = std::move(p); }
            }
            catch (...) {}

            if (pins.contains(wifi.ssid) && pins[wifi.ssid].is_object())
            {
                const auto& p = pins[wifi.ssid];
                horus::netguard::WifiPin base{
                    wifi.ssid,
                    p.value("bssid", std::string()),
                    p.value("gwMac", std::string()),
                    p.value("auth", std::string())
                };
                const auto twin = horus::netguard::checkEvilTwin(base, wifi);
                dualBandRoam = twin.dualBandRoam;
                allFindings.insert(allFindings.end(), twin.findings.begin(), twin.findings.end());
            }
            else
            {
                pins[wifi.ssid] = {{"bssid", wifi.bssid}, {"gwMac", wifi.gatewayMac}, {"auth", wifi.auth}};
                std::error_code ec;
                std::filesystem::create_directories(appDir(), ec);
                std::ofstream(pinPath, std::ios::binary) << pins.dump(2);
            }
        }

        // Algorithm 3: Rogue DHCP & DNS Hijack
        auto dhcpF = horus::netguard::checkDhcpAndDns(dhcpDns);
        allFindings.insert(allFindings.end(), dhcpF.begin(), dhcpF.end());

        if (allFindings.empty())
        {
            TextBlock ok;
            ok.Text(L"✓ " + std::wstring(T(m_lang, S_NetShieldClean)));
            ok.FontSize(13);
            ok.TextWrapping(TextWrapping::Wrap);
            ok.Foreground(resBrush(L"HorusFaienceBrush"));
            list.Children().Append(ok);
            if (dualBandRoam)
            {
                TextBlock rm;
                rm.Text(L"ℹ " + std::wstring(T(m_lang, S_NetShieldRoam)));
                rm.FontSize(12);
                rm.TextWrapping(TextWrapping::Wrap);
                rm.Foreground(resBrush(L"HorusMutedBrush"));
                list.Children().Append(rm);
            }
            return;
        }

        auto pickText = [this](const horus::Text& t) {
            return wide(m_lang == AR ? t.ar : m_lang == EN ? t.en : t.eg);
        };
        for (const auto& f : allFindings)
        {
            const bool crit = (f.sev == horus::Sev::Crit || f.sev == horus::Sev::High);
            Border card;
            card.Background(resBrush(L"HorusSurfaceBrush"));
            card.BorderBrush(crit ? resBrush(L"HorusCarnelianBrush") : resBrush(L"HorusGoldBrush"));
            card.BorderThickness(ThicknessHelper::FromLengths(4, 0, 0, 0));
            card.CornerRadius(CornerRadiusHelper::FromUniformRadius(10));
            card.Padding(ThicknessHelper::FromLengths(12, 8, 12, 8));

            StackPanel sp;
            sp.Spacing(4);
            TextBlock t;
            t.Text(L"⚠ " + pickText(f.title));
            t.FontSize(13);
            t.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            t.TextWrapping(TextWrapping::Wrap);
            t.Foreground(crit ? resBrush(L"HorusCarnelianBrush") : resBrush(L"HorusGoldBrush"));
            sp.Children().Append(t);

            TextBlock w;
            w.Text(pickText(f.why) + L" " + pickText(f.todo));
            w.FontSize(12);
            w.TextWrapping(TextWrapping::Wrap);
            w.Foreground(resBrush(L"HorusText2Brush"));
            sp.Children().Append(w);

            for (const auto& ev : f.evidence)
            {
                TextBlock e;
                e.Text(bidiLtr(wide(ev)));
                e.FontSize(11);
                e.Foreground(resBrush(L"HorusMutedBrush"));
                e.IsTextSelectionEnabled(true);
                sp.Children().Append(e);
            }
            card.Child(sp);
            list.Children().Append(card);
        }
    }

    void MainWindow::LoadLockdown(bool quick)
    {
        auto self = get_strong();
        RunScanner(quick ? L"--lockdown quick" : L"--lockdown status", [self](int) { if (self->m_lockStep < 2) self->RenderLockdown(); });
    }

    void MainWindow::RenderLockdown()
    {
        using namespace horus::ui;
        auto pickText = [this](const nlohmann::json& t) { return wide(t.value(m_lang == AR ? "ar" : m_lang == EN ? "en" : "eg", std::string())); };
        auto read = [](const wchar_t* name) {
            try { const auto raw = slurp(appDir() / name); if (!raw.empty()) return nlohmann::json::parse(raw); } catch (...) {}
            return nlohmann::json();
        };
        nlohmann::json j = read(L"lockdown.json");
        const bool on = j.is_object() && j.value("on", false);
        const bool busy = m_lockStep >= 2;
        const bool asking = m_lockStep == 1 && !on;

        LockdownHours().Visibility(on ? Visibility::Collapsed : Visibility::Visible);
        LockdownHours().IsEnabled(!busy);
        LockdownBtn().IsEnabled(!busy);
        LockdownBannerOff().IsEnabled(!busy);
        LockdownBusy().IsActive(busy);
        LockdownBtn().Content(box_value(T(m_lang, on ? S_LockOff : asking ? S_LockOn : S_LockLook)));

        // an Arabic sentence that starts with an English name is still read from the right
        auto side = [this](std::wstring t) {
            if (m_lang == EN || t.empty()) return t;
            for (size_t i = 0; (i = t.find(L'\n', i)) != std::wstring::npos; i += 2) t.insert(i + 1, 1, L'\u200F');
            return L"\u200F" + t;
        };
        std::wstring text, banner;
        auto list = LockdownList();
        list.Children().Clear();
        auto line = [&](std::wstring const& t, double size, const wchar_t* brush, bool bold) {
            TextBlock b;
            b.Text(side(t));
            b.FontSize(size);
            b.TextWrapping(TextWrapping::Wrap);
            b.Foreground(resBrush(brush));
            if (bold) b.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            return b;
        };
        try
        {
            if (on)
            {
                int shut = 0, all = 0;
                for (const auto& d : j["doors"])
                {
                    const std::string st = d.value("state", std::string());
                    ++all;
                    const bool closed = st == "closed" || st == "already";
                    if (closed) ++shut;
                    const int word = st == "closed" ? S_LockStClosed : st == "already" ? S_LockStAlready : st == "failed" ? S_LockStFailed : st == "opened" ? S_LockStOpened : S_LockStUnavail;
                    list.Children().Append(line(pickText(d["title"]) + L": " + T(m_lang, static_cast<decltype(S_LockOn)>(word)), 12.5, closed ? L"HorusTextBrush" : word == S_LockStUnavail ? L"HorusMutedBrush" : L"HorusCarnelianBrush", false));
                }
                std::wstring when = T(m_lang, S_LockForever);
                if (const time_t u = static_cast<time_t>(j.value("until", static_cast<int64_t>(0))); u > 0)
                {
                    tm lt{};
                    wchar_t buf[40];
                    localtime_s(&lt, &u);
                    wcsftime(buf, 40, L"%d/%m/%Y %H:%M", &lt);
                    when = std::wstring(T(m_lang, S_LockUntil)) + L"\u200E" + buf;
                }
                banner = std::wstring(T(m_lang, S_LockIs)) + std::to_wstring(shut) + L" / " + std::to_wstring(all) + L". " + when;
                text = banner + L"\n" + T(m_lang, S_LockLimit);
            }
            else if (asking || m_lockStep == 2)
            {
                const auto l = read(L"lockdown_look.json");
                text = T(m_lang, S_LockAsk);
                if (l.contains("here") && !l["here"].empty())
                {
                    list.Children().Append(line(T(m_lang, S_LockHere), 13, L"HorusGoldBrush", true));
                    for (const auto& c : l["here"]) list.Children().Append(line(pickText(c), 12.5, L"HorusTextBrush", false));
                }
                if (l.contains("doors"))
                    for (const auto& d : l["doors"])
                    {
                        StackPanel sp;
                        sp.Children().Append(line(pickText(d["title"]), 13, L"HorusTextBrush", true));
                        sp.Children().Append(line(pickText(d["cost"]), 12, L"HorusMutedBrush", false));
                        list.Children().Append(sp);
                    }
            }
        }
        catch (...) {}
        if (m_lockNote && !busy) text = std::wstring(T(m_lang, m_lockNote == 1 ? S_LockDone : m_lockNote == 2 ? S_LockFail : S_LockOffFail)) + (text.empty() ? L"" : L"\n" + text);
        if (busy) text = T(m_lang, m_lockStep == 2 ? S_LockBusy : S_LockBusyOff);
        LockdownText().Text(side(text));
        LockdownText().Visibility(text.empty() ? Visibility::Collapsed : Visibility::Visible);
        LockdownBannerText().Text(side(busy ? text : banner));
        LockdownBanner().Visibility(on ? Visibility::Visible : Visibility::Collapsed);
    }

    void MainWindow::OnLockdown(Windows::Foundation::IInspectable const& sender, RoutedEventArgs const& args)
    {
        if (m_lockStep >= 2) return;
        if (LockdownBanner().Visibility() == Visibility::Visible) { OnLockdownOff(sender, args); return; }
        auto self = get_strong();
        m_lockNote = 0;
        if (m_lockStep == 0)   // first what it will stop here; nothing changes until the second press
        {
            LockdownBtn().IsEnabled(false);
            LockdownBusy().IsActive(true);
            RunScanner(L"--lockdown look", [self](int code) {
                self->m_lockStep = code == 0 ? 1 : 0;
                if (code != 0) self->m_lockNote = 2;
                self->RenderLockdown();
            });
            return;
        }
        const int pick = LockdownHours().SelectedIndex();
        const wchar_t* hours = pick == 0 ? L"1" : pick == 2 ? L"168" : pick == 3 ? L"0" : L"24";
        m_lockStep = 2;
        RenderLockdown();
        RunScanner(std::wstring(L"--lockdown on ") + hours, [self](int code) {
            self->m_lockStep = code == 0 ? 0 : 1;
            self->m_lockNote = code == 0 ? 0 : 2;
            self->LoadLockdown(false);
        }, true);
    }

    void MainWindow::OnLockdownOff(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_lockStep >= 2) return;
        auto self = get_strong();
        m_lockStep = 3;
        RenderLockdown();
        RunScanner(L"--lockdown off", [self](int code) {
            self->m_lockStep = 0;
            self->m_lockNote = code == 0 ? 1 : code == 1 ? 3 : 2;
            self->LoadLockdown(false);
        }, true);
    }

    void MainWindow::OnStealthToggle(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        using namespace horus::ui;
        const bool target = !m_stealthOn;
        StealthModeButton().IsEnabled(false);
        auto self = get_strong();
        RunScanner(target ? L"--stealth on" : L"--stealth off", [self, target](int code) {
            self->StealthModeButton().IsEnabled(true);
            if (code == 0)
            {
                self->m_stealthOn = target;
                self->StealthModeButton().Content(box_value(T(self->m_lang, target ? S_StealthOffBtn : S_StealthOnBtn)));
                self->StealthModeStatus().Text(T(self->m_lang, target ? S_StealthActive : S_StealthInactive));
                self->StealthModeStatus().Foreground(target ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusMutedBrush"));
            }
            else
            {
                self->StealthModeStatus().Text(T(self->m_lang, code == 2 ? S_StealthNoFirewall : S_StealthFail));
                self->StealthModeStatus().Foreground(resBrush(L"HorusCarnelianBrush"));
            }
        }, true);
    }

    void MainWindow::OnUpnpScan(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_upnpBusy) return;
        m_upnpBusy = true;
        UpnpBusy().IsActive(true);
        UpnpScanButton().IsEnabled(false);
        UpnpStatus().Text(L"");
        auto self = get_strong();
        std::thread([self]() {
            bool answered = false;
            auto maps = horus::win::netguard::collectUpnpMappings(&answered);
            self->DispatcherQueue().TryEnqueue([self, maps = std::move(maps), answered]() {
                self->m_upnpBusy = false;
                self->UpnpBusy().IsActive(false);
                self->UpnpScanButton().IsEnabled(true);
                self->RenderUpnp(maps, true, answered);
            });
        }).detach();
    }

    void MainWindow::RenderUpnp(std::vector<horus::home::PortMapping> const& maps, bool scanned, bool)
    {
        using namespace horus::ui;
        auto list = UpnpList();
        list.Children().Clear();
        if (!scanned) return;
        if (maps.empty())
        {
            TextBlock ok;
            ok.Text(L"✓ " + std::wstring(T(m_lang, S_UpnpEmpty)));
            ok.FontSize(12);
            ok.TextWrapping(TextWrapping::Wrap);
            ok.Foreground(resBrush(L"HorusFaienceBrush"));
            list.Children().Append(ok);
            return;
        }
        for (const auto& m : maps)
        {
            Border card;
            card.Background(resBrush(L"HorusSurfaceBrush"));
            card.BorderBrush(resBrush(L"HorusGoldBrush"));
            card.BorderThickness(ThicknessHelper::FromLengths(3, 0, 0, 0));
            card.CornerRadius(CornerRadiusHelper::FromUniformRadius(10));
            card.Padding(ThicknessHelper::FromLengths(12, 8, 12, 8));

            Grid row;
            row.FlowDirection(m_lang == EN ? FlowDirection::LeftToRight : FlowDirection::RightToLeft);
            ColumnDefinition c0, c1;
            c0.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
            c1.Width(GridLengthHelper::Auto());
            row.ColumnDefinitions().Append(c0);
            row.ColumnDefinitions().Append(c1);

            StackPanel info;
            info.Spacing(2);
            TextBlock main;
            main.Text(bidiLtr(wide(m.protocol + " :" + m.externalPort + "  ->  " + m.internalClient + ":" + m.internalPort)));
            main.FontSize(13);
            main.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            main.Foreground(resBrush(L"HorusTextBrush"));
            info.Children().Append(main);
            if (!m.description.empty())
            {
                TextBlock desc;
                desc.Text(wide(m.description));
                desc.FontSize(11);
                desc.Foreground(resBrush(L"HorusMutedBrush"));
                info.Children().Append(desc);
            }
            Grid::SetColumn(info, 0);
            row.Children().Append(info);

            Button del;
            del.Content(box_value(T(m_lang, S_UpnpDeleteBtn)));
            del.Style(Application::Current().Resources().Lookup(box_value(L"SecondaryLapisButtonStyle")).as<Style>());
            del.Padding(ThicknessHelper::FromLengths(12, 6, 12, 6));
            del.FontSize(12);
            del.VerticalAlignment(VerticalAlignment::Center);
            const std::string proto = m.protocol;
            const int extPort = std::atoi(m.externalPort.c_str());
            auto self = get_strong();
            del.Click([self, proto, extPort](IInspectable const&, RoutedEventArgs const&) {
                std::thread([self, proto, extPort]() {
                    std::string err;
                    const bool ok = horus::win::netguard::deleteUpnpPortMapping(proto, extPort, &err);
                    self->DispatcherQueue().TryEnqueue([self, ok]() {
                        self->UpnpStatus().Text(T(self->m_lang, ok ? S_UpnpDeleted : S_UpnpDeleteFail));
                        self->UpnpStatus().Foreground(ok ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusCarnelianBrush"));
                        if (ok) self->OnUpnpScan(nullptr, nullptr);
                    });
                }).detach();
            });
            Grid::SetColumn(del, 1);
            row.Children().Append(del);

            card.Child(row);
            list.Children().Append(card);
        }
    }

    void MainWindow::OnDnsFamily(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { ApplyDnsPreset(L"family"); }
    void MainWindow::OnDnsSec(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { ApplyDnsPreset(L"security"); }
    void MainWindow::OnDnsDhcp(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { ApplyDnsPreset(L"restore"); }

    void MainWindow::ApplyDnsPreset(std::wstring preset)
    {
        DnsFamilyButton().IsEnabled(false);
        DnsSecButton().IsEnabled(false);
        DnsDhcpButton().IsEnabled(false);
        auto self = get_strong();
        RunScanner(L"--set-dns " + preset, [self](int code) {
            using namespace horus::ui;
            self->DnsFamilyButton().IsEnabled(true);
            self->DnsSecButton().IsEnabled(true);
            self->DnsDhcpButton().IsEnabled(true);
            self->DnsStatus().Foreground(code == 0 ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusCarnelianBrush"));
            self->DnsStatus().Text(T(self->m_lang, code == 0 ? S_DnsApplied : S_DnsFailed));
        }, true);
    }

    void MainWindow::ScanFilePath(std::wstring const& path)
    {
        if (path.empty()) return;
        ScanFileButton().IsEnabled(false);
        FileScanBusy().IsActive(true);
        auto self = get_strong();
        std::wstring arg = L"--scan-file \"";
        arg += path;
        arg += L"\"";
        RunScanner(std::move(arg), [self](int) {
            self->ScanFileButton().IsEnabled(true);
            self->FileScanBusy().IsActive(false);
            self->RenderFileScan();
            self->RenderQuarantine();
        });
    }

    void MainWindow::OnScanFile(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        wchar_t file[MAX_PATH] = {};
        std::wstring filter = std::wstring(horus::ui::T(m_lang, horus::ui::S_FileScanAllFiles)) + L" (*.*)";
        filter.push_back(L'\0');
        filter += L"*.*";
        filter.push_back(L'\0');
        filter.push_back(L'\0');
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof ofn;
        ofn.hwndOwner = GetActiveWindow();
        ofn.lpstrFilter = filter.c_str();
        ofn.lpstrFile = file;
        ofn.nMaxFile = MAX_PATH;
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if (!GetOpenFileNameW(&ofn)) return;
        ScanFilePath(file);
    }

    void MainWindow::OnAdBlockOn(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        AdBlockOnBtn().IsEnabled(false);
        AdBlockFamilyBtn().IsEnabled(false);
        AdBlockOffBtn().IsEnabled(false);
        auto self = get_strong();
        RunScanner(L"--set-dns adblock", [self](int code) {
            using namespace horus::ui;
            self->AdBlockOnBtn().IsEnabled(true);
            self->AdBlockFamilyBtn().IsEnabled(true);
            self->AdBlockOffBtn().IsEnabled(true);
            self->AdBlockStatus().Foreground(code == 0 ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusCarnelianBrush"));
            self->AdBlockStatus().Text(T(self->m_lang, code == 0 ? S_AdBlockOk : S_AdBlockFail));
        }, true);
    }

    void MainWindow::OnAdBlockFamily(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        AdBlockOnBtn().IsEnabled(false);
        AdBlockFamilyBtn().IsEnabled(false);
        AdBlockOffBtn().IsEnabled(false);
        auto self = get_strong();
        RunScanner(L"--set-dns adblock-family", [self](int code) {
            using namespace horus::ui;
            self->AdBlockOnBtn().IsEnabled(true);
            self->AdBlockFamilyBtn().IsEnabled(true);
            self->AdBlockOffBtn().IsEnabled(true);
            self->AdBlockStatus().Foreground(code == 0 ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusCarnelianBrush"));
            self->AdBlockStatus().Text(T(self->m_lang, code == 0 ? S_AdBlockOk : S_AdBlockFail));
        }, true);
    }

    void MainWindow::OnAdBlockOff(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        AdBlockOnBtn().IsEnabled(false);
        AdBlockFamilyBtn().IsEnabled(false);
        AdBlockOffBtn().IsEnabled(false);
        auto self = get_strong();
        RunScanner(L"--set-dns restore", [self](int code) {
            using namespace horus::ui;
            self->AdBlockOnBtn().IsEnabled(true);
            self->AdBlockFamilyBtn().IsEnabled(true);
            self->AdBlockOffBtn().IsEnabled(true);
            self->AdBlockStatus().Foreground(code == 0 ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusCarnelianBrush"));
            self->AdBlockStatus().Text(T(self->m_lang, code == 0 ? S_AdBlockOffOk : S_AdBlockFail));
        }, true);
    }

    void MainWindow::OnDataLeakScan(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        DataLeakScanBtn().IsEnabled(false);
        DataLeakBusy().IsActive(true);
        auto self = get_strong();
        auto dq = DispatcherQueue();
        std::thread([self, dq]() {
            auto toU8 = [](const std::wstring& w) -> std::string {
                if (w.empty()) return {};
                const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
                std::string s(static_cast<size_t>(n), '\0');
                WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
                return s;
            };
            horus::dataleak::Snapshot snap;
            // 1. Read Windows hosts file
            wchar_t sysDir[MAX_PATH] = {};
            GetSystemDirectoryW(sysDir, MAX_PATH);
            snap.hostsText = slurp(fs::path(sysDir) / L"drivers" / L"etc" / L"hosts");

            // 2. Read HKCU Internet Settings Proxy / AutoConfigURL
            HKEY k = nullptr;
            if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS)
            {
                DWORD en = 0, sz = sizeof en;
                if (RegQueryValueExW(k, L"ProxyEnable", nullptr, nullptr, reinterpret_cast<BYTE*>(&en), &sz) == ERROR_SUCCESS)
                    snap.proxyEnabled = (en != 0);
                wchar_t buf[512] = {};
                DWORD bsz = sizeof buf;
                if (RegQueryValueExW(k, L"ProxyServer", nullptr, nullptr, reinterpret_cast<BYTE*>(buf), &bsz) == ERROR_SUCCESS)
                    snap.proxyServer = toU8(buf);
                bsz = sizeof buf;
                buf[0] = L'\0';
                if (RegQueryValueExW(k, L"AutoConfigURL", nullptr, nullptr, reinterpret_cast<BYTE*>(buf), &bsz) == ERROR_SUCCESS)
                    snap.pacUrl = toU8(buf);
                RegCloseKey(k);
            }

            // 3. Running process names (check active remote-control / tunneling tools)
            HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnap != INVALID_HANDLE_VALUE)
            {
                PROCESSENTRY32W pe{};
                pe.dwSize = sizeof pe;
                if (Process32FirstW(hSnap, &pe))
                {
                    do { snap.runningProcs.push_back(toU8(pe.szExeFile)); } while (Process32NextW(hSnap, &pe));
                }
                CloseHandle(hSnap);
            }

            // 4. Inspect Chrome & Edge extension manifests (max 80 manifests, <= 64KB each)
            wchar_t lad[MAX_PATH] = {};
            if (GetEnvironmentVariableW(L"LOCALAPPDATA", lad, MAX_PATH) > 0)
            {
                const std::pair<std::string, fs::path> roots[] = {
                    { "Chrome", fs::path(lad) / L"Google" / L"Chrome" / L"User Data" / L"Default" / L"Extensions" },
                    { "Edge", fs::path(lad) / L"Microsoft" / L"Edge" / L"User Data" / L"Default" / L"Extensions" },
                };
                int seen = 0;
                for (const auto& [bname, root] : roots)
                {
                    std::error_code ec;
                    if (!fs::exists(root, ec)) continue;
                    for (const auto& extDir : fs::directory_iterator(root, fs::directory_options::skip_permission_denied, ec))
                    {
                        if (seen >= 80) break;
                        if (!extDir.is_directory(ec)) continue;
                        for (const auto& verDir : fs::directory_iterator(extDir.path(), fs::directory_options::skip_permission_denied, ec))
                        {
                            if (seen >= 80) break;
                            const auto mf = verDir.path() / L"manifest.json";
                            if (!fs::exists(mf, ec)) continue;
                            const auto fsz = fs::file_size(mf, ec);
                            if (ec || fsz == 0 || fsz > 64 * 1024) continue;
                            ++seen;
                            std::string raw = slurp(mf);
                            std::string ename;
                            try
                            {
                                auto mj = nlohmann::json::parse(raw);
                                ename = mj.value("name", std::string());
                                if (ename.rfind("__MSG_", 0) == 0) ename.clear();
                            }
                            catch (...) {}
                            snap.extensions.push_back({ bname, toU8(extDir.path().filename().wstring()), ename, std::move(raw) });
                            break;
                        }
                    }
                }
            }

            const auto rep = horus::dataleak::evaluate(snap);
            dq.TryEnqueue([self, rep]() {
                using namespace horus::ui;
                self->DataLeakScanBtn().IsEnabled(true);
                self->DataLeakBusy().IsActive(false);
                auto list = self->DataLeakList();
                list.Children().Clear();
                if (rep.issues.empty())
                {
                    self->DataLeakStatus().Foreground(resBrush(L"HorusFaienceBrush"));
                    self->DataLeakStatus().Text(T(self->m_lang, S_DataLeakClean));
                    return;
                }
                self->DataLeakStatus().Foreground(rep.verdict == "danger" ? resBrush(L"HorusCarnelianBrush") : brush(0xE5, 0xA9, 0x3B));
                self->DataLeakStatus().Text(std::wstring(T(self->m_lang, S_DataLeakFound)) + std::to_wstring(rep.issues.size()) + L"  (" + std::to_wstring(rep.checksPassed) + L"/" + std::to_wstring(rep.checksTotal) + L")");
                for (const auto& iss : rep.issues)
                {
                    Border card;
                    card.Background(resBrush(L"HorusBgBrush"));
                    card.BorderBrush(iss.sev == "high" ? resBrush(L"HorusCarnelianBrush") : brush(0xE5, 0xA9, 0x3B));
                    card.BorderThickness(ThicknessHelper::FromLengths(3, 0, 0, 0));
                    card.CornerRadius(CornerRadiusHelper::FromUniformRadius(8));
                    card.Padding(ThicknessHelper::FromLengths(10, 6, 10, 6));

                    const std::string& title = self->m_lang == EN ? iss.en : (self->m_lang == AR ? iss.ar : iss.eg);
                    TextBlock tb;
                    tb.Text(wide(title) + (iss.detail.empty() ? L"" : L"\n" + wide(iss.detail)));
                    tb.FontSize(12);
                    tb.TextWrapping(TextWrapping::Wrap);
                    tb.Foreground(resBrush(L"HorusTextBrush"));
                    card.Child(tb);
                    list.Children().Append(card);
                }
            });
        }).detach();
    }

    bool MainWindow::PressedTwice(IInspectable const& sender, int ask)
    {
        // the first press shows what will happen on the button itself; the second does it
        auto b = sender.as<Button>();
        if (b.Tag()) { b.IsEnabled(false); return true; }
        b.Tag(box_value(true));
        b.Content(box_value(horus::ui::T(m_lang, static_cast<horus::ui::S>(ask))));
        return false;
    }

    void MainWindow::OnQuarantineRefresh(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        RenderQuarantine();
    }

    void MainWindow::RenderQuarantine()
    {
        using namespace horus::ui;
        auto list = QuarantineList();
        list.Children().Clear();
        const auto qdir = appDir() / L"Quarantine";
        const auto vpath = qdir / L"vault.json";
        nlohmann::json vault = nlohmann::json::array();
        try
        {
            const auto raw = slurp(vpath);
            if (!raw.empty()) vault = nlohmann::json::parse(raw);
            if (!vault.is_array()) vault = nlohmann::json::array();
        }
        catch (...) { vault = nlohmann::json::array(); }

        if (vault.empty())
        {
            QuarantineStatus().Foreground(resBrush(L"HorusMutedBrush"));
            QuarantineStatus().Text(T(m_lang, S_QuarEmpty));
            return;
        }
        QuarantineStatus().Text(L"");

        for (const auto& item : vault)
        {
            const std::string id = item.value("id", std::string());
            const std::string orig = item.value("origPath", std::string());
            if (id.empty()) continue;

            Border card;
            card.Background(resBrush(L"HorusBgBrush"));
            card.BorderBrush(resBrush(L"HorusBorderBrush"));
            card.BorderThickness(ThicknessHelper::FromUniformLength(1));
            card.CornerRadius(CornerRadiusHelper::FromUniformRadius(8));
            card.Padding(ThicknessHelper::FromLengths(10, 6, 10, 6));

            Grid row;
            ColumnDefinition c0; c0.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
            ColumnDefinition c1; c1.Width(GridLengthHelper::Auto());
            row.ColumnDefinitions().Append(c0);
            row.ColumnDefinitions().Append(c1);

            TextBlock lbl;
            lbl.Text(wide(orig.empty() ? id : orig));
            lbl.FontSize(11.5);
            lbl.TextWrapping(TextWrapping::Wrap);
            lbl.Foreground(resBrush(L"HorusText2Brush"));
            lbl.VerticalAlignment(VerticalAlignment::Center);
            row.Children().Append(lbl);

            StackPanel btns;
            btns.Orientation(Orientation::Horizontal);
            btns.Spacing(6);
            Grid::SetColumn(btns, 1);

            auto self = get_strong();
            Button restoreBtn;
            restoreBtn.Content(box_value(T(m_lang, S_QuarRestoreBtn)));
            restoreBtn.FontSize(11);
            restoreBtn.Padding(ThicknessHelper::FromLengths(8, 4, 8, 4));
            restoreBtn.Click([self, id](IInspectable const& sender, RoutedEventArgs const&) {
                using namespace horus::ui;
                if (!self->PressedTwice(sender, S_QuarRestoreAsk)) return;
                self->RunScanner(L"--quarantine-restore " + wide(id), [self](int code) {
                    self->RenderQuarantine();
                    std::wstring where;
                    try { where = wide(nlohmann::json::parse(slurp(appDir() / L"quarantine_last.json")).value("path", std::string())); } catch (...) {}
                    self->QuarantineStatus().Foreground(code == 0 ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusCarnelianBrush"));
                    self->QuarantineStatus().Text(code == 0 ? std::wstring(T(self->m_lang, S_QuarRestored)) + where : std::wstring(T(self->m_lang, S_QuarFailed)));
                });
            });
            btns.Children().Append(restoreBtn);

            Button shredBtn;
            shredBtn.Content(box_value(T(m_lang, S_QuarShredBtn)));
            shredBtn.FontSize(11);
            shredBtn.Padding(ThicknessHelper::FromLengths(8, 4, 8, 4));
            shredBtn.Click([self, id](IInspectable const& sender, RoutedEventArgs const&) {
                using namespace horus::ui;
                if (!self->PressedTwice(sender, S_QuarShredAsk)) return;
                self->RunScanner(L"--quarantine-delete " + wide(id), [self](int code) {
                    self->RenderQuarantine();
                    self->QuarantineStatus().Foreground(code == 0 ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusCarnelianBrush"));
                    self->QuarantineStatus().Text(T(self->m_lang, code == 0 ? S_QuarShredded : S_QuarFailed));
                });
            });
            btns.Children().Append(shredBtn);

            row.Children().Append(btns);
            card.Child(row);
            list.Children().Append(card);
        }
    }

    void MainWindow::RenderFileScan()
    {
        using namespace horus::ui;
        nlohmann::json j;
        try
        {
            const auto raw = slurp(appDir() / L"file_scan.json");
            if (!raw.empty()) j = nlohmann::json::parse(raw);
        }
        catch (...) {}
        if (!j.is_object() || !j.value("exists", false)) { FileScanResult().Text(L""); return; }

        const std::string verdict = j.value("verdict", std::string("clean"));
        const std::string name = j.value("name", std::string());
        const std::string sha = j.value("sha256", std::string());
        const bool signedOk = j.value("signed", false);
        const std::string signer = j.value("signer", std::string());
        const bool doubleExt = j.value("doubleExt", false);
        const bool fromWeb = j.value("fromWeb", false);
        const bool formatCorrupt = j.value("formatCorrupt", false);

        std::wstring msg = wide(name) + L"\n";
        if (verdict == "danger")
        {
            FileScanResult().Foreground(resBrush(L"HorusCarnelianBrush"));
            msg += T(m_lang, j.value("knownMalware", false) ? S_FileScanDanger : S_FileScanDangerSigns);
        }
        else if (verdict == "suspicious")
        {
            FileScanResult().Foreground(brush(0xE5, 0xA9, 0x3B));
            msg += T(m_lang, S_FileScanSusp);
        }
        else
        {
            // green only when everything was looked at
            const bool whole = !j.value("locked", false) && j.value("insideMissed", 0) == 0 && !j.value("modelSkipped", false);
            FileScanResult().Foreground(whole ? resBrush(L"HorusFaienceBrush") : brush(0xE5, 0xA9, 0x3B));
            msg += T(m_lang, S_FileScanClean);
        }
        msg += L"\n• ";
        if (signedOk) msg += std::wstring(T(m_lang, S_FileScanSigned)) + wide(signer);
        else msg += T(m_lang, S_FileScanUnsigned);
        if (doubleExt) msg += L"\n• " + std::wstring(T(m_lang, S_FileScanDoubleExt));
        if (formatCorrupt) msg += L"\n• " + std::wstring(T(m_lang, S_AvFavCorrupt));
        if (fromWeb) msg += L"\n• " + std::wstring(T(m_lang, S_FileScanWeb));
        for (const auto& r : j.value("reasons", nlohmann::json::array()))
            if (r.is_string() && r.get<std::string>().rfind("file-model-", 0) == 0) { msg += L"\n• " + std::wstring(T(m_lang, S_ModelSign)); break; }
        if (j.value("modelSkipped", false)) msg += L"\n• " + std::wstring(T(m_lang, S_ModelBig));
        if (const std::string inside = j.value("inside", std::string()); !inside.empty()) msg += L"\n• " + std::wstring(T(m_lang, S_ZipInside)) + wide(inside);
        if (const int n = j.value("insideChecked", 0); n > 0) msg += L"\n• " + std::wstring(T(m_lang, S_ZipChecked)) + std::to_wstring(n);
        if (const int n = j.value("insideMissed", 0); n > 0) msg += L"\n• " + std::wstring(T(m_lang, S_ZipMissed)) + std::to_wstring(n);
        if (j.value("locked", false)) msg += L"\n• " + std::wstring(T(m_lang, S_ZipLocked));
        if (!sha.empty()) msg += L"\n• SHA-256: " + wide(sha.substr(0, 16)) + L"...";
        FileScanResult().Text(msg);

        auto list = AvHitsList();
        list.Children().Clear();
        const std::string path = j.value("path", std::string());
        if (verdict != "clean" && !path.empty())
        {
            Border card;
            card.Background(resBrush(L"HorusSurfaceBrush"));
            card.BorderBrush(verdict == "danger" ? resBrush(L"HorusCarnelianBrush") : brush(0xE5, 0xA9, 0x3B));
            card.BorderThickness(ThicknessHelper::FromLengths(3, 0, 0, 0));
            card.CornerRadius(CornerRadiusHelper::FromUniformRadius(8));
            card.Padding(ThicknessHelper::FromLengths(10, 6, 10, 6));

            Grid row;
            ColumnDefinition c0; c0.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
            ColumnDefinition c1; c1.Width(GridLengthHelper::Auto());
            row.ColumnDefinitions().Append(c0);
            row.ColumnDefinitions().Append(c1);

            TextBlock lbl;
            lbl.Text(wide(name));
            lbl.FontSize(12);
            lbl.TextWrapping(TextWrapping::Wrap);
            lbl.Foreground(resBrush(L"HorusTextBrush"));
            lbl.VerticalAlignment(VerticalAlignment::Center);
            row.Children().Append(lbl);

            Button qBtn;
            qBtn.Content(box_value(T(m_lang, S_AvQuarantineBtn)));
            qBtn.FontSize(11);
            qBtn.Padding(ThicknessHelper::FromLengths(10, 4, 10, 4));
            Grid::SetColumn(qBtn, 1);
            auto self = get_strong();
            std::wstring wpath = wide(path);
            qBtn.Click([self, wpath](IInspectable const&, RoutedEventArgs const&) {
                self->RunScanner(L"--quarantine \"" + wpath + L"\"", [self](int code) {
                    if (code == 0)
                    {
                        self->AvHitsList().Children().Clear();
                        self->FileScanResult().Foreground(resBrush(L"HorusFaienceBrush"));
                        self->FileScanResult().Text(T(self->m_lang, S_AvQuarantined));
                        self->RenderQuarantine();
                    }
                    else
                    {
                        self->FileScanResult().Foreground(resBrush(L"HorusCarnelianBrush"));
                        self->FileScanResult().Text(T(self->m_lang, S_AvQuarantineFailed));
                    }
                });
            });
            row.Children().Append(qBtn);
            card.Child(row);
            list.Children().Append(card);
        }
    }

    void MainWindow::OnQuickAv(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        QuickAvBtn().IsEnabled(false);
        ScanFileButton().IsEnabled(false);
        FileScanBusy().IsActive(true);
        auto self = get_strong();
        RunScanner(L"--quick-av", [self](int) {
            self->QuickAvBtn().IsEnabled(true);
            self->ScanFileButton().IsEnabled(true);
            self->FileScanBusy().IsActive(false);
            self->RenderAvScan();
        });
    }

    void MainWindow::RenderAvScan()
    {
        using namespace horus::ui;
        auto list = AvHitsList();
        list.Children().Clear();
        nlohmann::json j;
        try
        {
            const auto raw = slurp(appDir() / L"av_scan.json");
            if (!raw.empty()) j = nlohmann::json::parse(raw);
        }
        catch (...) {}
        if (!j.is_object() || !j.contains("threats") || !j["threats"].is_array()) return;

        const int scanned = j.value("scanned", 0), skipped = j.value("skipped", 0);
        const bool partial = j.value("partial", false), listLoaded = j.value("listLoaded", true);
        // what was not checked is always said next to the result
        std::wstring limits;
        if (!listLoaded) limits += L"\n" + std::wstring(T(m_lang, S_AvNoList));
        if (partial) limits += L"\n" + std::wstring(T(m_lang, S_AvPartial));
        if (skipped > 0) limits += L"\n" + std::wstring(T(m_lang, S_AvSkipped)) + std::to_wstring(skipped);
        if (const int n = j.value("locked", 0); n > 0) limits += L"\n" + std::wstring(T(m_lang, S_AvLocked)) + std::to_wstring(n);
        if (const int n = j.value("insideMissed", 0); n > 0) limits += L"\n" + std::wstring(T(m_lang, S_ZipMissed)) + std::to_wstring(n);
        const auto& threats = j["threats"];
        if (threats.empty())
        {
            FileScanResult().Foreground(resBrush(L"HorusFaienceBrush"));
            const bool whole = !partial && listLoaded;
            if (!whole) FileScanResult().Foreground(brush(0xE5, 0xA9, 0x3B));
            FileScanResult().Text(std::wstring(T(m_lang, S_AvQuickClean)) + std::to_wstring(scanned) + limits);
            return;
        }
        FileScanResult().Foreground(resBrush(L"HorusCarnelianBrush"));
        FileScanResult().Text(std::wstring(T(m_lang, S_AvQuickHits)) + std::to_wstring(threats.size()) + L" / " + std::to_wstring(scanned) + limits);

        for (const auto& t : threats)
        {
            const std::string name = t.value("name", std::string());
            const std::string path = t.value("path", std::string());
            const int score = t.value("score", 0);

            Border card;
            card.Background(resBrush(L"HorusSurfaceBrush"));
            card.BorderBrush(resBrush(L"HorusCarnelianBrush"));
            card.BorderThickness(ThicknessHelper::FromLengths(3, 0, 0, 0));
            card.CornerRadius(CornerRadiusHelper::FromUniformRadius(8));
            card.Padding(ThicknessHelper::FromLengths(10, 6, 10, 6));

            Grid row;
            ColumnDefinition c0; c0.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
            ColumnDefinition c1; c1.Width(GridLengthHelper::Auto());
            row.ColumnDefinitions().Append(c0);
            row.ColumnDefinitions().Append(c1);

            TextBlock lbl;
            const std::string inside = t.value("inside", std::string());
            lbl.Text(wide(name) + L"  (Risk " + std::to_wstring(score) + L"/100)" + (inside.empty() ? std::wstring() : L"\n" + std::wstring(T(m_lang, S_ZipInside)) + wide(inside)) +
                     (t.value("known", false) ? L"\n" + std::wstring(T(m_lang, S_FileScanDanger)) : std::wstring()));
            lbl.FontSize(12);
            lbl.TextWrapping(TextWrapping::Wrap);
            lbl.Foreground(resBrush(L"HorusTextBrush"));
            lbl.VerticalAlignment(VerticalAlignment::Center);
            row.Children().Append(lbl);

            Button qBtn;
            qBtn.Content(box_value(T(m_lang, S_AvQuarantineBtn)));
            qBtn.FontSize(11);
            qBtn.Padding(ThicknessHelper::FromLengths(10, 4, 10, 4));
            Grid::SetColumn(qBtn, 1);
            auto self = get_strong();
            std::wstring wpath = wide(path);
            qBtn.Click([self, wpath](IInspectable const&, RoutedEventArgs const&) {
                self->RunScanner(L"--quarantine \"" + wpath + L"\"", [self](int code) {
                    if (code == 0)
                    {
                        self->FileScanResult().Foreground(resBrush(L"HorusFaienceBrush"));
                        self->FileScanResult().Text(T(self->m_lang, S_AvQuarantined));
                        self->RenderQuarantine();
                        self->RunScanner(L"--quick-av", [self](int) { self->RenderAvScan(); });
                    }
                    else
                    {
                        self->FileScanResult().Foreground(resBrush(L"HorusCarnelianBrush"));
                        self->FileScanResult().Text(T(self->m_lang, S_AvQuarantineFailed));
                    }
                });
            });
            row.Children().Append(qBtn);
            card.Child(row);
            list.Children().Append(card);
        }
    }

    void MainWindow::OnSelfTest(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        SelfTestBtn().IsEnabled(false);
        FileScanBusy().IsActive(true);
        auto self = get_strong();
        RunScanner(L"--self-test", [self](int code) {
            using namespace horus::ui;
            self->SelfTestBtn().IsEnabled(true);
            self->FileScanBusy().IsActive(false);
            self->FileScanResult().Foreground(code == 0 ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusCarnelianBrush"));
            self->FileScanResult().Text(T(self->m_lang, code == 0 ? S_AvSelfTestOk : S_AvSelfTestFail));
        });
    }

    void MainWindow::OnVaultSnapshot(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        VaultSnapBtn().IsEnabled(false);
        RescueBusy().IsActive(true);
        auto self = get_strong();
        RunScanner(L"--vault-snapshot", [self](int code) {
            using namespace horus::ui;
            self->VaultSnapBtn().IsEnabled(true);
            self->RescueBusy().IsActive(false);
            int saved = 0, damaged = 0;
            try
            {
                const auto raw = slurp(appDir() / L"vault_status.json");
                const auto j = nlohmann::json::parse(raw);
                saved = j.value("saved", 0);
                damaged = j.value("damaged", 0);
            }
            catch (...) {}
            const bool ok = code == 0 && saved > 0;
            std::wstring text = ok ? std::wstring(T(self->m_lang, S_VaultSnapDone)) + std::to_wstring(saved) : std::wstring(T(self->m_lang, S_VaultSnapFail));
            if (damaged > 0) text += L"\n" + std::wstring(T(self->m_lang, S_VaultSnapDamaged)) + std::to_wstring(damaged);
            self->RescueResult().Foreground(ok && damaged == 0 ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusCarnelianBrush"));
            self->RescueResult().Text(text);
        });
    }

    void MainWindow::OnVaultRestore(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        VaultRestoreBtn().IsEnabled(false);
        RescueBusy().IsActive(true);
        auto self = get_strong();
        RunScanner(L"--vault-restore", [self](int code) {
            using namespace horus::ui;
            self->VaultRestoreBtn().IsEnabled(true);
            self->RescueBusy().IsActive(false);
            int restored = 0;
            try
            {
                const auto raw = slurp(appDir() / L"vault_status.json");
                if (!raw.empty()) restored = nlohmann::json::parse(raw).value("restored", 0);
            }
            catch (...) {}
            if (code == 0 && restored > 0)
            {
                self->RescueResult().Foreground(resBrush(L"HorusFaienceBrush"));
                self->RescueResult().Text(std::wstring(T(self->m_lang, S_VaultRestoreDone)) + std::to_wstring(restored));
            }
            else
            {
                self->RescueResult().Foreground(resBrush(L"HorusCarnelianBrush"));
                self->RescueResult().Text(T(self->m_lang, S_VaultRestoreEmpty));
            }
        });
    }

    void MainWindow::OnRescueId(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        wchar_t file[MAX_PATH] = {};
        std::wstring filter = std::wstring(horus::ui::T(m_lang, horus::ui::S_FileScanAllFiles)) + L" (*.*)";
        filter.push_back(L'\0');
        filter += L"*.*";
        filter.push_back(L'\0');
        filter.push_back(L'\0');
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof ofn;
        ofn.hwndOwner = GetActiveWindow();
        ofn.lpstrFilter = filter.c_str();
        ofn.lpstrFile = file;
        ofn.nMaxFile = MAX_PATH;
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if (!GetOpenFileNameW(&ofn)) return;

        RescueIdBtn().IsEnabled(false);
        RescueBusy().IsActive(true);
        auto self = get_strong();
        RunScanner(L"--rescue-id \"" + std::wstring(file) + L"\"", [self](int) {
            using namespace horus::ui;
            self->RescueIdBtn().IsEnabled(true);
            self->RescueBusy().IsActive(false);
            nlohmann::json j;
            try
            {
                const auto raw = slurp(appDir() / L"rescue.json");
                if (!raw.empty()) j = nlohmann::json::parse(raw);
            }
            catch (...) {}
            if (j.is_object() && j.value("matched", false))
            {
                const char* lk = self->m_lang == EN ? "en" : self->m_lang == AR ? "ar" : "eg";
                std::wstring msg = wide(j["hint"].value(lk, std::string()));
                const std::string url = j.value("officialUrl", std::string());
                if (!url.empty()) msg += L"\n" + wide(url);
                self->RescueResult().Foreground(brush(0xE5, 0xA9, 0x3B));
                self->RescueResult().Text(msg);
            }
            else
            {
                self->RescueResult().Foreground(brush(0xE5, 0xA9, 0x3B));
                self->RescueResult().Text(T(self->m_lang, S_RescueNotMatched));
            }
        });
    }

    void MainWindow::OnEdrAutoFreezeToggled(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (!m_ready) return;
        horus::win::edr::setAutoFreezeEnabled(appDir() / L"edr_config.json", EdrAutoFreezeToggle().IsOn());
    }

    void MainWindow::OnEdrSimTest(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        using namespace horus::ui;
        // 100% safe in-memory simulation: verifies ransomware burst + shadow-copy killer rules without touching any file or process
        horus::edr::BurstTracker bt;
        horus::edr::BurstVerdict bv;
        for (int i = 0; i < 10; ++i)
        {
            bv = bt.observe({static_cast<uint64_t>(1000 + i * 100), "C:\\Users\\Sim\\Doc" + std::to_string(i) + ".pdf.locked", true, false, 7.9});
        }
        horus::edr::EwmaBaseline emptyBase;
        horus::edr::ProcessSnapshot simVss{99999, 1000, "vssadmin.exe", "cmd.exe", "C:\\Windows\\System32\\vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", true};
        const auto pv = horus::edr::evaluateProcess(simVss, emptyBase, 1700000000);

        const bool ok = bv.triggered && pv.action == horus::edr::Action::AutoFreeze && pv.isAntiBackup;
        BehaviorStatus().Foreground(ok ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusCarnelianBrush"));
        BehaviorStatus().Text(T(m_lang, ok ? S_EdrSimOk : S_EdrSimFail));
    }

    void MainWindow::OnBehaviorScan(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        BehaviorScanBtn().IsEnabled(false);
        BehaviorBusy().IsActive(true);
        auto self = get_strong();
        std::thread([self]() {
            const auto basePath = appDir() / L"edr_baseline.json";
            const auto auditPath = appDir() / L"behavior_audit.json";
            auto base = horus::win::edr::loadBaseline(basePath);
            const uint64_t nowSec = static_cast<uint64_t>(std::time(nullptr));
            nlohmann::json flagged = nlohmann::json::array();
            for (const auto& proc : horus::win::edr::collectProcesses())
            {
                const auto v = horus::edr::evaluateProcess(proc, base, nowSec);
                if (v.action == horus::edr::Action::Learn)
                {
                    horus::edr::updateBaseline(base, proc, v.score, nowSec);
                }
                else
                {
                    std::string whyStr = v.reason.en;
                    if (!v.evidence.empty()) whyStr = v.evidence[0];
                    flagged.push_back({
                        {"pid", proc.pid},
                        {"name", proc.name},
                        {"parent", proc.parentName},
                        {"path", proc.path},
                        {"score", v.score},
                        {"reason", whyStr},
                        {"canFreeze", !v.protectedProc && proc.pid > 4}
                    });
                }
            }
            horus::win::edr::saveBaseline(basePath, base);
            try
            {
                std::error_code ec;
                std::filesystem::create_directories(appDir(), ec);
                nlohmann::json out = {{"learnedApps", base.apps.size()}, {"flagged", flagged}};
                std::ofstream(auditPath, std::ios::binary) << out.dump(2);
            }
            catch (...) {}
            self->DispatcherQueue().TryEnqueue([self]() {
                self->BehaviorScanBtn().IsEnabled(true);
                self->BehaviorBusy().IsActive(false);
                self->RenderBehavior();
            });
        }).detach();
    }

    void MainWindow::RenderBehavior()
    {
        using namespace horus::ui;
        auto list = BehaviorList();
        list.Children().Clear();

        // Sync Auto-Freeze toggle state without triggering Toggled write loop
        const bool af = horus::win::edr::isAutoFreezeEnabled(appDir() / L"edr_config.json");
        if (EdrAutoFreezeToggle().IsOn() != af) EdrAutoFreezeToggle().IsOn(af);

        nlohmann::json j;
        try
        {
            const auto raw = slurp(appDir() / L"behavior_audit.json");
            if (!raw.empty()) j = nlohmann::json::parse(raw);
        }
        catch (...) {}

        const auto base = horus::win::edr::loadBaseline(appDir() / L"edr_baseline.json");
        const size_t learned = j.is_object() ? j.value("learnedApps", base.apps.size()) : base.apps.size();
        const bool hasFlagged = j.is_object() && j.contains("flagged") && j["flagged"].is_array() && !j["flagged"].empty();

        if (!hasFlagged)
        {
            BehaviorStatus().Foreground(resBrush(L"HorusFaienceBrush"));
            BehaviorStatus().Text(std::wstring(T(m_lang, S_BehClean)) + std::to_wstring(learned));
        }
        else
        {
            const auto& flagged = j["flagged"];
            BehaviorStatus().Foreground(resBrush(L"HorusCarnelianBrush"));
            BehaviorStatus().Text(std::wstring(T(m_lang, S_BehFlagged)) + std::to_wstring(flagged.size()));

            for (const auto& f : flagged)
            {
                const uint32_t pid = f.value("pid", 0u);
                const std::string name = f.value("name", std::string());
                const std::string parent = f.value("parent", std::string());
                const std::string reason = f.value("reason", std::string());
                const int score = f.value("score", 0);
                const bool canFreeze = f.value("canFreeze", false);

                Border card;
                card.Background(resBrush(L"HorusSurfaceBrush"));
                card.BorderBrush(score >= 70 ? resBrush(L"HorusCarnelianBrush") : resBrush(L"HorusGoldBrush"));
                card.BorderThickness(ThicknessHelper::FromLengths(3, 0, 0, 0));
                card.CornerRadius(CornerRadiusHelper::FromUniformRadius(8));
                card.Padding(ThicknessHelper::FromLengths(10, 6, 10, 6));

                Grid row;
                ColumnDefinition c0; c0.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
                ColumnDefinition c1; c1.Width(GridLengthHelper::Auto());
                row.ColumnDefinitions().Append(c0);
                row.ColumnDefinitions().Append(c1);

                TextBlock lbl;
                lbl.Text(wide(parent) + L" → " + wide(name) + L" (PID " + std::to_wstring(pid) + L", Risk " + std::to_wstring(score) + L"/100)\n" + wide(reason));
                lbl.FontSize(12);
                lbl.TextWrapping(TextWrapping::Wrap);
                lbl.Foreground(resBrush(L"HorusTextBrush"));
                lbl.VerticalAlignment(VerticalAlignment::Center);
                row.Children().Append(lbl);

                if (canFreeze && pid > 4)
                {
                    StackPanel btns;
                    btns.Orientation(Orientation::Horizontal);
                    btns.Spacing(6);
                    Grid::SetColumn(btns, 1);

                    Button freezeBtn;
                    freezeBtn.Content(box_value(T(m_lang, S_BehFreezeBtn)));
                    freezeBtn.FontSize(11);
                    freezeBtn.Padding(ThicknessHelper::FromLengths(8, 4, 8, 4));
                    auto self = get_strong();
                    freezeBtn.Click([self, pid](IInspectable const&, RoutedEventArgs const&) {
                        if (horus::win::edr::freezeProcess(pid, true))
                        {
                            self->BehaviorStatus().Foreground(resBrush(L"HorusFaienceBrush"));
                            self->BehaviorStatus().Text(T(self->m_lang, S_BehFrozen));
                        }
                        else
                        {
                            self->RunScanner(L"--freeze-pid " + std::to_wstring(pid), [self](int code) {
                                if (code == 0)
                                {
                                    self->BehaviorStatus().Foreground(resBrush(L"HorusFaienceBrush"));
                                    self->BehaviorStatus().Text(T(self->m_lang, S_BehFrozen));
                                }
                            }, true);
                        }
                    });
                    btns.Children().Append(freezeBtn);

                    Button resumeBtn;
                    resumeBtn.Content(box_value(T(m_lang, S_BehResumeBtn)));
                    resumeBtn.FontSize(11);
                    resumeBtn.Padding(ThicknessHelper::FromLengths(8, 4, 8, 4));
                    resumeBtn.Click([self, pid](IInspectable const&, RoutedEventArgs const&) {
                        if (horus::win::edr::freezeProcess(pid, false))
                        {
                            self->BehaviorStatus().Foreground(resBrush(L"HorusFaienceBrush"));
                            self->BehaviorStatus().Text(T(self->m_lang, S_EdrResumed));
                        }
                        else
                        {
                            self->RunScanner(L"--resume-pid " + std::to_wstring(pid), [self](int) {
                                self->RenderBehavior();
                            }, true);
                        }
                    });
                    btns.Children().Append(resumeBtn);
                    row.Children().Append(btns);
                }
                card.Child(row);
                list.Children().Append(card);
            }
        }

        // Also show up to 5 latest 24/7 live EDR events recorded by horus-guard.exe
        std::vector<nlohmann::json> liveEvents;
        try
        {
            std::ifstream ef(appDir() / L"edr_events.jsonl", std::ios::binary);
            std::string line;
            while (std::getline(ef, line))
            {
                if (line.empty()) continue;
                try { auto ev = nlohmann::json::parse(line); if (ev.is_object()) liveEvents.push_back(std::move(ev)); }
                catch (...) {}
            }
        }
        catch (...) {}
        if (!liveEvents.empty())
        {
            TextBlock hdr;
            hdr.Text(T(m_lang, S_EdrLiveEvents));
            hdr.FontSize(12);
            hdr.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            hdr.Foreground(resBrush(L"HorusGoldBrush"));
            list.Children().Append(hdr);

            const size_t start = liveEvents.size() > 5 ? liveEvents.size() - 5 : 0;
            for (size_t i = liveEvents.size(); i-- > start;)
            {
                const auto& ev = liveEvents[i];
                const auto title = text3(ev["title"]);
                const std::string at = ev.value("at", std::string());
                const uint32_t pid = ev.value("pid", 0u);
                const bool frozen = ev.value("frozen", false);
                TextBlock row;
                row.Text(L"• [" + wide(at) + L"] " + title[m_lang] + (frozen ? L" (FROZEN PID " + std::to_wstring(pid) + L")" : L""));
                row.FontSize(11.5);
                row.TextWrapping(TextWrapping::Wrap);
                row.Foreground(resBrush(L"HorusText2Brush"));
                list.Children().Append(row);
            }
        }
    }

    void MainWindow::OnHardenRdp(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { ApplyHardeningAction(L"disable-rdp"); }
    void MainWindow::OnHardenSmb(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { ApplyHardeningAction(L"disable-smbv1"); }
    void MainWindow::OnHardenCfa(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { ApplyHardeningAction(L"enable-cfa"); }
    void MainWindow::OnHardenPua(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { ApplyHardeningAction(L"enable-pua"); }

    void MainWindow::ApplyHardeningAction(std::wstring action)
    {
        // the first press says what may stop working; only a second press on the same setting changes it
        if (m_hardenAsked != action)
        {
            using namespace horus::ui;
            const auto* h = horus::fix::hardening(winrt::to_string(action));
            if (!h) return;
            m_hardenAsked = action;
            HardenStatus().Foreground(brush(0xE5, 0xA9, 0x3B));
            HardenStatus().Text(wide(m_lang == EN ? h->effect.en : m_lang == AR ? h->effect.ar : h->effect.eg) + L"\n" + T(m_lang, S_HardenAsk));
            HardenStatus().StartBringIntoView();
            return;
        }
        m_hardenAsked.clear();
        HardenRdpBtn().IsEnabled(false);
        HardenSmbBtn().IsEnabled(false);
        HardenCfaBtn().IsEnabled(false);
        HardenPuaBtn().IsEnabled(false);
        auto self = get_strong();
        RunScanner(L"--harden " + action, [self](int code) {
            using namespace horus::ui;
            self->HardenRdpBtn().IsEnabled(true);
            self->HardenSmbBtn().IsEnabled(true);
            self->HardenCfaBtn().IsEnabled(true);
            self->HardenPuaBtn().IsEnabled(true);
            self->HardenStatus().Foreground(code == 0 ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusCarnelianBrush"));
            self->HardenStatus().Text(T(self->m_lang, code == 0 ? S_HardenOk : S_HardenFail));
            if (code == 0)
            {
                self->RunScanner(L"--posture", [self](int) { self->RenderPosture(); });
            }
        }, true);
    }

    void MainWindow::OnPostureScan(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        PostureScanBtn().IsEnabled(false);
        PostureBusy().IsActive(true);
        auto self = get_strong();
        RunScanner(L"--posture", [self](int) {
            self->PostureScanBtn().IsEnabled(true);
            self->PostureBusy().IsActive(false);
            self->RenderPosture();
        });
    }

    void MainWindow::RenderPosture()
    {
        using namespace horus::ui;
        auto list = PostureList();
        list.Children().Clear();
        nlohmann::json j;
        try
        {
            const auto raw = slurp(appDir() / L"posture.json");
            if (!raw.empty()) j = nlohmann::json::parse(raw);
        }
        catch (...) {}
        if (!j.is_object() || !j.contains("checks") || !j["checks"].is_array())
        {
            PostureScoreText().Text(L"");
            return;
        }
        const int score = j.value("score", 0);
        const int total = j.value("total", 10);
        const std::string build = j.value("build", std::string());
        const bool win10Eol = j.value("win10Eol", false);
        std::wstring hdr = std::wstring(T(m_lang, S_PostureScore)) + std::to_wstring(score) + L" / " + std::to_wstring(total);
        if (!build.empty()) hdr += L"  (Build " + wide(build) + L")";
        if (win10Eol) hdr += L"\n" + std::wstring(T(m_lang, S_PostureWin10Eol));
        PostureScoreText().Text(hdr);
        PostureScoreText().Foreground(win10Eol || score < 6 ? resBrush(L"HorusCarnelianBrush") : resBrush(L"HorusFaienceBrush"));

        auto labelFor = [&](const std::string& id) -> const wchar_t* {
            if (id == "rdp") return T(m_lang, S_PostureRdp);
            if (id == "smbv1") return T(m_lang, S_PostureSmb1);
            if (id == "smb_signing") return T(m_lang, S_PostureSmbSign);
            if (id == "lsa_ppl") return T(m_lang, S_PostureLsa);
            if (id == "driver_blocklist") return T(m_lang, S_PostureDrvBlk);
            if (id == "hvci") return T(m_lang, S_PostureHvci);
            if (id == "llmnr") return T(m_lang, S_PostureLlmnr);
            if (id == "webclient") return T(m_lang, S_PostureWebCli);
            if (id == "wsh") return T(m_lang, S_PostureWsh);
            if (id == "cfa") return T(m_lang, S_PostureCfa);
            return L"";
        };

        const auto undoFor = [&](const std::string& action) -> std::string {
            return !action.empty() && j.contains("undo") && j["undo"].is_object() ? j["undo"].value(action, std::string()) : std::string();
        };
        const auto undoButton = [&](const std::string& entry) {
            Button b;
            b.Content(box_value(T(m_lang, S_FixUndo)));
            b.FontSize(11);
            b.Padding(ThicknessHelper::FromLengths(10, 4, 10, 4));
            Grid::SetColumn(b, 1);
            auto self = get_strong();
            b.Click([self, entry](IInspectable const&, RoutedEventArgs const&) {
                self->RunScanner(L"--undo " + wide(entry), [self](int code) {
                    self->HardenStatus().Foreground(code == 0 ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusCarnelianBrush"));
                    self->HardenStatus().Text(T(self->m_lang, code == 0 ? S_HardenUndone : S_HardenUndoFail));
                    self->RunScanner(L"--posture", [self](int) { self->RenderPosture(); });
                }, true);
            });
            return b;
        };

        for (const auto& c : j["checks"])
        {
            const std::string id = c.value("id", std::string());
            const bool ok = c.value("ok", false);
            const std::string action = c.value("action", std::string());

            Border card;
            card.Background(resBrush(L"HorusSurfaceBrush"));
            card.BorderBrush(ok ? resBrush(L"HorusFaienceBrush") : resBrush(L"HorusCarnelianBrush"));
            card.BorderThickness(ThicknessHelper::FromLengths(3, 0, 0, 0));
            card.CornerRadius(CornerRadiusHelper::FromUniformRadius(8));
            card.Padding(ThicknessHelper::FromLengths(10, 6, 10, 6));

            Grid row;
            ColumnDefinition c0; c0.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
            ColumnDefinition c1; c1.Width(GridLengthHelper::Auto());
            row.ColumnDefinitions().Append(c0);
            row.ColumnDefinitions().Append(c1);

            TextBlock lbl;
            lbl.Text(std::wstring(labelFor(id)) + L"  •  " + T(m_lang, ok ? S_PostureOk : S_PostureWeak));
            lbl.FontSize(12);
            lbl.TextWrapping(TextWrapping::Wrap);
            lbl.Foreground(ok ? resBrush(L"HorusTextBrush") : resBrush(L"HorusCarnelianBrush"));
            lbl.VerticalAlignment(VerticalAlignment::Center);
            row.Children().Append(lbl);

            if (!ok && !action.empty())
            {
                Button fixBtn;
                fixBtn.Content(box_value(T(m_lang, S_PostureFixBtn)));
                fixBtn.FontSize(11);
                fixBtn.Padding(ThicknessHelper::FromLengths(10, 4, 10, 4));
                Grid::SetColumn(fixBtn, 1);
                auto self = get_strong();
                std::wstring wact = wide(action);
                fixBtn.Click([self, wact](IInspectable const&, RoutedEventArgs const&) {
                    self->ApplyHardeningAction(wact);
                });
                row.Children().Append(fixBtn);
            }
            else if (const std::string undoId = undoFor(action); ok && !undoId.empty()) row.Children().Append(undoButton(undoId));
            card.Child(row);
            list.Children().Append(card);
        }
        // a change with no check of its own in the list above
        if (const std::string undoId = undoFor("enable-pua"); !undoId.empty())
        {
            StackPanel line;
            line.Orientation(Orientation::Horizontal);
            line.Spacing(10);
            TextBlock lbl;
            lbl.Text(T(m_lang, S_HardenPuaBtn));
            lbl.FontSize(12);
            lbl.Foreground(resBrush(L"HorusTextBrush"));
            lbl.VerticalAlignment(VerticalAlignment::Center);
            line.Children().Append(lbl);
            line.Children().Append(undoButton(undoId));
            list.Children().Append(line);
        }
    }

    void MainWindow::OnCheckUpdate(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_updateBusy) return;
        m_updateBusy = true;
        m_updateState = 1;
        m_updateVersion.clear();
        m_updatePath.clear();
        RenderUpdateBanner();
        auto self = get_strong();
        RunScanner(L"--check-update", [self](int) {
            self->m_updateBusy = false;
            nlohmann::json j;
            try
            {
                const auto raw = slurp(appDir() / L"update.json");
                if (!raw.empty()) j = nlohmann::json::parse(raw);
            }
            catch (...) {}
            if (!j.is_object())
            {
                self->m_updateState = 6;
            }
            else if (j.value("available", false))
            {
                self->m_updateVersion = wide(j.value("version", std::string()));
                self->m_updateState = 3;
            }
            else if (j.value("why", std::string()) == "no newer version")
            {
                self->m_updateState = 2;
            }
            else
            {
                self->m_updateState = 6;
            }
            self->RenderUpdateBanner();
        });
    }

    void MainWindow::OnUpdateAction(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_updateBusy) return;
        if (m_updateState == 3)
        {
            m_updateBusy = true;
            m_updateState = 4;
            RenderUpdateBanner();
            auto self = get_strong();
            RunScanner(L"--download-update", [self](int code) {
                self->m_updateBusy = false;
                nlohmann::json j;
                try
                {
                    const auto raw = slurp(appDir() / L"update_dl.json");
                    if (!raw.empty()) j = nlohmann::json::parse(raw);
                }
                catch (...) {}
                if (code == 0 && j.is_object() && j.value("ok", false))
                {
                    self->m_updatePath = wide(j.value("path", std::string()));
                    self->m_updateState = 5;
                }
                else
                {
                    self->m_updateState = 6;
                }
                self->RenderUpdateBanner();
            });
        }
        else if (m_updateState == 5 && !m_updatePath.empty())
        {
            if (HWND g = FindWindowExW(HWND_MESSAGE, nullptr, L"HorusShieldGuard", nullptr)) PostMessageW(g, WM_CLOSE, 0, 0);
            ShellExecuteW(nullptr, L"open", m_updatePath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            this->Close();
        }
    }

    void MainWindow::OnUpdateClose(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_updateBusy) return;
        m_updateState = 0;
        RenderUpdateBanner();
    }

    void MainWindow::RenderUpdateBanner()
    {
        using namespace horus::ui;
        UpdateButton().IsEnabled(!m_updateBusy);
        UpdateBusy().IsActive(m_updateBusy);
        if (m_updateState == 0)
        {
            UpdateBanner().Visibility(Visibility::Collapsed);
            return;
        }
        UpdateBanner().Visibility(Visibility::Visible);
        UpdateActionBtn().Visibility(Visibility::Collapsed);
        if (m_updateState == 1)
        {
            UpdateText().Text(T(m_lang, S_UpdateChecking));
        }
        else if (m_updateState == 2)
        {
            UpdateText().Text(std::wstring(T(m_lang, S_UpdateUpToDate)) + wide(horus::update::kVersion));
        }
        else if (m_updateState == 3)
        {
            UpdateText().Text(std::wstring(T(m_lang, S_UpdateAvailable)) + m_updateVersion + L"  (v" + wide(horus::update::kVersion) + L")");
            UpdateActionBtn().Content(box_value(T(m_lang, S_UpdateDownloadBtn)));
            UpdateActionBtn().Visibility(Visibility::Visible);
        }
        else if (m_updateState == 4)
        {
            UpdateText().Text(T(m_lang, S_UpdateDownloading));
        }
        else if (m_updateState == 5)
        {
            UpdateText().Text(T(m_lang, S_UpdateReady));
            UpdateActionBtn().Content(box_value(T(m_lang, S_UpdateInstallBtn)));
            UpdateActionBtn().Visibility(Visibility::Visible);
        }
        else
        {
            UpdateText().Text(T(m_lang, S_UpdateFailed));
        }
    }

    void MainWindow::OnLiveNetScan(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_liveBusy) return;
        m_liveBusy = true;
        LiveBusy().IsActive(true);
        LiveScanButton().IsEnabled(false);
        auto self = get_strong();
        RunScanner(L"--net-live", [self](int) {
            self->m_liveBusy = false;
            self->LiveBusy().IsActive(false);
            self->LiveScanButton().IsEnabled(true);
            self->RenderLiveNet();
        });
    }

    void MainWindow::RenderLiveNet()
    {
        using namespace horus::ui;
        auto portsList = LivePortsList();
        auto appsList = LiveAppsList();
        portsList.Children().Clear();
        appsList.Children().Clear();

        nlohmann::json j;
        bool loaded = false;
        try
        {
            const auto raw = slurp(appDir() / L"live_net.json");
            if (!raw.empty()) { j = nlohmann::json::parse(raw); loaded = j.is_object(); }
        }
        catch (...) {}

        if (!loaded)
        {
            TextBlock empty;
            empty.Text(T(m_lang, S_LiveEmpty));
            empty.Foreground(resBrush(L"HorusMutedBrush"));
            appsList.Children().Append(empty);
            return;
        }

        // 1. Open Listening Ports (0.0.0.0)
        if (j.contains("listening") && j["listening"].is_array() && !j["listening"].empty())
        {
            TextBlock ph;
            ph.Text(T(m_lang, S_LivePortsTitle));
            ph.FontSize(14);
            ph.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            ph.Foreground(resBrush(L"HorusGoldBrush"));
            portsList.Children().Append(ph);
            for (const auto& p : j["listening"])
            {
                const int port = p.value("port", 0);
                const std::string proc = p.value("process", std::string());
                const bool risky = p.value("risky", false);
                Border b;
                b.Background(resBrush(L"HorusSurfaceBrush"));
                b.BorderBrush(risky ? resBrush(L"HorusCarnelianBrush") : resBrush(L"HorusBorderBrush"));
                b.BorderThickness(ThicknessHelper::FromLengths(3, 0, 0, 0));
                b.CornerRadius(CornerRadiusHelper::FromUniformRadius(8));
                b.Padding(ThicknessHelper::FromLengths(12, 6, 12, 6));
                TextBlock t;
                std::wstring line = L"0.0.0.0:" + std::to_wstring(port) + L"  •  " + wide(proc);
                if (risky) line += L"  [" + std::wstring(T(m_lang, S_RiskyPortBadge)) + L"]";
                t.Text(line);
                t.FontSize(12);
                t.Foreground(risky ? resBrush(L"HorusCarnelianBrush") : resBrush(L"HorusText2Brush"));
                b.Child(t);
                portsList.Children().Append(b);
            }
        }

        // 2. Active Outbound Apps + 1-Click Firewall Block/Unblock
        if (j.contains("apps") && j["apps"].is_array())
        {
            TextBlock ah;
            ah.Text(std::wstring(T(m_lang, S_LiveAppsTitle)) + L" (" + std::to_wstring(j["apps"].size()) + L")");
            ah.FontSize(14);
            ah.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            ah.Foreground(resBrush(L"HorusGoldBrush"));
            appsList.Children().Append(ah);
            for (const auto& a : j["apps"])
            {
                const std::string name = a.value("name", std::string());
                const std::string path = a.value("path", std::string());
                const bool blocked = a.value("blocked", false);
                std::wstring remStr;
                if (a.contains("remotes") && a["remotes"].is_array())
                    for (const auto& r : a["remotes"]) if (r.is_string()) remStr += (remStr.empty() ? L"" : L", ") + wide(r.get<std::string>());

                Border card;
                card.Background(resBrush(L"HorusSurfaceBrush"));
                card.BorderBrush(blocked ? resBrush(L"HorusCarnelianBrush") : resBrush(L"HorusBorderBrush"));
                card.BorderThickness(ThicknessHelper::FromLengths(4, 0, 0, 0));
                card.CornerRadius(CornerRadiusHelper::FromUniformRadius(12));
                card.Padding(ThicknessHelper::FromLengths(14, 10, 14, 10));

                Grid row;
                row.FlowDirection(m_lang == EN ? FlowDirection::LeftToRight : FlowDirection::RightToLeft);
                ColumnDefinition c0, c1;
                c0.Width(GridLengthHelper::FromValueAndType(1, GridUnitType::Star));
                c1.Width(GridLengthHelper::Auto());
                row.ColumnDefinitions().Append(c0);
                row.ColumnDefinitions().Append(c1);

                StackPanel info;
                info.Spacing(3);
                if (blocked)
                {
                    TextBlock bd;
                    bd.Text(T(m_lang, S_BlockedBadge));
                    bd.FontSize(11);
                    bd.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
                    bd.Foreground(resBrush(L"HorusCarnelianBrush"));
                    info.Children().Append(bd);
                }
                TextBlock nm;
                nm.Text(wide(name));
                nm.FontSize(14);
                nm.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
                nm.Foreground(resBrush(L"HorusTextBrush"));
                info.Children().Append(nm);
                if (!remStr.empty())
                {
                    TextBlock rt;
                    rt.Text(bidiLtr(remStr));
                    rt.FontSize(11);
                    rt.TextWrapping(TextWrapping::Wrap);
                    rt.Foreground(resBrush(L"HorusMutedBrush"));
                    info.Children().Append(rt);
                }
                Grid::SetColumn(info, 0);
                row.Children().Append(info);

                if (!path.empty())
                {
                    Button btn;
                    btn.Content(box_value(T(m_lang, blocked ? S_UnblockBtn : S_BlockBtn)));
                    btn.Style(Application::Current().Resources().Lookup(box_value(L"SecondaryLapisButtonStyle")).as<Style>());
                    btn.Padding(ThicknessHelper::FromLengths(12, 6, 12, 6));
                    btn.FontSize(12);
                    btn.VerticalAlignment(VerticalAlignment::Center);
                    const std::wstring wpath = wide(path);
                    auto self = get_strong();
                    btn.Click([self, wpath, blocked](IInspectable const&, RoutedEventArgs const&) {
                        const std::wstring cmd = (blocked ? L"--unblock-app \"" : L"--block-app \"") + wpath + L"\"";
                        self->RunScanner(cmd, [self](int) { self->OnLiveNetScan(nullptr, nullptr); }, true);
                    });
                    Grid::SetColumn(btn, 1);
                    row.Children().Append(btn);
                }
                card.Child(row);
                appsList.Children().Append(card);
            }
        }
    }

    void MainWindow::OnGuard(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (!m_ready) return;
        wchar_t exe[MAX_PATH];
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        const std::wstring guard = (fs::path(exe).parent_path() / L"horus-guard.exe").wstring();
        if (Packaged())
        {
            GuardStartup(GuardSwitch().IsOn(), guard);
            RenderTools();
            return;
        }
        HKEY k = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_SET_VALUE, &k) != ERROR_SUCCESS) return;
        if (GuardSwitch().IsOn())
        {
            // the person turned the guard on: it starts now and with Windows (their own Run key, no administrator prompt)
            const std::wstring cmd = L"\"" + guard + L"\"";
            RegSetValueExW(k, L"Horus Shield guard", 0, REG_SZ, reinterpret_cast<const BYTE*>(cmd.c_str()), static_cast<DWORD>((cmd.size() + 1) * sizeof(wchar_t)));
            RegCloseKey(k);
            ShellExecuteW(nullptr, L"open", guard.c_str(), nullptr, nullptr, SW_HIDE);
        }
        else
        {
            RegDeleteValueW(k, L"Horus Shield guard");
            RegCloseKey(k);
            if (HWND g = FindWindowExW(HWND_MESSAGE, nullptr, L"HorusShieldGuard", nullptr)) PostMessageW(g, WM_CLOSE, 0, 0);
        }
        RenderTools();
        RenderGuardLog();
    }

    void MainWindow::OnGuardLogRefresh(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { RenderGuardLog(); }
    void MainWindow::OnFilterAll(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { m_filter = 0; Render(); }
    void MainWindow::OnFilterHigh(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { m_filter = 1; Render(); }
    void MainWindow::OnFilterMed(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { m_filter = 2; Render(); }
    void MainWindow::OnFilterLow(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { m_filter = 3; Render(); }

    void MainWindow::RenderGuardLog()
    {
        using namespace horus::ui;
        auto list = GuardLogList();
        list.Children().Clear();
        list.FlowDirection(m_lang == EN ? FlowDirection::LeftToRight : FlowDirection::RightToLeft);

        struct LogRow { std::wstring at, sev, title, body; };
        std::vector<LogRow> rows;
        try
        {
            std::ifstream f(appDir() / L"guard.log", std::ios::binary);
            std::string ln;
            while (std::getline(f, ln))
            {
                if (ln.empty()) continue;
                try
                {
                    const auto j = nlohmann::json::parse(ln);
                    const auto title = text3(j["title"]);
                    const auto body = text3(j["body"]);
                    rows.push_back({
                        localTime(wide(j.value("at", std::string()))),
                        wide(j.value("sev", std::string())),
                        title[m_lang],
                        body[m_lang]
                    });
                }
                catch (...) {}
            }
        }
        catch (...) {}

        if (rows.empty())
        {
            TextBlock empty;
            empty.Text(T(m_lang, S_GuardLogEmpty));
            empty.FontSize(12);
            empty.Foreground(resBrush(L"HorusMutedBrush"));
            list.Children().Append(empty);
            return;
        }

        const size_t start = rows.size() > 8 ? rows.size() - 8 : 0;
        for (size_t i = rows.size(); i-- > start; )
        {
            const auto& r = rows[i];
            const bool crit = r.sev == L"crit", high = r.sev == L"high", med = r.sev == L"med";
            auto accent = crit ? resBrush(L"HorusCarnelianBrush") : high ? brush(0xE5, 0xA9, 0x3B) : med ? resBrush(L"HorusGoldBrush") : resBrush(L"HorusFaienceBrush");
            Border row;
            row.Background(resBrush(L"HorusSurfaceBrush"));
            row.BorderBrush(accent);
            row.BorderThickness(ThicknessHelper::FromLengths(3, 0, 0, 0));
            row.CornerRadius(CornerRadiusHelper::FromUniformRadius(8));
            row.Padding(ThicknessHelper::FromLengths(10, 6, 10, 6));
            StackPanel sp;
            sp.Spacing(2);
            TextBlock head;
            head.Text(r.at.empty() ? r.title : (r.at + L"  •  " + r.title));
            head.FontSize(12);
            head.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            head.Foreground(resBrush(L"HorusTextBrush"));
            head.TextWrapping(TextWrapping::Wrap);
            sp.Children().Append(head);
            if (!r.body.empty())
            {
                TextBlock bd;
                bd.Text(r.body);
                bd.FontSize(11);
                bd.Foreground(resBrush(L"HorusText2Brush"));
                bd.TextWrapping(TextWrapping::Wrap);
                sp.Children().Append(bd);
            }
            row.Child(sp);
            list.Children().Append(row);
        }
    }

    bool MainWindow::Packaged()
    {
        UINT32 n = 0;
        return GetCurrentPackageFullName(&n, nullptr) != APPMODEL_ERROR_NO_PACKAGE;
    }

    winrt::fire_and_forget MainWindow::GuardInit()
    {
        auto self = get_strong();
        try
        {
            auto task = co_await Windows::ApplicationModel::StartupTask::GetAsync(L"HorusShieldGuard");
            const auto st = task.State();
            const bool on = st == Windows::ApplicationModel::StartupTaskState::Enabled || st == Windows::ApplicationModel::StartupTaskState::EnabledByPolicy;
            const bool ready = self->m_ready;
            self->m_ready = false;   // setting the switch here is not the person's choice
            self->GuardSwitch().IsOn(on);
            self->m_ready = ready;
        }
        catch (...) {}
    }

    winrt::fire_and_forget MainWindow::GuardStartup(bool on, std::wstring guard)
    {
        auto self = get_strong();
        using Windows::ApplicationModel::StartupTask;
        using Windows::ApplicationModel::StartupTaskState;
        try
        {
            auto task = co_await StartupTask::GetAsync(L"HorusShieldGuard");
            if (on)
            {
                const auto st = co_await task.RequestEnableAsync();
                if (st == StartupTaskState::Enabled || st == StartupTaskState::EnabledByPolicy)
                    ShellExecuteW(nullptr, L"open", guard.c_str(), nullptr, nullptr, SW_HIDE);
                else
                {
                    // turned off in Windows Settings or by policy: the switch shows what Windows decided
                    self->m_ready = false;
                    self->GuardSwitch().IsOn(false);
                    self->m_ready = true;
                }
            }
            else
            {
                task.Disable();
                if (HWND g = FindWindowExW(HWND_MESSAGE, nullptr, L"HorusShieldGuard", nullptr)) PostMessageW(g, WM_CLOSE, 0, 0);
            }
        }
        catch (...) {}
    }

    void MainWindow::OnKids(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (!m_ready) return;
        m_kids = KidsSwitch().IsOn();
        SaveLanguage();
    }

    void MainWindow::RunScanner(std::wstring args, std::function<void(int)> done, bool elevated)
    {
        wchar_t exe[MAX_PATH];
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        const std::wstring scanner = (fs::path(exe).parent_path() / L"horus-scan.exe").wstring();
        auto dq = DispatcherQueue();
        std::thread([dq, scanner, args, done, elevated] {
            SHELLEXECUTEINFOW sei{};
            sei.cbSize = sizeof sei;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
            sei.lpVerb = elevated ? L"runas" : L"open";   // as the person; Windows' prompt only for a fix to all users' settings
            sei.lpFile = scanner.c_str();
            sei.lpParameters = args.c_str();
            sei.nShow = SW_HIDE;
            int code = -1;
            if (ShellExecuteExW(&sei) && sei.hProcess)
            {
                WaitForSingleObject(sei.hProcess, INFINITE);
                DWORD c = 1;
                GetExitCodeProcess(sei.hProcess, &c);
                CloseHandle(sei.hProcess);
                code = static_cast<int>(c);
            }
            dq.TryEnqueue([done, code] { done(code); });
        }).detach();
    }

    void MainWindow::OnBait(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        BaitButton().IsEnabled(false);
        auto self = get_strong();
        RunScanner(L"--place-bait", [self](int code) {
            self->m_baitFailed = code != 0;
            try { self->m_baitPath = wide(nlohmann::json::parse(slurp(appDir() / L"bait.json")).value("path", std::string())); } catch (...) {}
            self->RenderTools();
        });
    }

    void MainWindow::OnHelpOffline(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        ShellExecuteW(nullptr, L"open", L"ms-settings:network-airplanemode", nullptr, nullptr, SW_SHOWNORMAL);
    }

    void MainWindow::OnHelpEvidence(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_helpBusy) return;
        wchar_t* p = nullptr;
        std::wstring desk;
        if (SHGetKnownFolderPath(FOLDERID_Desktop, 0, nullptr, &p) == S_OK) desk = p;
        CoTaskMemFree(p);
        if (desk.empty()) { m_helpState = 2; RenderTools(); return; }
        // the scanner reads its arguments in the ANSI code page: give it the short (8.3) form of a non-English user folder
        wchar_t shortPath[MAX_PATH];
        const DWORD n = GetShortPathNameW(desk.c_str(), shortPath, MAX_PATH);
        const std::wstring arg = (n > 0 && n < MAX_PATH) ? std::wstring(shortPath, n) : desk;
        m_helpBusy = true;
        m_helpState = 0;
        RenderTools();
        auto self = get_strong();
        RunScanner(L"--no-save --evidence \"" + arg + L"\"", [self, desk](int code) {
            self->m_helpBusy = false;
            // the newest HorusShield-evidence-* folder on the Desktop is the one just made
            std::error_code ec;
            fs::path best;
            for (const auto& e : fs::directory_iterator(desk, ec))
                if (e.is_directory(ec) && e.path().filename().wstring().rfind(L"HorusShield-evidence-", 0) == 0 && e.path().filename() > best.filename()) best = e.path();
            if (code == 0 && !best.empty() && fs::exists(best / L"manifest.sha256", ec)) { self->m_helpState = 1; self->m_evidence = best.wstring(); }
            else self->m_helpState = 2;
            self->m_report = loadNewest();   // the pack's scan is also the newest report
            self->Render();
            self->RenderTools();
        });
    }

    void MainWindow::OnHelpOpen(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (!m_evidence.empty()) ShellExecuteW(nullptr, L"open", m_evidence.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }

    void MainWindow::FixAction(std::wstring key, horus::fix::Action a, bool undo)
    {
        m_fixState[key] = 2;
        Render();
        std::wstring args;
        if (undo) args = L"--undo " + wide(m_fixId[key]);
        else
        {
            const std::string where = a.where.hive + "\\" + a.where.subkey + (a.where.wow32 ? " (32-bit)" : "");
            args = L"--fix-run \"" + wide(where) + L"\" \"" + wide(a.value) + L"\"";
        }
        auto self = get_strong();
        RunScanner(args, [self, key, a, undo](int code) {
            if (undo) { self->m_fixState[key] = code == 0 ? 5 : 3; self->Render(); return; }
            // the journal's newest entry for this value is the one just made
            self->m_fixState[key] = 4;
            try
            {
                const auto j = nlohmann::json::parse(slurp(appDir() / L"journal.json"));
                for (auto it = j.rbegin(); it != j.rend(); ++it)
                    if ((*it).value("value", std::string()) == a.value && !(*it).value("undone", true))
                    {
                        self->m_fixId[key] = (*it).value("id", std::string());
                        self->m_fixRp[key] = (*it).value("restorePoint", false);
                        if (code == 0) self->m_fixState[key] = 3;
                        break;
                    }
            }
            catch (...) {}
            self->Render();
        }, a.admin);
    }

    void MainWindow::RenderTools()
    {
        using namespace horus::ui;
        const bool guardOn = GuardSwitch().IsOn();
        auto res = Application::Current().Resources();
        SidebarGuardDot().Fill(res.Lookup(box_value(guardOn ? L"HorusFaienceBrush" : L"HorusMutedBrush")).as<Media::Brush>());
        SidebarGuardText().Text(T(m_lang, guardOn ? S_SidebarGuardOn : S_SidebarGuardOff));
        BaitButton().IsEnabled(true);
        BaitText().Text(m_baitFailed ? std::wstring(T(m_lang, S_BaitFailed))
                        : !m_baitPath.empty() ? std::wstring(T(m_lang, S_BaitPlaced)) + m_baitPath
                        : std::wstring(T(m_lang, S_BaitText)));
        HelpBusy().IsActive(m_helpBusy);
        HelpEvidence().IsEnabled(!m_helpBusy);
        HelpOpen().IsEnabled(m_helpState == 1);
        HelpStatus().Text(m_helpBusy ? std::wstring(T(m_lang, S_HelpWorking))
                          : m_helpState == 1 ? std::wstring(T(m_lang, S_HelpDone)) + m_evidence
                          : m_helpState == 2 ? std::wstring(T(m_lang, S_HelpFailed)) : std::wstring());
    }


    void MainWindow::ShowPage(int page)
    {
        m_page = page;
        PcPage().Visibility(page == 0 ? Visibility::Visible : Visibility::Collapsed);
        MsgPage().Visibility(page == 1 ? Visibility::Visible : Visibility::Collapsed);
        LinkPage().Visibility(page == 2 ? Visibility::Visible : Visibility::Collapsed);
        HelpPage().Visibility(page == 3 ? Visibility::Visible : Visibility::Collapsed);
        NetPage().Visibility(page == 4 ? Visibility::Visible : Visibility::Collapsed);
        ShieldPage().Visibility(page == 5 ? Visibility::Visible : Visibility::Collapsed);
        // the open sidebar item in Electrum Gold with full hover/pressed contrast, the others in Lapis
        auto res = Application::Current().Resources();
        auto activeStyle = res.Lookup(box_value(L"PrimaryGoldButtonStyle")).as<Style>();
        auto idleStyle = res.Lookup(box_value(L"SecondaryLapisButtonStyle")).as<Style>();
        auto paint = [&](Button const& b, bool on) {
            b.Style(on ? activeStyle : idleStyle);
            setGoldHover(b, on, m_light);
            b.CornerRadius(CornerRadiusHelper::FromUniformRadius(12));
        };
        paint(TabPc(), page == 0);
        paint(TabShield(), page == 5);
        paint(TabNet(), page == 4);
        paint(TabMsg(), page == 1);
        paint(TabLink(), page == 2);
        paint(TabHelp(), page == 3);
        if (page == 1) MsgBox().Focus(FocusState::Programmatic);
        if (page == 2) LinkBox().Focus(FocusState::Programmatic);
    }

    std::shared_ptr<const horus::intel::Pack> MainWindow::Pack()
    {
        std::lock_guard<std::mutex> g(m_packLock);
        if (!m_pack) m_pack = std::make_shared<const horus::intel::Pack>(horus::win::intel::loadCached());   // verified again on every load
        return m_pack;
    }

    void MainWindow::OnPasteLink(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // a picture on the clipboard (a screenshot of a code) is read as a QR code; otherwise the text is pasted
        if (IsClipboardFormatAvailable(CF_DIB) && OpenClipboard(nullptr))
        {
            std::vector<uint8_t> bmp;
            if (HANDLE h = GetClipboardData(CF_DIB))
            {
                const SIZE_T n = GlobalSize(h);
                if (const auto* p = static_cast<const uint8_t*>(GlobalLock(h)))
                {
                    if (n >= sizeof(BITMAPINFOHEADER))
                    {
                        // a DIB is a .bmp file without its 14-byte file header: add it so WIC can read it
                        const auto* bi = reinterpret_cast<const BITMAPINFOHEADER*>(p);
                        DWORD colors = bi->biClrUsed ? bi->biClrUsed : (bi->biBitCount <= 8 ? (1u << bi->biBitCount) : 0u);
                        DWORD off = 14 + bi->biSize + colors * 4 + ((bi->biCompression == BI_BITFIELDS && bi->biSize == sizeof(BITMAPINFOHEADER)) ? 12 : 0);
                        BITMAPFILEHEADER fh{};
                        fh.bfType = 0x4D42;
                        fh.bfSize = static_cast<DWORD>(14 + n);
                        fh.bfOffBits = off;
                        bmp.resize(14 + n);
                        memcpy(bmp.data(), &fh, 14);
                        memcpy(bmp.data() + 14, p, n);
                    }
                    GlobalUnlock(h);
                }
            }
            CloseClipboard();
            if (!bmp.empty())
            {
                std::vector<uint8_t> grey;
                int w = 0, hgt = 0;
                const bool read = horus::win::loadGreyFromMemory(bmp, grey, w, hgt);
                CheckQr(std::move(grey), w, hgt, read);
                return;
            }
        }
        auto view = Windows::ApplicationModel::DataTransfer::Clipboard::GetContent();
        if (!view.Contains(Windows::ApplicationModel::DataTransfer::StandardDataFormats::Text())) return;
        auto self = get_strong();
        view.GetTextAsync().Completed([self](auto const& op, auto) {
            try { const auto t = op.GetResults(); self->DispatcherQueue().TryEnqueue([self, t] { self->LinkBox().Text(t); }); } catch (...) {}
        });
    }

    void MainWindow::OnCheckLink(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_linkBusy) return;
        const std::wstring w{ LinkBox().Text() };
        const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
        std::string u(static_cast<size_t>(n > 0 ? n : 0), '\0');
        if (n > 0) WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), u.data(), n, nullptr, nullptr);
        CheckLink(u);
    }

    void MainWindow::OnClearLink(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_linkBusy) return;
        LinkBox().Text(L"");
        m_linkChecked = false;
        m_qrState = 0;
        RenderLink();
        LinkBox().Focus(FocusState::Programmatic);
    }

    void MainWindow::OnLinkKeyDown(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Input::KeyRoutedEventArgs const& e)
    {
        if (e.Key() == Windows::System::VirtualKey::Enter)
        {
            e.Handled(true);
            OnCheckLink(nullptr, nullptr);
        }
    }

    void MainWindow::OnLinkOnline(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (!m_ready) return;
        m_online = LinkOnline().IsOn();
        SaveLanguage();
    }

    void MainWindow::OnQrPicture(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_linkBusy) return;
        // the classic Open dialog: the person picks the picture; it is read here and sent nowhere
        wchar_t file[MAX_PATH] = L"";
        std::wstring filter = std::wstring(horus::ui::T(m_lang, horus::ui::S_QrPictures)) + L" (png, jpg, bmp, gif, webp, heic)";
        filter.push_back(L'\0');
        filter += L"*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.tif;*.tiff;*.webp;*.heic";
        filter.push_back(L'\0');
        filter.push_back(L'\0');
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof ofn;
        ofn.hwndOwner = GetActiveWindow();
        ofn.lpstrFilter = filter.c_str();
        ofn.lpstrFile = file;
        ofn.nMaxFile = MAX_PATH;
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if (!GetOpenFileNameW(&ofn)) return;
        std::vector<uint8_t> grey;
        int w = 0, h = 0;
        const bool read = horus::win::loadGrey(file, grey, w, h);
        CheckQr(std::move(grey), w, h, read);
    }

    void MainWindow::CheckQr(std::vector<uint8_t> grey, int width, int height, bool read)
    {
        m_qrState = 0;
        if (!read) { m_qrState = 3; m_linkChecked = false; RenderLink(); return; }
        const std::string raw = horus::qr::decode(grey, width, height);
        if (raw.empty()) { m_qrState = 2; m_linkChecked = false; RenderLink(); return; }
        m_qr = horus::qr::classify(raw);
        if (m_qr.kind == horus::qr::Kind::Link)
        {
            // a web link: shown in the box and judged by the same link check, nothing opened unless online is on
            LinkBox().Text(wide(m_qr.link));
            CheckLink(m_qr.link);
            return;
        }
        m_qrState = 1;
        m_linkChecked = false;
        RenderLink();
    }

    void MainWindow::CheckLink(std::string const& u)
    {
        if (m_linkBusy) return;
        m_qrState = 0;
        m_linkBusy = true;
        RenderLink();
        // reading and checking the pack (about 12 MB) takes a moment the first time, and online asks the network: off the UI thread
        auto self = get_strong();
        const bool online = m_online;
        std::thread([self, u, online] {
            static const horus::win::WinNet net;
            auto r = std::make_shared<horus::url::Result>(horus::url::check(u, *self->Pack(), online ? &net : nullptr));
            self->DispatcherQueue().TryEnqueue([self, r] {
                self->m_link = *r;
                self->m_linkChecked = true;
                self->m_linkBusy = false;
                self->RenderLink();
            });
        }).detach();
    }

    void MainWindow::RenderLink()
    {
        using namespace horus::ui;
        LinkBusy().IsActive(m_linkBusy);
        LinkCheckButton().IsEnabled(!m_linkBusy);
        auto box = LinkResult();
        box.Children().Clear();
        if (!m_linkChecked && !m_linkBusy && m_qrState == 0) { LinkCard().Visibility(Visibility::Collapsed); return; }
        LinkCard().Visibility(Visibility::Visible);
        box.FlowDirection(m_lang == EN ? FlowDirection::LeftToRight : FlowDirection::RightToLeft);
        auto line = [&](std::wstring const& text, SolidColorBrush const& color, double size, bool bold, wchar_t const* id) {
            TextBlock t;
            t.Text(text);
            t.TextWrapping(TextWrapping::Wrap);
            t.FontSize(size);
            t.Foreground(color);
            if (bold) t.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            if (id) AutomationProperties::SetAutomationId(t, id);
            t.IsTextSelectionEnabled(true);
            box.Children().Append(t);
        };
        if (m_linkBusy) { LinkCard().BorderBrush(brush(0x26, 0x34, 0x52)); line(T(m_lang, S_LinkLoading), brush(0xC9, 0xD1, 0xDF), 14, false, nullptr); return; }
        if (m_qrState >= 2)
        {
            LinkCard().BorderBrush(brush(0x26, 0x34, 0x52));
            LinkCard().Background(brush(0x16, 0x22, 0x3A));
            line(T(m_lang, m_qrState == 2 ? S_QrNone : S_QrBadImage), brush(0xC9, 0xD1, 0xDF), 14, false, L"LinkVerdict");
            return;
        }
        if (m_qrState == 1)
        {
            // what a code holds when it is not a web link: shown, never opened
            using K = horus::qr::Kind;
            const auto& q = m_qr;
            LinkCard().BorderBrush(brush(0xE5, 0xA9, 0x3B));
            LinkCard().Background(brush(0x11, 0x1D, 0x35));
            std::wstring head = q.kind == K::Wifi ? std::wstring(T(m_lang, S_QrWifi)) + wide(q.wifiName)
                              : q.kind == K::Phone ? std::wstring(T(m_lang, S_QrPhone))
                              : q.kind == K::Sms ? std::wstring(T(m_lang, S_QrSms))
                              : q.kind == K::Email ? std::wstring(T(m_lang, S_QrEmail))
                              : q.kind == K::App ? std::wstring(T(m_lang, S_QrApp)) + wide(q.scheme)
                              : std::wstring(T(m_lang, S_QrText));
            line(head, brush(0xE5, 0xA9, 0x3B), 16, true, L"LinkVerdict");
            if (q.kind == K::Wifi && q.wifiOpen) line(T(m_lang, S_QrWifiOpen), brush(0xF1, 0xF4, 0xF9), 14, false, L"LinkSignal");
            TextBlock raw;
            raw.Text(std::wstring(T(m_lang, S_QrFrom)) + wide(q.text));
            raw.TextWrapping(TextWrapping::Wrap);
            raw.FontSize(12);
            raw.Foreground(brush(0x8F, 0x9C, 0xB5));
            raw.IsTextSelectionEnabled(true);
            AutomationProperties::SetAutomationId(raw, L"QrText");
            box.Children().Append(raw);
            if ((q.kind == K::Text || q.kind == K::Sms) && !q.text.empty())
            {
                Button go;
                go.Content(box_value(T(m_lang, S_QrCheckMsg)));
                go.Style(Application::Current().Resources().Lookup(box_value(L"PrimaryGoldButtonStyle")).as<Style>());
                setGoldHover(go, true);
                go.Padding(ThicknessHelper::FromLengths(16, 8, 16, 8));
                const auto msgText = wide(q.text);
                go.Click([weak = get_weak(), msgText](IInspectable const&, RoutedEventArgs const&) {
                    if (auto self = weak.get())
                    {
                        self->ShowPage(1);
                        self->MsgBox().Text(msgText);
                        self->OnCheckMessage(nullptr, nullptr);
                    }
                });
                box.Children().Append(go);
            }
            return;
        }
        const auto& r = m_link;
        if (!r.ok)
        {
            LinkCard().BorderBrush(brush(0x24, 0x34, 0x54));
            line(T(m_lang, S_LinkBad), brush(0xC7, 0xD0, 0xDF), 14, false, L"LinkVerdict");
            return;
        }
        const bool danger = r.verdict == "danger", susp = r.verdict == "suspicious", trusted = r.verdict == "trusted";
        auto accent = danger ? brush(0xE5, 0x6B, 0x5E) : susp ? brush(0xE5, 0xA9, 0x3B) : trusted ? brush(0x2E, 0xA8, 0x9C) : brush(0x8F, 0x9C, 0xB5);
        LinkCard().BorderBrush(accent);
        LinkCard().Background(danger ? brush(0x2A, 0x1A, 0x22) : brush(0x11, 0x1D, 0x35));
        line(T(m_lang, danger ? S_LinkDanger : susp ? S_LinkSusp : trusted ? S_LinkTrusted : S_LinkUnknown), accent, 20, true, L"LinkVerdict");
        TextBlock addr;
        addr.Text(wide(r.url));
        addr.FlowDirection(FlowDirection::LeftToRight);
        addr.TextWrapping(TextWrapping::Wrap);
        addr.FontSize(12);
        addr.Foreground(brush(0x8F, 0x9C, 0xB5));
        addr.IsTextSelectionEnabled(true);
        box.Children().Append(addr);
        if (trusted) line(T(m_lang, S_LinkTrustedText), brush(0xC7, 0xD0, 0xDF), 14, false, nullptr);
        if (r.verdict == "unknown") line(T(m_lang, S_LinkUnknownText), brush(0xC7, 0xD0, 0xDF), 14, false, nullptr);
        for (const auto& s : r.signals)
        {
            const std::string& t = m_lang == AR ? s.text.ar : m_lang == EN ? s.text.en : s.text.eg;
            line(wide(t), s.level == "bad" ? brush(0xF1, 0xF4, 0xF9) : s.level == "warn" ? brush(0xE6, 0xC1, 0x6C) : brush(0xC7, 0xD0, 0xDF), 14, false, L"LinkSignal");
        }
        if (r.chain.size() > 1 && r.finalUrl != r.url) line(std::wstring(T(m_lang, S_LinkWent)) + bidiLtr(wide(r.finalUrl)), brush(0xC7, 0xD0, 0xDF), 13, false, L"LinkFinal");
        if (r.ageDays >= 0) line(std::wstring(T(m_lang, S_LinkAge)) + std::to_wstring(r.ageDays), brush(0xC7, 0xD0, 0xDF), 13, false, L"LinkAge");
        if (r.reach == "local") line(T(m_lang, S_LinkLocal), brush(0xE6, 0xC1, 0x6C), 13, false, L"LinkReach");
        else if (r.reach == "unreachable") line(T(m_lang, S_LinkUnreachable), brush(0x8F, 0x9C, 0xB5), 12, false, L"LinkReach");
        line(T(m_lang, r.reach == "ok" ? S_LinkOnlineDone : S_LinkOffline), brush(0x8F, 0x9C, 0xB5), 12, false, L"LinkHow");
    }

    void MainWindow::OnCheckMessage(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        const std::wstring w{ MsgBox().Text() };
        const bool blank = w.find_first_not_of(L" \t\r\n") == std::wstring::npos;
        m_msgEmpty = blank;
        m_msgChecked = !blank;
        if (!blank)
        {
            // UTF-16 from the text box to UTF-8 for the core; judged here, sent nowhere
            const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
            std::string u(static_cast<size_t>(n), '\0');
            WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), u.data(), n, nullptr, nullptr);
            m_msg = horus::msg::check(u);
        }
        RenderMessage();
    }

    void MainWindow::OnPasteMessage(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        auto view = Windows::ApplicationModel::DataTransfer::Clipboard::GetContent();
        if (!view.Contains(Windows::ApplicationModel::DataTransfer::StandardDataFormats::Text())) return;
        auto self = get_strong();
        view.GetTextAsync().Completed([self](auto const& op, auto) {
            try { const auto t = op.GetResults(); self->DispatcherQueue().TryEnqueue([self, t] { self->MsgBox().Text(t); }); } catch (...) {}
        });
    }

    void MainWindow::OnClearMessage(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        MsgBox().Text(L"");
        m_msgChecked = m_msgEmpty = false;
        RenderMessage();
        MsgBox().Focus(FocusState::Programmatic);
    }

    void MainWindow::RenderMessage()
    {
        using namespace horus::ui;
        auto box = MsgResult();
        box.Children().Clear();
        if (!m_msgChecked && !m_msgEmpty) { MsgCard().Visibility(Visibility::Collapsed); return; }
        MsgCard().Visibility(Visibility::Visible);
        box.FlowDirection(m_lang == EN ? FlowDirection::LeftToRight : FlowDirection::RightToLeft);
        auto line = [&](std::wstring const& text, SolidColorBrush const& color, double size, bool bold, wchar_t const* id) {
            TextBlock t;
            t.Text(text);
            t.TextWrapping(TextWrapping::Wrap);
            t.FontSize(size);
            t.Foreground(color);
            if (bold) t.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            if (id) AutomationProperties::SetAutomationId(t, id);
            t.IsTextSelectionEnabled(true);
            box.Children().Append(t);
        };
        if (m_msgEmpty)
        {
            MsgCard().BorderBrush(brush(0x24, 0x34, 0x54));
            line(T(m_lang, S_MsgEmpty), brush(0xC7, 0xD0, 0xDF), 14, false, L"MsgVerdict");
            return;
        }
        const auto& m = m_msg;
        const bool danger = m.verdict == "danger", susp = m.verdict == "suspicious";
        auto accent = danger ? brush(0xE5, 0x6B, 0x5E) : susp ? brush(0xE5, 0xA9, 0x3B) : brush(0x2E, 0xA8, 0x9C);
        MsgCard().BorderBrush(accent);
        MsgCard().Background(danger ? brush(0x2A, 0x1A, 0x22) : brush(0x11, 0x1D, 0x35));
        line(T(m_lang, danger ? S_MsgDanger : susp ? S_MsgSusp : S_MsgNone), accent, 20, true, L"MsgVerdict");
        if (!danger && !susp) line(T(m_lang, S_MsgNoneText), brush(0xC7, 0xD0, 0xDF), 14, false, nullptr);
        for (const auto& s : m.signals)
        {
            const std::string& t = m_lang == AR ? s.text.ar : m_lang == EN ? s.text.en : s.text.eg;
            line(wide(t), s.level == "bad" ? brush(0xF1, 0xF4, 0xF9) : brush(0xC7, 0xD0, 0xDF), 14, false, L"MsgSignal");
        }
        if (danger) line(T(m_lang, S_MsgDangerTodo), accent, 14, true, nullptr);
        if (!m.link.empty())
        {
            line(std::wstring(T(m_lang, S_MsgLink)) + bidiLtr(wide(m.link)), brush(0x8F, 0x9C, 0xB5), 12, false, L"MsgLink");
            Button go;
            go.Content(box_value(T(m_lang, S_MsgCheckLink)));
            go.Style(Application::Current().Resources().Lookup(box_value(L"PrimaryGoldButtonStyle")).as<Style>());
            setGoldHover(go, true);
            go.Padding(ThicknessHelper::FromLengths(16, 8, 16, 8));
            const std::string url = m.link;
            go.Click([weak = get_weak(), url](IInspectable const&, RoutedEventArgs const&) {
                if (auto self = weak.get())
                {
                    self->ShowPage(2);
                    self->LinkBox().Text(wide(url));
                    self->CheckLink(url);
                }
            });
            box.Children().Append(go);
        }
    }

    void MainWindow::OnScan(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { StartScan(false); }
    void MainWindow::OnFullScan(Windows::Foundation::IInspectable const&, RoutedEventArgs const&) { StartScan(true); }

    void MainWindow::StartScan(bool elevated)
    {
        if (m_busy) return;
        m_busy = true;
        m_filter = 0;
        m_status = T(m_lang, horus::ui::S_Scanning);
        Render();
        wchar_t exe[MAX_PATH];
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        const std::wstring scanner = (fs::path(exe).parent_path() / L"horus-scan.exe").wstring();
        auto dq = DispatcherQueue();
        auto weak = get_weak();
        const std::wstring args = m_kids ? L"--update-intel --kids" : L"--update-intel";
        std::thread([weak, dq, scanner, elevated, args] {
            // horus-scan.exe only reads; --update-intel fetches the public signed threat pack (nothing about the person is sent)
            SHELLEXECUTEINFOW sei{};
            sei.cbSize = sizeof sei;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
            sei.lpVerb = elevated ? L"runas" : L"open";
            sei.lpFile = scanner.c_str();
            sei.lpParameters = args.c_str();
            sei.nShow = SW_HIDE;
            int outcome = 1;
            if (ShellExecuteExW(&sei) && sei.hProcess)
            {
                WaitForSingleObject(sei.hProcess, INFINITE);
                DWORD code = 1;
                GetExitCodeProcess(sei.hProcess, &code);
                CloseHandle(sei.hProcess);
                outcome = code == 0 ? 0 : 1;
            }
            else if (GetLastError() == ERROR_CANCELLED)
            {
                outcome = 2;
            }
            dq.TryEnqueue([weak, outcome] {
                if (auto self = weak.get()) self->FinishScan(outcome);
            });
        }).detach();
    }

    void MainWindow::FinishScan(int outcome)
    {
        m_busy = false;
        if (outcome == 0) m_report = loadNewest();
        m_status = outcome == 0 ? L"" : outcome == 2 ? T(m_lang, horus::ui::S_Cancelled) : T(m_lang, horus::ui::S_Failed);
        Render();
    }

    void MainWindow::ApplyLanguage()
    {
        using namespace horus::ui;
        Root().FlowDirection(m_lang == EN ? FlowDirection::LeftToRight : FlowDirection::RightToLeft);
        AppTitle().Text(T(m_lang, S_Title));
        ThemeButton().Content(box_value(T(m_lang, m_light ? S_ThemeDark : S_ThemeLight)));
        ScanButton().Content(box_value(T(m_lang, S_Scan)));
        FullScanButton().Content(box_value(T(m_lang, S_FullScan)));
        CompHelpButton().Content(box_value(T(m_lang, S_CompHelpBtn)));
        ToolTipService::SetToolTip(FullScanButton(), box_value(T(m_lang, S_FullScanTip)));
        ScoreOf().Text(T(m_lang, S_ScoreOf));
        FindingsTitle().Text(T(m_lang, S_Findings));
        TabPcLabel().Text(T(m_lang, S_TabPc));
        TabShieldLabel().Text(T(m_lang, S_TabShield));
        ShieldPageTitle().Text(T(m_lang, S_ShieldPageTitle));
        ShieldPageSub().Text(T(m_lang, S_ShieldPageSub));
        TileAvTitle().Text(T(m_lang, S_TileAvTitle));
        TileAvSub().Text(T(m_lang, S_TileAvSub));
        TilePostureTitle().Text(T(m_lang, S_TilePostureTitle));
        TilePostureSub().Text(T(m_lang, S_TilePostureSub));
        TileBehTitle().Text(T(m_lang, S_TileBehTitle));
        TileBehSub().Text(T(m_lang, S_TileBehSub));
        TileRescueTitle().Text(T(m_lang, S_TileRescueTitle));
        TileRescueSub().Text(T(m_lang, S_TileRescueSub));
        AutomationProperties::SetName(TileAvBtn(), TileAvTitle().Text() + L". " + TileAvSub().Text());
        AutomationProperties::SetName(TilePostureBtn(), TilePostureTitle().Text() + L". " + TilePostureSub().Text());
        AutomationProperties::SetName(TileBehBtn(), TileBehTitle().Text() + L". " + TileBehSub().Text());
        AutomationProperties::SetName(TileRescueBtn(), TileRescueTitle().Text() + L". " + TileRescueSub().Text());
        TabNetLabel().Text(T(m_lang, S_TabNet));
        NetIntro().Text(T(m_lang, S_NetIntro));
        NetScanButton().Content(box_value(T(m_lang, S_NetScan)));
        OpenRouterButton().Content(box_value(T(m_lang, S_NetOpenRouter)));
        RouterGuideBox().Header(box_value(T(m_lang, S_NetGuideHeader)));
        RouterGuideSteps().Text(T(m_lang, S_NetGuideSteps));
        NetDevicesTitle().Text(T(m_lang, S_NetDevicesTitle));
        DnsCardTitle().Text(T(m_lang, S_DnsCardTitle));
        DnsCardSub().Text(T(m_lang, S_DnsCardSub));
        DnsFamilyButton().Content(box_value(T(m_lang, S_DnsFamilyBtn)));
        DnsSecButton().Content(box_value(T(m_lang, S_DnsSecBtn)));
        DnsDhcpButton().Content(box_value(T(m_lang, S_DnsDhcpBtn)));
        LiveTitle().Text(T(m_lang, S_LiveTitle));
        LiveScanButton().Content(box_value(T(m_lang, S_LiveScanBtn)));
        TabMsgLabel().Text(T(m_lang, S_TabMsg));
        MsgIntro().Text(T(m_lang, S_MsgIntro));
        MsgBox().PlaceholderText(T(m_lang, S_MsgPlaceholder));
        MsgCheckButton().Content(box_value(T(m_lang, S_MsgCheck)));
        MsgPasteButton().Content(box_value(T(m_lang, S_MsgPaste)));
        MsgClearButton().Content(box_value(T(m_lang, S_MsgClear)));
        TabLinkLabel().Text(T(m_lang, S_TabLink));
        LinkIntro().Text(T(m_lang, S_LinkIntro));
        LinkBox().PlaceholderText(T(m_lang, S_LinkPlaceholder));
        LinkCheckButton().Content(box_value(T(m_lang, S_LinkCheck)));
        LinkPasteButton().Content(box_value(T(m_lang, S_LinkPaste)));
        LinkQrButton().Content(box_value(T(m_lang, S_QrButton)));
        LinkClearButton().Content(box_value(T(m_lang, S_LinkClear)));
        ToolsBox().Header(box_value(T(m_lang, S_ToolsHeader)));
        KidsSwitch().Header(box_value(T(m_lang, S_KidsSwitch)));
        GuardSwitch().Header(box_value(T(m_lang, S_GuardSwitch)));
        GuardText().Text(T(m_lang, S_GuardText));
        GuardLogTitle().Text(T(m_lang, S_GuardLogTitle));
        GuardLogRefresh().Content(box_value(T(m_lang, S_GuardLogRefresh)));
        BehaviorTitle().Text(T(m_lang, S_BehTitle));
        EdrSub().Text(T(m_lang, S_EdrSub));
        EdrAutoFreezeToggle().Header(box_value(T(m_lang, S_EdrAutoFreeze)));
        EdrAutoFreezeToggle().OnContent(box_value(T(m_lang, S_On)));
        EdrAutoFreezeToggle().OffContent(box_value(T(m_lang, S_Off)));
        BehaviorScanBtn().Content(box_value(T(m_lang, S_BehScanBtn)));
        EdrSimTestBtn().Content(box_value(T(m_lang, S_EdrSimBtn)));
        KidsText().Text(T(m_lang, S_KidsText));
        BaitButton().Content(box_value(T(m_lang, S_BaitButton)));
        FileScanTitle().Text(T(m_lang, S_FileScanTitle));
        ScanFileButton().Content(box_value(T(m_lang, S_FileScanBtn)));
        QuickAvBtn().Content(box_value(T(m_lang, S_AvQuickBtn)));
        SelfTestBtn().Content(box_value(T(m_lang, S_AvSelfTestBtn)));
        HardenTitle().Text(T(m_lang, S_HardenTitle));
        HardenSub().Text(T(m_lang, S_HardenSub));
        HardenRdpBtn().Content(box_value(T(m_lang, S_HardenRdpBtn)));
        HardenSmbBtn().Content(box_value(T(m_lang, S_HardenSmbBtn)));
        HardenCfaBtn().Content(box_value(T(m_lang, S_HardenCfaBtn)));
        HardenPuaBtn().Content(box_value(T(m_lang, S_HardenPuaBtn)));
        PostureScanBtn().Content(box_value(T(m_lang, S_PostureBtn)));
        UpdateButton().Content(box_value(T(m_lang, S_UpdateBtn)));
        UpdateCloseBtn().Content(box_value(T(m_lang, S_UpdateClose)));
        TabHelpLabel().Text(T(m_lang, S_TabHelp));
        // the side buttons hold a picture and a label, which a screen reader does not take for a name by itself
        AutomationProperties::SetName(TabPc(), TabPcLabel().Text());
        AutomationProperties::SetName(TabShield(), TabShieldLabel().Text());
        AutomationProperties::SetName(TabNet(), TabNetLabel().Text());
        AutomationProperties::SetName(TabMsg(), TabMsgLabel().Text());
        AutomationProperties::SetName(TabLink(), TabLinkLabel().Text());
        AutomationProperties::SetName(TabHelp(), TabHelpLabel().Text());
        HelpIntro().Text(T(m_lang, S_HelpIntro));
        Help1().Text(T(m_lang, S_Help1));
        Help2().Text(T(m_lang, S_Help2));
        Help3().Text(T(m_lang, S_Help3));
        Help4().Text(T(m_lang, S_Help4));
        Help5().Text(T(m_lang, S_Help5));
        HelpOffline().Content(box_value(T(m_lang, S_HelpOffline)));
        HelpEvidence().Content(box_value(T(m_lang, S_HelpEvidence)));
        HelpOpen().Content(box_value(T(m_lang, S_HelpOpen)));
        RescueTitle().Text(T(m_lang, S_RescueTitle));
        RescueSub().Text(T(m_lang, S_RescueSub));
        VaultSnapBtn().Content(box_value(T(m_lang, S_VaultSnapBtn)));
        VaultRestoreBtn().Content(box_value(T(m_lang, S_VaultRestoreBtn)));
        RescueIdBtn().Content(box_value(T(m_lang, S_RescueIdBtn)));
        AdBlockTitle().Text(T(m_lang, S_AdBlockTitle));
        AdBlockSub().Text(T(m_lang, S_AdBlockSub));
        AdBlockOnBtn().Content(box_value(T(m_lang, S_AdBlockOnBtn)));
        AdBlockFamilyBtn().Content(box_value(T(m_lang, S_AdBlockFamBtn)));
        AdBlockOffBtn().Content(box_value(T(m_lang, S_AdBlockOffBtn)));
        DataLeakTitle().Text(T(m_lang, S_DataLeakTitle));
        DataLeakSub().Text(T(m_lang, S_DataLeakSub));
        DataLeakScanBtn().Content(box_value(T(m_lang, S_DataLeakBtn)));
        QuarantineTitle().Text(T(m_lang, S_QuarTitle));
        QuarantineRefreshBtn().Content(box_value(T(m_lang, S_GuardLogRefresh)));
        NetShieldTitle().Text(T(m_lang, S_NetShieldTitle));
        NetShieldSub().Text(T(m_lang, S_NetShieldSub));
        LockdownSub().Text(T(m_lang, S_LockSub));
        {
            const int keep = LockdownHours().SelectedIndex();
            LockdownHours().Items().Clear();
            for (const auto id : { S_LockH1, S_LockH24, S_LockH168, S_LockH0 }) LockdownHours().Items().Append(box_value(T(m_lang, id)));
            LockdownHours().SelectedIndex(keep < 0 ? 1 : keep);
        }
        AutomationProperties::SetName(LockdownHours(), T(m_lang, S_LockTime));
        LockdownBannerOff().Content(box_value(T(m_lang, S_LockOff)));
        RenderLockdown();
        StealthTitle().Text(T(m_lang, S_StealthTitle));
        StealthSub().Text(T(m_lang, S_StealthSub));
        StealthModeButton().Content(box_value(T(m_lang, m_stealthOn ? S_StealthOffBtn : S_StealthOnBtn)));
        StealthModeStatus().Text(T(m_lang, m_stealthOn ? S_StealthActive : S_StealthInactive));
        UpnpTitle().Text(T(m_lang, S_UpnpTitle));
        UpnpSub().Text(T(m_lang, S_UpnpSub));
        UpnpScanButton().Content(box_value(T(m_lang, S_UpnpScanBtn)));
        RenderTools();
        RenderGuardLog();
        RenderFileScan();
        RenderAvScan();
        RenderQuarantine();
        RenderUpdateBanner();
        RenderPosture();
        RenderBehavior();
        LinkOnline().Header(box_value(T(m_lang, S_LinkOnline)));
        // the switches' own On/Off words follow the chosen language (Windows would show its own, often English)
        for (auto sw : { LinkOnline(), KidsSwitch(), GuardSwitch() })
        {
            sw.OnContent(box_value(T(m_lang, S_On)));
            sw.OffContent(box_value(T(m_lang, S_Off)));
        }
        LinkOnlineText().Text(T(m_lang, S_LinkOnlineText));
        ShowPage(m_page);
        RenderLink();
        Render();
        RenderMessage();
        RenderNetShield();
        RenderHomeNet();
        RenderLiveNet();
    }

    void MainWindow::Render()
    {
        using namespace horus::ui;
        ScanButton().IsEnabled(!m_busy);
        FullScanButton().IsEnabled(!m_busy);
        Busy().IsActive(m_busy);
        const Report& r = m_report;
        if (!r.loaded)
        {
            ScoreText().Text(L"--");
            GradeText().Text(L"");
            PreviousText().Text(L"");
            Headline().Text(T(m_lang, S_NoScanYet));
            Summary().Text(T(m_lang, S_NoScanYetText));
            CompHelpButton().Visibility(Visibility::Collapsed);
        }
        else
        {
            ScoreText().Text(std::to_wstring(r.score));
            const S grade = r.score >= 85 ? S_GradeTop : r.score >= 70 ? S_GradeGood : r.score >= 50 ? S_GradeWork : S_GradeWeak;
            GradeText().Text(T(m_lang, grade));
            PreviousText().Text(r.previous >= 0 ? std::wstring(T(m_lang, S_Previous)) + std::to_wstring(r.previous) : L"");
            const bool comp = r.status == L"compromised", susp = r.status == L"suspicious";
            Headline().Text(T(m_lang, comp ? S_CompHead : susp ? S_SuspHead : S_CleanHead));
            Summary().Text(T(m_lang, comp ? S_CompText : susp ? S_SuspText : S_CleanText));
            ScoreText().Foreground((comp || r.score < 50) ? brush(0xE5, 0x6B, 0x5E) : (susp || r.score < 70) ? brush(0xE5, 0xA9, 0x3B) : brush(0x2E, 0xA8, 0x9C));
            CompHelpButton().Visibility(comp ? Visibility::Visible : Visibility::Collapsed);
        }
        std::wstring status = m_status;
        if (status.empty() && r.loaded) status = std::wstring(T(m_lang, S_LastScan)) + localTime(r.scannedAt);
        StatusText().Text(status);

        std::wstring allowed;
        for (const auto& a : r.allowed) allowed += (allowed.empty() ? L"" : (m_lang == EN ? L", " : L"، ")) + a[m_lang];
        AllowedText().Text(allowed.empty() ? L"" : std::wstring(T(m_lang, S_Allowed)) + allowed);

        // Severity filter pills (default 0 = All, preserving exact report order for UI tests)
        int nHigh = 0, nMed = 0, nLow = 0;
        for (const auto& f : r.findings)
        {
            if (f.sev == L"crit" || f.sev == L"high") ++nHigh;
            else if (f.sev == L"med") ++nMed;
            else ++nLow;
        }
        const bool showFilters = r.loaded && !r.findings.empty();
        FilterBar().Visibility(showFilters ? Visibility::Visible : Visibility::Collapsed);
        if (showFilters)
        {
            auto res = Application::Current().Resources();
            auto activeStyle = res.Lookup(box_value(L"PrimaryGoldButtonStyle")).as<Style>();
            auto idleStyle = res.Lookup(box_value(L"SecondaryLapisButtonStyle")).as<Style>();
            auto pill = [&](Button const& b, S label, int count, int id) {
                b.Content(box_value(std::wstring(T(m_lang, label)) + L" (" + std::to_wstring(count) + L")"));
                const bool on = m_filter == id;
                b.Style(on ? activeStyle : idleStyle);
                setGoldHover(b, on, m_light);
                b.CornerRadius(CornerRadiusHelper::FromUniformRadius(14));
            };
            pill(FilterAll(), S_FilterAll, static_cast<int>(r.findings.size()), 0);
            pill(FilterHigh(), S_FilterHigh, nHigh, 1);
            pill(FilterMed(), S_FilterMed, nMed, 2);
            pill(FilterLow(), S_FilterLow, nLow, 3);
        }

        auto list = FindingsList();
        list.Children().Clear();
        if (r.loaded && r.findings.empty())
        {
            TextBlock t;
            t.Text(T(m_lang, S_NoFindings));
            t.Foreground(resBrush(L"HorusFaienceBrush"));
            list.Children().Append(t);
        }
        int shownCount = 0;
        for (const auto& f : r.findings)
        {
            const bool crit = f.sev == L"crit", high = f.sev == L"high", med = f.sev == L"med";
            if (m_filter == 1 && !(crit || high)) continue;
            if (m_filter == 2 && !med) continue;
            if (m_filter == 3 && (crit || high || med)) continue;
            ++shownCount;
            auto accent = crit ? resBrush(L"HorusCarnelianBrush") : high ? brush(0xE5, 0xA9, 0x3B) : med ? resBrush(L"HorusGoldBrush") : resBrush(L"HorusMutedBrush");
            Border card;
            card.Background(resBrush(L"HorusSurfaceBrush"));
            card.BorderBrush(accent);
            card.BorderThickness(ThicknessHelper::FromLengths(4, 0, 0, 0));
            card.CornerRadius(CornerRadiusHelper::FromUniformRadius(12));
            card.Padding(ThicknessHelper::FromLengths(16, 12, 16, 12));
            StackPanel body;
            body.Spacing(6);
            body.FlowDirection(m_lang == EN ? FlowDirection::LeftToRight : FlowDirection::RightToLeft);
            TextBlock sev;
            sev.Text(T(m_lang, crit ? S_Crit : high ? S_High : med ? S_Med : S_Low));
            sev.Foreground(accent);
            sev.FontSize(12);
            sev.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            TextBlock title;
            title.Text(f.title[m_lang]);
            title.TextWrapping(TextWrapping::Wrap);
            title.FontSize(16);
            title.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
            title.Foreground(resBrush(L"HorusTextBrush"));
            AutomationProperties::SetAutomationId(title, L"FindingTitle");   // one per card, for screen readers' lists and the UI test
            TextBlock why;
            why.Text(std::wstring(T(m_lang, S_Why)) + f.why[m_lang]);
            why.TextWrapping(TextWrapping::Wrap);
            why.Foreground(resBrush(L"HorusText2Brush"));
            TextBlock todo;
            todo.Text(std::wstring(T(m_lang, S_Todo)) + f.todo[m_lang]);
            todo.TextWrapping(TextWrapping::Wrap);
            todo.Foreground(resBrush(L"HorusGoldBrush"));
            body.Children().Append(sev);
            body.Children().Append(title);
            body.Children().Append(why);
            body.Children().Append(todo);
            {
                // what Horus can offer for this finding: open the right setting, or (after a confirm) remove it from startup
                auto narrow = [](const std::wstring& w) {
                    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
                    std::string u(static_cast<size_t>(n > 0 ? n : 0), '\0');
                    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), u.data(), n, nullptr, nullptr);
                    return u;
                };
                horus::Finding hf;
                hf.key = narrow(f.key);
                for (const auto& e : f.evidence) hf.evidence.push_back(narrow(e));
                const auto act = horus::fix::forFinding(hf);
                auto pick = [&](const horus::Text& t) { return wide(m_lang == AR ? t.ar : m_lang == EN ? t.en : t.eg); };
                StackPanel row;
                row.Orientation(Orientation::Horizontal);
                row.Spacing(10);
                const std::wstring key = f.key;
                const int st = m_fixState.count(key) ? m_fixState[key] : 0;
                if (act.kind == horus::fix::Kind::Settings && horus::fix::knownUri(act.uri))
                {
                    Button b;
                    b.Content(box_value(pick(act.label)));
                    AutomationProperties::SetAutomationId(b, L"FixButton:" + key);
                    const std::wstring uri = wide(act.uri);
                    b.Click([uri](auto&&, auto&&) { ShellExecuteW(nullptr, L"open", uri.c_str(), nullptr, nullptr, SW_SHOWNORMAL); });
                    row.Children().Append(b);
                }
                else if (act.kind == horus::fix::Kind::RemoveRun && act.value.find('"') == std::string::npos)
                {
                    auto self = get_strong();
                    TextBlock note;
                    note.TextWrapping(TextWrapping::Wrap);
                    note.Foreground(brush(0xC9, 0xD1, 0xDF));
                    AutomationProperties::SetAutomationId(note, L"FixNote:" + key);
                    if (st == 0 || st == 5)
                    {
                        Button b;
                        b.Content(box_value(pick(act.label)));
                        AutomationProperties::SetAutomationId(b, L"FixButton:" + key);
                        b.Click([self, key](auto&&, auto&&) { self->m_fixState[key] = 1; self->Render(); });
                        row.Children().Append(b);
                        if (st == 5) { note.Text(T(m_lang, S_FixUndone)); body.Children().Append(note); }
                    }
                    else if (st == 1)
                    {
                        note.Text(pick(act.confirm));
                        body.Children().Append(note);
                        Button yes, no;
                        yes.Content(box_value(T(m_lang, S_FixConfirm)));
                        yes.Style(Application::Current().Resources().Lookup(box_value(L"PrimaryGoldButtonStyle")).as<Style>());
                        setGoldHover(yes, true);
                        AutomationProperties::SetAutomationId(yes, L"FixConfirm:" + key);
                        no.Content(box_value(T(m_lang, S_FixCancel)));
                        AutomationProperties::SetAutomationId(no, L"FixCancel:" + key);
                        yes.Click([self, key, act](auto&&, auto&&) { self->FixAction(key, act, false); });
                        no.Click([self, key](auto&&, auto&&) { self->m_fixState[key] = 0; self->Render(); });
                        row.Children().Append(yes);
                        row.Children().Append(no);
                    }
                    else if (st == 2)
                    {
                        ProgressRing ring;
                        ring.IsActive(true);
                        ring.Width(20);
                        ring.Height(20);
                        row.Children().Append(ring);
                    }
                    else if (st == 3)
                    {
                        note.Text(std::wstring(T(m_lang, S_FixDone)) + (m_fixRp[key] ? std::wstring(L" ") + T(m_lang, S_FixDoneRp) : std::wstring()));
                        body.Children().Append(note);
                        Button u;
                        u.Content(box_value(T(m_lang, S_FixUndo)));
                        AutomationProperties::SetAutomationId(u, L"FixUndo:" + key);
                        u.Click([self, key, act](auto&&, auto&&) { self->FixAction(key, act, true); });
                        row.Children().Append(u);
                    }
                    else if (st == 4)
                    {
                        note.Text(T(m_lang, S_FixFailed));
                        body.Children().Append(note);
                    }
                }
                if (row.Children().Size() > 0) body.Children().Append(row);
            }
            if (!f.evidence.empty())
            {
                Expander ex;
                ex.Header(box_value(T(m_lang, S_Evidence)));
                ex.HorizontalAlignment(HorizontalAlignment::Stretch);
                ex.HorizontalContentAlignment(HorizontalAlignment::Stretch);
                StackPanel lines;
                lines.FlowDirection(FlowDirection::LeftToRight);   // paths, hashes and commands read left to right
                for (const auto& e : f.evidence)
                {
                    TextBlock t;
                    t.Text(e);
                    t.TextWrapping(TextWrapping::Wrap);
                    t.IsTextSelectionEnabled(true);
                    t.FontFamily(FontFamily(L"Cascadia Mono, Consolas"));
                    t.FontSize(12);
                    t.Foreground(brush(0x9A, 0xA6, 0xBC));
                    lines.Children().Append(t);
                }
                ex.Content(lines);
                body.Children().Append(ex);
            }
            card.Child(body);
            list.Children().Append(card);
        }
        if (r.loaded && !r.findings.empty() && shownCount == 0)
        {
            TextBlock t;
            t.Text(T(m_lang, S_FilterEmpty));
            t.Foreground(brush(0x8F, 0x9C, 0xB5));
            list.Children().Append(t);
        }
    }
}
