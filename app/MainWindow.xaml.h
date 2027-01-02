#pragma once
#include "MainWindow.g.h"
#include "Strings.h"
#include "horus/msg.h"
#include "horus/url.h"
#include "horus/qr.h"
#include "horus/fix.h"
#include "horus/netguard.h"
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <functional>

namespace winrt::HorusShield::implementation
{
    /** One text in the three languages, indexed by horus::ui::Lang (EG, AR, EN). */
    using Text3 = std::array<std::wstring, 3>;

    struct Finding
    {
        std::wstring key, sev;
        Text3 title, why, todo;
        bool ioc = false;
        std::vector<std::wstring> evidence;
    };

    struct Report
    {
        bool loaded = false;
        std::wstring status, scannedAt;
        int score = -1, previous = -1;
        std::vector<Finding> findings;
        std::vector<Text3> allowed;
    };

    struct MainWindow : MainWindowT<MainWindow>
    {
        MainWindow();

        void OnScan(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnFullScan(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLang(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Controls::SelectionChangedEventArgs const&);
        void OnTabPc(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnTabShield(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnTabMsg(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnTabLink(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnCheckLink(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnPasteLink(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnTabHelp(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnGuard(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnKids(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnBait(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnHelpOffline(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnHelpEvidence(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnHelpOpen(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnQrPicture(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLinkOnline(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnCheckMessage(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnPasteMessage(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnClearMessage(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnClearLink(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLinkKeyDown(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Input::KeyRoutedEventArgs const&);
        void OnGuardLogRefresh(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnFilterAll(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnFilterHigh(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnFilterMed(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnFilterLow(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnThemeToggle(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnTabNet(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnNetScan(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnOpenRouter(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnDnsFamily(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnDnsSec(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnDnsDhcp(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLiveNetScan(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnScanFile(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnHardenRdp(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnHardenSmb(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnHardenCfa(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnHardenPua(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnCheckUpdate(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUpdateAction(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUpdateClose(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnPostureScan(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnQuickAv(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnSelfTest(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnVaultSnapshot(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnVaultRestore(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnRescueId(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnBehaviorScan(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnAdBlockOn(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnAdBlockFamily(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnAdBlockOff(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnDataLeakScan(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnQuarantineRefresh(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLockdown(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLockdownOff(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnStealthToggle(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUpnpScan(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnEdrAutoFreezeToggled(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnEdrSimTest(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);

    private:
        void StartScan(bool elevated);
        void FinishScan(int outcome);   // 0 done, 1 failed, 2 cancelled in the Windows prompt
        void ApplyLanguage();
        void ApplyTheme();
        void Render();
        void RenderGuardLog();
        void RenderHomeNet();
        void RenderNetShield();
        void RenderUpnp(std::vector<horus::home::PortMapping> const& maps, bool scanned, bool answered);
        void RenderLiveNet();
        void RenderFileScan();
        void RenderUpdateBanner();
        void RenderPosture();
        void RenderAvScan();
        void RenderBehavior();
        void RenderQuarantine();
        bool PressedTwice(Windows::Foundation::IInspectable const& sender, int ask);
        void ScanFilePath(std::wstring const& path);
        void ApplyDnsPreset(std::wstring preset);
        void ApplyHardeningAction(std::wstring action);
        void LoadTrustedDevices();
        void SaveTrustedDevices();
        void SaveLanguage();   // ui.json: the language and the online switch
        void CheckLink(std::string const& url);
        void CheckQr(std::vector<uint8_t> grey, int width, int height, bool read);
        void ShowPage(int page);   // 0 this PC, 1 message, 2 link, 3 "I think I was hacked", 4 home Wi-Fi
        void LoadLockdown(bool quick);   // asks horus-scan how it is now, then shows it
        void RenderLockdown();
        void RunScanner(std::wstring args, std::function<void(int)> done, bool elevated = false);   // horus-scan.exe as the person, hidden; done(exit code) on the UI thread
        void RenderTools();
        static bool Packaged();   // running from the Store (MSIX) package
        winrt::fire_and_forget GuardStartup(bool on, std::wstring guard);
        winrt::fire_and_forget GuardInit();
        void RenderLink();
        std::shared_ptr<const horus::intel::Pack> Pack();   // the verified cached pack, read once (empty if there is none)
        void RenderMessage();

        horus::ui::Lang m_lang = horus::ui::EG;
        Report m_report;
        bool m_busy = false;
        bool m_netBusy = false;
        bool m_liveBusy = false;
        bool m_updateBusy = false;
        int m_updateState = 0;         // 0 hidden/idle, 1 checking, 2 up-to-date, 3 available, 4 downloading, 5 ready, 6 failed
        std::wstring m_updateVersion;
        std::wstring m_updatePath;
        std::wstring m_hardenAsked;   // the setting whose effect is on screen, waiting for the second press
        bool m_ready = false;
        bool m_light = false;          // false = Lapis Obsidian (dark), true = Warm Papyrus (light)
        std::wstring m_status;
        std::wstring m_routerIp;
        std::set<std::string> m_trustedMacs;
        int m_page = 0;
        int m_filter = 0;              // findings severity filter: 0 all, 1 crit+high, 2 med, 3 low
        bool m_linkChecked = false, m_linkBusy = false;
        horus::url::Result m_link;
        // fixes with consent, per finding key: 1 asking to confirm, 2 working, 3 removed (m_fixId), 4 failed, 5 undone
        std::map<std::wstring, int> m_fixState;
        std::map<std::wstring, std::string> m_fixId;
        std::map<std::wstring, bool> m_fixRp;
        void FixAction(std::wstring key, horus::fix::Action a, bool undo);
        bool m_kids = false;           // kids mode (remembered): the scan adds --kids
        std::wstring m_baitPath;       // where the bait file is, from its record
        bool m_baitFailed = false, m_helpBusy = false;
        int m_helpState = 0;           // 0 nothing yet, 1 pack made (m_evidence), 2 failed
        std::wstring m_evidence;
        bool m_online = false;         // the person turned the online link check on (remembered); off by default
        int m_qrState = 0;             // 0 none, 1 the code holds no link (m_qr), 2 no code in the picture, 3 unreadable picture
        horus::qr::Payload m_qr;
        std::mutex m_packLock;
        std::shared_ptr<const horus::intel::Pack> m_pack;
        bool m_msgChecked = false;     // a message was checked (m_msg holds it)
        bool m_msgEmpty = false;       // Check was pressed with nothing pasted
        horus::msg::Result m_msg;
        horus::netguard::ArpWatchState m_arpState;
        bool m_stealthOn = false;
        int m_lockStep = 0;            // 0 nothing asked, 1 what it will close is shown, 2 working on, 3 working off
        int m_lockNote = 0;            // 0 none, 1 turned off, 2 nothing was done, 3 not everything went back
        bool m_upnpBusy = false;
    };
}

namespace winrt::HorusShield::factory_implementation
{
    struct MainWindow : MainWindowT<MainWindow, implementation::MainWindow>
    {
    };
}
