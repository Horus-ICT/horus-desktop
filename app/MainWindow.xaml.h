#pragma once
#include "MainWindow.g.h"
#include "Strings.h"
#include "horus/msg.h"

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
        void OnTabMsg(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnCheckMessage(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnClearMessage(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);

    private:
        void StartScan(bool elevated);
        void FinishScan(int outcome);   // 0 done, 1 failed, 2 cancelled in the Windows prompt
        void ApplyLanguage();
        void Render();
        void SaveLanguage();
        void ShowPage(bool message);
        void RenderMessage();

        horus::ui::Lang m_lang = horus::ui::EG;
        Report m_report;
        bool m_busy = false;
        bool m_ready = false;
        std::wstring m_status;
        bool m_onMessage = false;
        bool m_msgChecked = false;     // a message was checked (m_msg holds it)
        bool m_msgEmpty = false;       // Check was pressed with nothing pasted
        horus::msg::Result m_msg;
    };
}

namespace winrt::HorusShield::factory_implementation
{
    struct MainWindow : MainWindowT<MainWindow, implementation::MainWindow>
    {
    };
}
