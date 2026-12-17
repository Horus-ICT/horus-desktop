#pragma once
#include "MainWindow.g.h"
#include "Strings.h"

namespace winrt::HorusShield::implementation
{
    struct Finding
    {
        std::wstring key, sev, title, why, todo;
        bool ioc = false;
        std::vector<std::wstring> evidence;
    };

    struct Report
    {
        bool loaded = false;
        std::wstring status, scannedAt;
        int score = -1, previous = -1;
        std::vector<Finding> findings;
        std::vector<std::wstring> allowed;
    };

    struct MainWindow : MainWindowT<MainWindow>
    {
        MainWindow();

        void OnScan(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnFullScan(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLang(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Controls::SelectionChangedEventArgs const&);

    private:
        void StartScan(bool elevated);
        void FinishScan(int outcome);   // 0 done, 1 failed, 2 cancelled in the Windows prompt
        void ApplyLanguage();
        void Render();
        void SaveLanguage();

        horus::ui::Lang m_lang = horus::ui::EG;
        Report m_report;
        bool m_busy = false;
        bool m_ready = false;
        std::wstring m_status;
    };
}

namespace winrt::HorusShield::factory_implementation
{
    struct MainWindow : MainWindowT<MainWindow, implementation::MainWindow>
    {
    };
}
