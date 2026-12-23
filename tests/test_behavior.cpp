// Unit tests for horus::behavior (Local Behavioral Baseline, Zero-Day Process Lineage & Protected Process Safety).
#include "horus/behavior.h"

#include <cstdio>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus::behavior;

int main() {
    Baseline base;

    // 1. Protected Windows & Horus processes are never frozen
    CHECK(isProtectedSystemProcess("lsass.exe"));
    CHECK(isProtectedSystemProcess("Explorer.EXE"));
    CHECK(isProtectedSystemProcess("HorusShield.exe"));
    CHECK(!isProtectedSystemProcess("powershell.exe"));

    // 2. Normal user app learned cleanly
    {
        ProcessEvent ev{100, 50, "chrome.exe", "explorer.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"};
        const auto v = evaluate(ev, base);
        CHECK(v.score == 0 && !v.shouldFreeze);
        learn(base, ev);
        CHECK(base.knownApps.count("c:\\program files\\google\\chrome\\application\\chrome.exe") == 1);
    }

    // 3. Office spawning PowerShell -> Zero-Day lineage flagged & freeze-eligible
    {
        ProcessEvent ev{200, 100, "powershell.exe", "WINWORD.EXE", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"};
        const auto v = evaluate(ev, base);
        CHECK(v.score >= 70 && v.shouldFreeze);
    }

    // 4. Untrusted parent spawning vssadmin -> anti-backup ransomware alert
    {
        ProcessEvent ev{300, 200, "vssadmin.exe", "invoice_dropper.exe", "C:\\Windows\\System32\\vssadmin.exe"};
        const auto v = evaluate(ev, base);
        CHECK(v.score >= 85 && v.shouldFreeze);
    }

    // 5. Unknown binary running from Temp -> suspicious score
    {
        ProcessEvent ev{400, 50, "loader.exe", "explorer.exe", "C:\\Users\\Me\\AppData\\Local\\Temp\\loader.exe"};
        const auto v = evaluate(ev, base);
        CHECK(v.score >= 35 && !v.shouldFreeze);
    }

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
