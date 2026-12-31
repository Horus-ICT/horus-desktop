// Unit tests for horus::edr (Ransomware burst + Shannon entropy, shadow-copy killer, obfuscated LOLBins, 14-day EWMA baseline).
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/edr.h"

#undef NDEBUG   // the checks must run in Release builds too (CI builds Release)
#include <cassert>
#include <iostream>
#include <vector>

int main() {
    using namespace horus::edr;

    // 1. Shannon entropy: low for plain text, high (~8.0) for encrypted/random bytes
    assert(shannonEntropy("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") < 0.1);
    std::vector<uint8_t> uniform(256);
    for (int i = 0; i < 256; ++i) uniform[i] = static_cast<uint8_t>(i);
    assert(shannonEntropy(uniform.data(), uniform.size()) > 7.99);

    // 2. Ransomware note & extension detection
    assert(isRansomNoteName("C:\\Users\\Me\\Desktop\\README_DECRYPT.txt") == true);
    assert(isRansomNoteName("C:\\Users\\Me\\Desktop\\notes.txt") == false);
    assert(hasRansomExtension("invoice.pdf.locked") == true);
    assert(hasRansomExtension("invoice.pdf") == false);

    // 3. BurstTracker: normal editing (3 files) = no trigger
    {
        BurstTracker bt;
        for (int i = 0; i < 3; ++i) {
            auto r = bt.observe({static_cast<uint64_t>(1000 + i * 200), "C:\\Users\\Me\\Docs\\f" + std::to_string(i) + ".docx", false, false, 5.2});
            assert(!r.triggered);
        }
    }

    // 4. BurstTracker: ransomware burst (10 encrypted/renamed files in 2s) = alert
    {
        BurstTracker bt;
        BurstVerdict last;
        for (int i = 0; i < 10; ++i) {
            last = bt.observe({static_cast<uint64_t>(1000 + i * 150), "C:\\Users\\Me\\Docs\\doc" + std::to_string(i) + ".pdf.locked", true, false, 7.85});
        }
        assert(last.triggered && last.filesInWindow == 10 && last.highEntropyFiles == 10);
    }

    // 5. BurstTracker: Bait file touched = alert
    {
        BurstTracker bt;
        auto r = bt.observe({5000, "C:\\Users\\Me\\Documents\\passwords_backup.txt", false, true, 4.0});
        assert(r.triggered && r.baitTouched);
    }

    // 6. Shadow copy destroyer (vssadmin delete shadows) = immediate AutoFreeze!
    {
        EwmaBaseline base;
        ProcessSnapshot p{4242, 1000, "vssadmin.exe", "cmd.exe", "C:\\Windows\\System32\\vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", true};
        const auto v = evaluateProcess(p, base, 1700000000);
        assert(v.action == Action::AutoFreeze && v.isAntiBackup && v.score >= 90);
    }

    // 7. Obfuscated PowerShell spawned from WinWord = FreezeRecommend (score >= 70)
    {
        EwmaBaseline base;
        ProcessSnapshot p{5555, 2222, "powershell.exe", "winword.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                          "powershell.exe -w hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA", true};
        const auto v = evaluateProcess(p, base, 1700000000);
        assert(v.action == Action::FreezeRecommend && v.score >= 70);
    }

    // 8. Protected OS process is NEVER frozen
    {
        EwmaBaseline base;
        ProcessSnapshot p{4, 0, "lsass.exe", "wininit.exe", "C:\\Windows\\System32\\lsass.exe", "", true};
        const auto v = evaluateProcess(p, base, 1700000000);
        assert(v.protectedProc && v.action == Action::Learn && v.score == 0);
    }

    // 9. 14-day EWMA baseline learning reduces novelty score for regular benign apps
    {
        EwmaBaseline base;
        ProcessSnapshot benign{9001, 100, "code.exe", "explorer.exe", "C:\\Program Files\\VSCode\\code.exe", "code.exe", true};
        for (uint64_t day = 0; day < 8; ++day) {
            const uint64_t ts = 1700000000ULL + day * 86400ULL;
            const auto v = evaluateProcess(benign, base, ts);
            assert(v.action == Action::Learn);
            updateBaseline(base, benign, v.score, ts);
        }
        assert(base.apps["c:\\program files\\vscode\\code.exe"].seenDays == 8);
        const auto vAfter = evaluateProcess(benign, base, 1700000000ULL + 9 * 86400ULL);
        assert(vAfter.score == 0 && vAfter.action == Action::Learn);
    }

    // 10. Ordinary work is not called ransomware
    {
        auto burst = [](const char* ext, bool renamed, double entropy, bool damaged) {
            BurstTracker bt;
            BurstVerdict v;
            for (int i = 0; i < 40; ++i) v = bt.observe({static_cast<uint64_t>(1000 + i * 100), "C:\\Users\\Me\\Pictures\\f" + std::to_string(i) + ext, renamed, false, entropy, damaged});
            return v.triggered;
        };
        assert(!burst(".jpg", false, 7.95, false));    // copying photos
        assert(!burst(".docx", false, 7.9, false));    // copying Office files
        assert(!burst(".jpg", true, 7.95, false));     // renaming photos in bulk
        assert(!burst(".txt", false, 4.5, false));     // unpacking a project
        assert(burst(".jpg", false, 7.95, true));      // photos encrypted in place, names kept
        assert(burst(".jpg.lockbit", true, 7.95, false));
        assert(burst(".txt", false, 7.9, false));
    }

    // 11. Only the tool that deletes restore copies is judged, not a mention of it
    {
        const EwmaBaseline base;
        auto anti = [&](const char* exe, const char* cmd) { return evaluateProcess({1, 2, exe, "explorer.exe", std::string("C:\\Windows\\System32\\") + exe, cmd, true}, base, 1700000000).isAntiBackup; };
        assert(!anti("notepad.exe", "notepad.exe C:\\notes\\vssadmin delete shadows.txt"));
        assert(!anti("bcdedit.exe", "bcdedit /set {current} recoveryenabled yes & echo now"));
        assert(!anti("wbadmin.exe", "wbadmin delete backup -keepversions:3"));
        assert(!anti("vssadmin.exe", "vssadmin list shadows"));
        assert(anti("cmd.exe", "cmd /c vssadmin delete shadows /all /quiet"));
        assert(anti("wmic.exe", "wmic shadowcopy delete"));
        assert(anti("bcdedit.exe", "bcdedit /set {default} recoveryenabled No"));
        assert(anti("wbadmin.exe", "wbadmin delete catalog -quiet"));
        assert(anti("powershell.exe", "powershell Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}"));
    }

    std::cout << "test_edr OK\n";
    return 0;
}
