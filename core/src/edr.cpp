// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/edr.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <set>

namespace horus::edr {

namespace {

std::string lowerStr(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string baseName(const std::string& p) {
    const size_t pos = p.find_last_of("\\/");
    return pos == std::string::npos ? p : p.substr(pos + 1);
}

bool containsAny(const std::string& hay, const std::vector<std::string>& needles) {
    for (const auto& n : needles) {
        if (hay.find(n) != std::string::npos) return true;
    }
    return false;
}

}  // namespace

double shannonEntropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    std::array<size_t, 256> freq{};
    for (size_t i = 0; i < len; ++i) freq[data[i]]++;
    double h = 0.0;
    const double inv = 1.0 / static_cast<double>(len);
    for (size_t c : freq) {
        if (c == 0) continue;
        const double p = static_cast<double>(c) * inv;
        h -= p * std::log2(p);
    }
    return h;
}

double shannonEntropy(const std::string& text) {
    return shannonEntropy(reinterpret_cast<const uint8_t*>(text.data()), text.size());
}

bool isRansomNoteName(const std::string& pathOrName) {
    const std::string n = lowerStr(baseName(pathOrName));
    if (n.empty()) return false;
    static const std::vector<std::string> patterns = {
        "readme_decrypt", "decrypt_files", "decrypt_instructions", "how_to_decrypt",
        "how_to_recover", "restore_files", "recover_files", "ransom_note",
        "your_files_are_encrypted", "all_your_files", "read_me_for_decrypt"
    };
    return containsAny(n, patterns);
}

bool hasRansomExtension(const std::string& pathOrName) {
    const std::string n = lowerStr(baseName(pathOrName));
    static const std::vector<std::string> exts = {
        ".locked", ".crypted", ".encrypted", ".crypt", ".enc", ".lockbit",
        ".akira", ".ryuk", ".conti", ".blackcat", ".alphv", ".wannacry", ".wncry", ".cerber"
    };
    for (const auto& ext : exts) {
        if (n.size() > ext.size() && n.compare(n.size() - ext.size(), ext.size(), ext) == 0) return true;
    }
    return false;
}

bool isCompressedFormat(const std::string& pathOrName) {
    const std::string n = lowerStr(baseName(pathOrName));
    const size_t dot = n.find_last_of('.');
    if (dot == std::string::npos) return false;
    static const std::set<std::string> k = {
        "jpg", "jpeg", "png", "gif", "webp", "heic", "heif", "avif", "mp4", "mov", "mkv", "avi", "webm", "3gp", "mp3", "m4a", "aac", "ogg", "opus", "flac",
        "wma", "wmv", "zip", "rar", "7z", "gz", "xz", "bz2", "zst", "cab", "iso", "apk", "jar", "docx", "xlsx", "pptx", "odt", "ods", "odp", "epub", "pdf",
        "psd", "ai", "msi", "exe", "dll", "kdbx", "pst", "ost", "vhdx", "vmdk"};
    return k.count(n.substr(dot + 1)) > 0;
}

BurstVerdict BurstTracker::observe(const FileEvent& ev) {
    m_events.push_back(ev);
    // Keep strictly a 5-second (5000ms) sliding window
    while (!m_events.empty() && ev.timeMs >= m_events.front().timeMs && (ev.timeMs - m_events.front().timeMs) > 5000) {
        m_events.pop_front();
    }
    // Cap deque size to prevent unbounded memory on extreme bursts
    while (m_events.size() > 512) m_events.pop_front();

    std::set<std::string> uniqueFiles;
    std::set<std::string> highEntFiles;
    std::set<std::string> renamedFiles;
    std::set<std::string> lockedFiles;   // renamed to an ending ransomware adds; renaming photos in bulk is ordinary
    bool ransomNote = false;
    bool baitTouched = false;
    std::vector<std::string> sampleEv;

    for (const auto& e : m_events) {
        const std::string lp = lowerStr(e.path);
        uniqueFiles.insert(lp);
        // copying photos or Office files also writes random-looking bytes, so those count only when their header is gone
        if (e.entropy >= 7.5 && (e.damaged || !isCompressedFormat(lp))) highEntFiles.insert(lp);
        if (e.renamed || hasRansomExtension(lp)) renamedFiles.insert(lp);
        if (hasRansomExtension(lp)) lockedFiles.insert(lp);
        if (isRansomNoteName(lp)) ransomNote = true;
        if (e.isBait) baitTouched = true;
        if (sampleEv.size() < 6) sampleEv.push_back(baseName(e.path));
    }

    BurstVerdict v;
    v.filesInWindow = uniqueFiles.size();
    v.highEntropyFiles = highEntFiles.size();
    v.renamedFiles = renamedFiles.size();
    v.ransomNoteSeen = ransomNote;
    v.baitTouched = baitTouched;
    const size_t hasExt = lockedFiles.size();

    const bool massEncrypt = (v.filesInWindow >= 10) && (v.highEntropyFiles >= 5 || hasExt >= 5);
    const bool noteWithRenames = ransomNote && (hasExt >= 3 || v.highEntropyFiles >= 3);

    if (baitTouched || massEncrypt || noteWithRenames) {
        v.triggered = true;
        // Windows does not say which program wrote a file, so no program is named or stopped here
        v.title = {"احتمال فدية: ملفات بتتغيّر بسرعة", "احتمال فدية: ملفات تتغيّر بسرعة", "Possible ransomware: files are changing fast"};
        const std::string n = std::to_string(v.filesInWindow);
        v.reason = baitTouched
            ? Text{"ملف الطُعم اتغيّر، والمفروض محدش يلمسه. لو مش إنت اللي عدّلته، افصل النت واقفل الجهاز وخد نسخة من ملفاتك.",
                   "تغيّر ملف الطُعم، ولا ينبغي أن يلمسه أحد. إن لم تعدّله أنت، فافصل الإنترنت وأغلق الجهاز واحتفظ بنسخة من ملفاتك.",
                   "The bait file changed, and nobody should touch it. If it was not you, disconnect the internet, shut the PC down and secure a copy of your files."}
            : Text{n + " ملفات اتغيّرت في 5 ثواني وشكلها اتشفّر. لو مش إنت اللي بتضغط أو بتشفّر ملفات دلوقتي، افصل النت واقفل الجهاز.",
                   "تغيّر " + n + " ملفات خلال 5 ثوانٍ ويبدو أنها شُفّرت. إن لم تكن تضغط أو تشفّر ملفات الآن، فافصل الإنترنت وأغلق الجهاز.",
                   n + " files changed within 5 seconds and look encrypted. Unless you are compressing or encrypting files now, disconnect the internet and shut the PC down."};
        v.evidence = std::move(sampleEv);
    }
    return v;
}

EdrVerdict evaluateProcess(const ProcessSnapshot& proc, const EwmaBaseline& base, uint64_t nowEpochSec) {
    EdrVerdict out;
    const std::string child = lowerStr(proc.name);
    const std::string parent = lowerStr(proc.parentName);
    const std::string path = lowerStr(proc.path);
    const std::string cmd = lowerStr(proc.commandLine);

    out.protectedProc = horus::behavior::isProtectedSystemProcess(child);
    if (out.protectedProc) return out;

    const std::string appKey = !path.empty() ? path : child;
    const auto it = base.apps.find(appKey);
    const bool isMatureTrusted = (it != base.apps.end() && it->second.seenDays >= 7 && it->second.ewmaScore < 20.0);

    // 1. Base lineage score from existing horus::behavior rules
    horus::behavior::Baseline legacyBase;
    if (it != base.apps.end()) legacyBase.knownApps.insert(appKey);
    const auto legacy = horus::behavior::evaluate({proc.pid, proc.parentPid, proc.name, proc.parentName, proc.path}, legacyBase);
    int score = 0;

    // Weight 1: Novelty (0..15)
    if (it == base.apps.end()) {
        score += 10;
    } else if (isMatureTrusted) {
        score -= 10;   // mature 7-14 day learned app gets trust discount (never suppresses anti-backup/stealer!)
    }

    // Weight 2: Unsigned binary in Temp / Downloads / Public (0..30)
    const bool inRiskyDir = path.find("\\appdata\\local\\temp\\") != std::string::npos ||
                            path.find("\\windows\\temp\\") != std::string::npos ||
                            path.find("\\users\\public\\") != std::string::npos ||
                            path.find("\\downloads\\") != std::string::npos;
    if (!proc.signedBinary && inRiskyDir && it == base.apps.end()) {
        score += 25;
        out.evidence.push_back("Unsigned new binary in risky folder: " + proc.path);
    }

    // Weight 3: Suspicious parent -> child LOLBin lineage (from legacy rules)
    if (legacy.score >= 70 && !legacy.reason.empty()) {
        score += 55;
        out.evidence.push_back(legacy.reason);
    }

    // Weight 4: Anti-backup / shadow-copy destruction commands (+90 -> immediate AutoFreeze!)
    // judged only for the tool that does it, or a shell told to: a file name or a script text that mentions it is not it
    const auto has = [&](const char* w) { return cmd.find(w) != std::string::npos; };
    const bool shell = child == "cmd.exe" || child == "powershell.exe" || child == "pwsh.exe";
    const auto tool = [&](const char* exe) { return child == exe || shell; };
    const bool antiBackupCmd =
        (tool("vssadmin.exe") && has("vssadmin") && has("delete shadows")) ||
        (tool("wmic.exe") && has("wmic") && has("shadowcopy delete")) ||
        (tool("wbadmin.exe") && has("wbadmin") && has("delete") && !has("-keepversions") && (has("catalog") || has("systemstatebackup") || has("delete backup"))) ||
        (tool("bcdedit.exe") && has("bcdedit") && (has("recoveryenabled no") || has("recoveryenabled off"))) ||
        (shell && has("win32_shadowcopy") && (has(".delete(") || has("remove-wmiobject") || has("remove-ciminstance")));

    if (antiBackupCmd) {
        out.isAntiBackup = true;
        score += 95;
        out.key = "edr-shadow-delete";
        out.evidence.push_back("Shadow-copy / backup destruction command: " + proc.commandLine);
    }

    // Weight 5: Obfuscated PowerShell / LOLBin download-exec (+55..65)
    const bool obfPs = containsAny(cmd, {"-encodedcommand", " -enc ", "frombase64string", "invoke-expression", "downloadstring", " -w hidden", "-windowstyle hidden"});
    const bool lolDownload = containsAny(cmd, {"certutil", "mshta http", "bitsadmin /transfer", "regsvr32 /s /n /u /i:http", "rundll32 javascript:"}) &&
                             (cmd.find("http") != std::string::npos || cmd.find("urlcache") != std::string::npos);
    if (obfPs) {
        score += 65;
        if (out.key.empty()) out.key = "edr-obf-powershell";
        out.evidence.push_back("Obfuscated / hidden script execution: " + proc.commandLine);
    }
    if (lolDownload) {
        score += 60;
        if (out.key.empty()) out.key = "edr-lolbin-download";
        out.evidence.push_back("LOLBin remote payload fetch: " + proc.commandLine);
    }

    // Command-line entropy bonus (high-entropy obfuscated payloads >= 64 chars)
    if (proc.commandLine.size() >= 64 && shannonEntropy(proc.commandLine) >= 4.75 && (obfPs || !proc.signedBinary)) {
        score += 15;
        out.evidence.push_back("High-entropy obfuscated command line");
    }

    // Weight 6: InfoStealer targeting browser credentials or LSASS dump (+70)
    const bool stealerCmd = containsAny(cmd, {"\\user data\\default\\login data", "\\user data\\local state", "logins.json", "comsvcs.dll", "minidump"});
    if (stealerCmd && !proc.signedBinary) {
        out.isInfoStealer = true;
        score += 70;
        if (out.key.empty()) out.key = "edr-infostealer";
        out.evidence.push_back("Credential / browser-vault targeting command: " + proc.commandLine);
    }

    (void)nowEpochSec;
    out.score = std::clamp(score, 0, 100);
    if (out.key.empty()) out.key = "edr-anomaly";

    if (out.isAntiBackup) {
        out.action = Action::AutoFreeze;
        out.title = {"برنامج بيمسح نسخ الاسترجاع بتاعة Windows", "برنامج يحذف نسخ الاسترجاع في Windows", "A program is deleting Windows restore copies"};
        out.reason = {"«" + proc.name + "» طلب يمسح نسخ الاسترجاع. الفدية بتعمل كده قبل ما تشفّر، وبرامج النسخ الاحتياطي ساعات بتعملها. لو مش إنت، افصل النت.",
                      "طلب «" + proc.name + "» حذف نسخ الاسترجاع. تفعل الفدية ذلك قبل التشفير، وتفعله برامج النسخ الاحتياطي أحيانًا. إن لم تكن أنت، فافصل الإنترنت.",
                      "'" + proc.name + "' asked to delete restore copies. Ransomware does this before it encrypts, and backup programs sometimes do it too. If it was not you, disconnect the internet."};
    } else if (out.score >= 70) {
        out.action = Action::FreezeRecommend;
        out.title = {"سلوك خبيث عالي الخطورة: " + proc.name,
                     "سلوك خبيث عالي الخطورة: " + proc.name,
                     "High-risk malicious behavior: " + proc.name};
        out.reason = {"تم رصد سلوك غير طبيعي خطير (درجة الشذوذ " + std::to_string(out.score) + "/100). يُنصح بتجميد العملية فوراً ومراجعتها.",
                      "تم رصد سلوك غير طبيعي عالي الخطورة (درجة الشذوذ " + std::to_string(out.score) + "/100). يُنصح بتجميد العملية فورًا ومراجعتها.",
                      "High-risk anomaly detected (score " + std::to_string(out.score) + "/100). Freeze and inspect this process."};
    } else if (out.score >= 40) {
        out.action = Action::Alert;
        out.title = {"سلوك غير معتاد يحتاج مراجعة: " + proc.name,
                     "سلوك غير معتاد يستحق المراجعة: " + proc.name,
                     "Unusual process behavior to review: " + proc.name};
        out.reason = {"درجة الشذوذ " + std::to_string(out.score) + "/100 مقارنة ببصمة استخدامك المعتادة.",
                      "درجة الشذوذ " + std::to_string(out.score) + "/100 مقارنةً بنمط استخدامك المعتاد.",
                      "Anomaly score " + std::to_string(out.score) + "/100 compared to your learned baseline."};
    } else {
        out.action = Action::Learn;
    }
    return out;
}

void updateBaseline(EwmaBaseline& base, const ProcessSnapshot& proc, int observedScore, uint64_t nowEpochSec) {
    if (observedScore >= 40) return;   // never learn suspicious behavior as normal!
    const std::string path = lowerStr(proc.path);
    if (path.find("\\appdata\\local\\temp\\") != std::string::npos || path.find("\\windows\\temp\\") != std::string::npos) return;
    const std::string key = !path.empty() ? path : lowerStr(proc.name);
    if (key.empty()) return;
    if (base.apps.find(key) == base.apps.end() && base.apps.size() >= 2000) return;

    const uint64_t today = nowEpochSec / 86400ULL;
    auto& prof = base.apps[key];
    constexpr double kAlpha = 0.2;
    if (prof.seenCount == 0) {
        prof.ewmaScore = static_cast<double>(observedScore);
        prof.firstSeenDay = today;
        prof.lastSeenDay = today;
        prof.seenDays = 1;
    } else {
        prof.ewmaScore = kAlpha * static_cast<double>(observedScore) + (1.0 - kAlpha) * prof.ewmaScore;
        if (today > prof.lastSeenDay) {
            prof.lastSeenDay = today;
            prof.seenDays++;
        }
    }
    prof.seenCount++;
}

}  // namespace horus::edr
