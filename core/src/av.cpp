// Horus Shield AV Heuristics, Format-Aware Validation (FAV), and Quarantine Vault helpers.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/av.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstring>

namespace horus::av {

static std::string toLower(const std::string& s) {
    std::string out = s;
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

static bool endsWith(const std::string& s, const char* suf) {
    const size_t n = std::strlen(suf);
    return s.size() >= n && s.compare(s.size() - n, n, suf) == 0;
}

double shannonEntropy(const std::string& bytes) {
    if (bytes.empty()) return 0.0;
    std::array<size_t, 256> freq{};
    for (unsigned char b : bytes) ++freq[b];
    const double len = static_cast<double>(bytes.size());
    double h = 0.0;
    for (size_t c : freq) {
        if (!c) continue;
        const double p = static_cast<double>(c) / len;
        h -= p * std::log2(p);
    }
    return h;
}

bool formatIntact(const std::string& filename, const std::string& bytes) {
    if (bytes.size() < 8) return true; // ignore tiny/empty placeholders
    const std::string low = toLower(filename);
    auto u8 = [&](size_t i) -> unsigned char { return static_cast<unsigned char>(bytes[i]); };

    if (endsWith(low, ".pdf")) {
        return bytes.rfind("%PDF-", 0) == 0;
    }
    if (endsWith(low, ".docx") || endsWith(low, ".xlsx") || endsWith(low, ".pptx") || endsWith(low, ".zip")) {
        return u8(0) == 0x50 && u8(1) == 0x4B && (u8(2) == 0x03 || u8(2) == 0x05 || u8(2) == 0x07);
    }
    if (endsWith(low, ".jpg") || endsWith(low, ".jpeg")) {
        return u8(0) == 0xFF && u8(1) == 0xD8 && u8(2) == 0xFF;
    }
    if (endsWith(low, ".png")) {
        return u8(0) == 0x89 && u8(1) == 0x50 && u8(2) == 0x4E && u8(3) == 0x47 &&
               u8(4) == 0x0D && u8(5) == 0x0A && u8(6) == 0x1A && u8(7) == 0x0A;
    }
    return true;
}

bool hasDoubleExtension(const std::string& filename) {
    const std::string low = toLower(filename);
    static const char* kDocs[] = {".pdf.", ".doc.", ".docx.", ".xls.", ".xlsx.", ".jpg.", ".jpeg.", ".png.", ".txt.", ".mp4."};
    static const char* kExecs[] = {".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jse", ".ps1", ".com", ".pif", ".hta", ".msi"};
    for (const char* doc : kDocs) {
        if (low.find(doc) != std::string::npos) {
            for (const char* ex : kExecs) {
                if (endsWith(low, ex)) return true;
            }
        }
    }
    return false;
}

static bool isScriptExt(const std::string& low) {
    static const char* kScripts[] = {".ps1", ".vbs", ".vbe", ".js", ".jse", ".bat", ".cmd", ".hta", ".wsf"};
    for (const char* s : kScripts)
        if (endsWith(low, s)) return true;
    return false;
}

Verdict analyze(const std::string& filename, const std::string& bytes, bool signedOk, bool knownMalware, bool fromWeb, bool modelJudges) {
    Verdict v;
    const std::string lowName = toLower(filename);
    v.entropy = shannonEntropy(bytes);
    v.doubleExt = hasDoubleExtension(filename);
    v.isPe = bytes.size() >= 64 && bytes[0] == 'M' && bytes[1] == 'Z';
    v.formatCorrupt = !formatIntact(filename, bytes);

    if (knownMalware) {
        v.score += 95;
        v.reasons.push_back("known-malware-sha256");
    }

    // Standard EICAR benign antivirus test string (split so static AV scanners never flag our binary)
    const std::string eicarPrefix = std::string("X5O!P%@AP[4\\PZX54(P^)7CC)7}$") + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    if (bytes.find(eicarPrefix) != std::string::npos) {
        v.score += 95;
        v.reasons.push_back("eicar-test-signature");
    }

    if (v.doubleExt) {
        v.score += 50;
        v.reasons.push_back("double-extension");
    }

    if (v.formatCorrupt) {
        v.score += 35;
        v.reasons.push_back("corrupt-file-header-fav");
    }

    if (v.isPe && !signedOk && !modelJudges) {
        if (v.entropy >= 7.25) {
            v.score += 35;
            v.reasons.push_back("high-entropy-packed-pe");
        }
        // Check for classic process-injection / credential-dumping API clusters in unsigned binaries
        int apiHits = 0;
        static const char* kDangerApis[] = {
            "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
            "NtUnmapViewOfSection", "MiniDumpWriteDump", "LsaRetrievePrivateData"
        };
        for (const char* api : kDangerApis) {
            if (bytes.find(api) != std::string::npos) ++apiHits;
        }
        if (apiHits >= 2) {
            v.score += 40;
            v.reasons.push_back("pe-injection-api-cluster");
        }
        if (fromWeb) {
            v.score += 20;
            v.reasons.push_back("unsigned-pe-from-web");
        }
    }

    if (isScriptExt(lowName)) {
        const std::string lowBody = toLower(bytes.substr(0, std::min<size_t>(bytes.size(), 128 * 1024)));
        int scriptHits = 0;
        static const char* kScriptPatterns[] = {
            "-encodedcommand", "-enc ", "frombase64string", "invoke-expression",
            "downloadstring", "net.webclient", "vssadmin delete shadows", "add-mppreference -exclusion"
        };
        for (const char* pat : kScriptPatterns) {
            if (lowBody.find(pat) != std::string::npos) ++scriptHits;
        }
        if (scriptHits >= 2) {
            v.score += 55;
            v.reasons.push_back("obfuscated-dropper-script");
        } else if (scriptHits == 1) {
            v.score += 25;
            v.reasons.push_back("suspicious-script-command");
        }
    }

    if (v.score > 100) v.score = 100;
    if (v.score >= 70) v.level = "danger";
    else if (v.score >= 30) v.level = "suspicious";
    else v.level = "clean";
    return v;
}

std::string vaultTransform(const std::string& data, const std::string& keyHex) {
    if (data.empty() || keyHex.empty()) return data;
    std::string out = data;
    const size_t klen = keyHex.size();
    for (size_t i = 0; i < out.size(); ++i) {
        const unsigned char k = static_cast<unsigned char>(keyHex[i % klen] ^ static_cast<unsigned char>((i * 31u + 0x5Au) & 0xFFu));
        out[i] = static_cast<char>(static_cast<unsigned char>(out[i]) ^ k);
    }
    return out;
}

}  // namespace horus::av
