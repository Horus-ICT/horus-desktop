// Horus Shield Ransomware Family Identifier, Local XOR Decryptor, and Wi-Fi Evil Twin Detector.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/rescue.h"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace horus::rescue {

static std::string toLower(const std::string& s) {
    std::string out = s;
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

static bool endsWith(const std::string& s, const char* suf) {
    const size_t n = std::strlen(suf);
    return s.size() >= n && s.compare(s.size() - n, n, suf) == 0;
}

static const char* kNmrUrl = "https://www.nomoreransom.org/en/decryption-tools.html";

FamilyMatch identify(const std::string& filename, const std::string& sampleBytes) {
    FamilyMatch m;
    const std::string lowName = toLower(filename);
    const std::string lowBody = toLower(sampleBytes.substr(0, std::min<size_t>(sampleBytes.size(), 64 * 1024)));

    struct Sig {
        const char* family;
        std::vector<const char*> exts;
        std::vector<const char*> markers;
        bool freeDecryptor;
    };

    static const std::vector<Sig> kSigs = {
        {"Phobos / 8Base", {".phobos", ".eight", ".elbie", ".faust", ".devos", ".eking", ".adage"}, {"info.hta", "all your files have been encrypted", "8base"}, true},
        {"Rhysida", {".rhysida"}, {"rhysida", "criticalbreachdetected"}, true},
        {"Akira", {".akira"}, {"akira_readme", "akira"}, true},
        {"LockBit 3.0 (Black)", {".lockbit"}, {"lockbit 3.0", "lockbit black"}, true},
        {"BlackBasta", {".basta"}, {"black basta", "blackbasta"}, true},
        {"STOP / Djvu (Offline Keys)", {".djvu", ".djvuu", ".udjvu", ".uudjvu", ".djvuq", ".gero", ".hese", ".seto", ".peta", ".moka", ".meds", ".coot", ".nopro"}, {"_readme.txt", "dont worry, you can return all your files"}, true},
        {"DoNex / Muse", {".donex", ".muse"}, {"donex"}, true},
        {"Babuk / Babyk", {".babyk", ".babuk"}, {"babuk locker", "how to restore your files"}, true},
        {"BianLian", {".bianlian"}, {"bianlian"}, true},
        {"RagnarLocker", {".ragnar"}, {"ragnar_locker", "ragnarok"}, true},
        {"FunkSec / Jett / Midnight", {".funksec", ".jett", ".midnight"}, {"funksec", "midnight ransomware"}, true},
        {"TeslaCrypt / Dharma / GandCrab", {".vvv", ".ccc", ".dharma", ".wallet", ".crab", ".gcrab"}, {"teslacrypt", "gandcrab"}, true},
    };

    for (const auto& s : kSigs) {
        bool hit = false;
        for (const char* ext : s.exts) {
            if (endsWith(lowName, ext)) { hit = true; break; }
        }
        if (!hit && !lowBody.empty()) {
            for (const char* mk : s.markers) {
                if (lowBody.find(mk) != std::string::npos) { hit = true; break; }
            }
        }
        if (hit) {
            m.matched = true;
            m.family = s.family;
            m.hasFreeDecryptor = s.freeDecryptor;
            m.officialUrl = kNmrUrl;
            m.hintEg = "لقينا تطابق مع عائلة " + m.family + " — ليها أداة فك تشفير مجانية رسمية على موقع No More Ransom (متدفعش أي فدية!).";
            m.hintAr = "تم التعرّف على عائلة " + m.family + " — تتوفر أداة فك تشفير مجانية رسمية عبر مشروع No More Ransom (لا تدفع أي فدية!).";
            m.hintEn = "Matched " + m.family + " — an official free decryptor is available via The No More Ransom Project (never pay the ransom!).";
            return m;
        }
    }
    return m;
}

std::string tryRepeatingXorDecrypt(const std::string& originalPlain, const std::string& originalEncrypted, const std::string& targetEncrypted) {
    if (originalPlain.size() < 16 || originalPlain.size() != originalEncrypted.size() || targetEncrypted.empty()) return {};
    std::string keystream(originalPlain.size(), '\0');
    for (size_t i = 0; i < originalPlain.size(); ++i) {
        keystream[i] = static_cast<char>(static_cast<unsigned char>(originalPlain[i]) ^ static_cast<unsigned char>(originalEncrypted[i]));
    }
    // Find smallest repeating period p in 1..min(256, len/2)
    const size_t maxP = std::min<size_t>(256, keystream.size() / 2);
    size_t foundP = 0;
    for (size_t p = 1; p <= maxP; ++p) {
        bool ok = true;
        for (size_t i = p; i < keystream.size(); ++i) {
            if (keystream[i] != keystream[i % p]) { ok = false; break; }
        }
        if (ok) { foundP = p; break; }
    }
    if (foundP == 0) return {};
    std::string out = targetEncrypted;
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<char>(static_cast<unsigned char>(out[i]) ^ static_cast<unsigned char>(keystream[i % foundP]));
    }
    return out;
}

static bool isWeakAuth(const std::string& auth) {
    const std::string low = toLower(auth);
    return low.find("open") != std::string::npos || low.find("wep") != std::string::npos || low == "none";
}

EvilTwinAlert checkEvilTwin(const std::string& ssid, const std::string& bssid, const std::string& auth, const std::map<std::string, WifiPin>& pinned) {
    EvilTwinAlert a;
    if (ssid.empty()) return a;
    auto it = pinned.find(ssid);
    if (it == pinned.end()) return a;
    const std::string curMac = toLower(bssid);
    const std::string oldMac = toLower(it->second.bssid);
    if (!isWeakAuth(it->second.auth) && isWeakAuth(auth)) {
        a.alert = true;
        a.downgraded = true;
        a.detail = "Wi-Fi '" + ssid + "' downgraded from " + it->second.auth + " to " + auth;
    }
    if (!oldMac.empty() && !curMac.empty() && oldMac != curMac) {
        a.alert = true;
        a.bssidChanged = true;
        if (!a.detail.empty()) a.detail += "; ";
        a.detail += "BSSID changed (" + oldMac + " -> " + curMac + ")";
    }
    return a;
}

}  // namespace horus::rescue
