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

namespace {
struct Family {
    const char* name;
    std::vector<const char*> exts;      // the ending the family adds to a file's name
    std::vector<const char*> markers;   // words in its ransom note
    Text limit;                         // which victims the free tool can help; never left out
};

const Text kSome{"بس مش بتنفع مع كل النسخ", "لكنها لا تنفع مع كل الإصدارات", "but it does not work for every version"};

// Tools listed by No More Ransom and their makers' limits, read on 2026-12-31. A tool is never promised to work.
const std::vector<Family>& families() {
    static const std::vector<Family> k = {
        {"Phobos / 8Base", {".phobos", ".8base", ".eight", ".elbie", ".faust", ".devos", ".eking", ".adage"}, {"8base", "phobos"}, kSome},
        {"Rhysida", {".rhysida"}, {"rhysida"},
         {"بس للي اتصاب بنسخة Windows منها، ومش كل النسخ", "لكنها لمن أصيب بإصدار Windows منها، وليس لكل الإصدارات", "but only for its Windows version, and not every build"}},
        {"Akira", {".akira"}, {"akira"},
         {"بس للنسخة الأولى من 2023، والنسخ الأحدث غالبًا مالهاش حل", "لكنها للإصدار الأول من 2023، والإصدارات الأحدث لا حل لها غالبًا", "but only for its first version from 2023; newer ones usually have no solution"}},
        {"LockBit 3.0", {".lockbit"}, {"lockbit"},
         {"بس للي الشرطة لقت مفاتيحهم، والأداة بتقولك لو إنت منهم", "لكنها لمن عثرت الشرطة على مفاتيحهم، والأداة تخبرك إن كنت منهم", "but only for victims whose keys the police found; the tool tells you if you are one"}},
        {"Black Basta", {".basta"}, {"black basta", "blackbasta"},
         {"بس لنسخ من آخر 2022 لآخر 2023 تقريبًا", "لكنها لإصدارات من أواخر 2022 إلى أواخر 2023 تقريبًا", "but only for versions from about late 2022 to late 2023"}},
        {"STOP / Djvu", {".djvu", ".djvuu", ".udjvu", ".uudjvu", ".djvuq", ".gero", ".hese", ".seto", ".peta", ".moka", ".meds", ".coot", ".nopro"},
         {"dont worry, you can return all your files", "don't worry, you can return all your files"},
         {"بس للملفات اللي اتشفّرت بمفتاح أوفلاين معروف", "لكنها للملفات المشفّرة بمفتاح دون اتصال معروف", "but only for files encrypted with a known offline key"}},
        {"DoNex", {".donex"}, {"donex"}, kSome},
        {"Babuk", {".babyk", ".babuk"}, {"babuk"},
         {"بس للي مفاتيحهم معروفة", "لكنها لمن كانت مفاتيحهم معروفة", "but only where the attacker's key is known"}},
        {"BianLian", {".bianlian"}, {"bianlian"}, kSome},
        {"Ragnarok", {".ragnarok", ".ragnarok_cry"}, {"ragnarok"}, kSome},
        {"FunkSec", {".funksec"}, {"funksec"}, kSome},
        {"Jett", {".jett"}, {"jett"}, kSome},
        {"Midnight", {".midnight"}, {"midnight ransom"}, kSome},
        {"TeslaCrypt", {".vvv", ".ccc"}, {"teslacrypt"}, kSome},
        {"Dharma", {".dharma", ".wallet"}, {}, {"بس للنسخ القديمة منها", "لكنها للإصدارات القديمة منها", "but only for its early versions"}},
        {"GandCrab", {".gdcb", ".crab", ".krab"}, {"gandcrab"},
         {"بس للنسخ 1 و4 و5 لحد 5.2", "لكنها للإصدارات 1 و4 و5 حتى 5.2", "but only for versions 1, 4 and 5 up to 5.2"}},
    };
    return k;
}

bool has(const std::string& s, const char* w) { return s.find(w) != std::string::npos; }

/** A ransom note speaks to the victim about their files and how to get them back. A text that only names a family is not one. */
bool isRansomNote(const std::string& name, const std::string& body) {
    if (!endsWith(name, ".txt") && !endsWith(name, ".hta") && !endsWith(name, ".html") && !endsWith(name, ".htm")) return false;
    const bool yours = has(body, "your files") || has(body, "your data") || has(body, "your network") || has(body, "your company") || has(body, "your documents");
    const bool locked = has(body, "encrypted") || has(body, "return all your files");
    const bool pay = has(body, "decrypt") || has(body, "bitcoin") || has(body, ".onion") || has(body, "tor browser") || has(body, "ransom");
    return yours && locked && pay;
}
}  // namespace

FamilyMatch identify(const std::string& filename, const std::string& sampleBytes) {
    FamilyMatch m;
    const std::string name = toLower(filename);
    const std::string body = toLower(sampleBytes.substr(0, std::min<size_t>(sampleBytes.size(), 64 * 1024)));
    const bool note = isRansomNote(name, body);
    for (const auto& f : families()) {
        bool hit = false;
        for (const char* ext : f.exts) {
            // .wallet is an ordinary ending too; Dharma's files also carry the victim's number: name.id-1234ABCD.[mail].wallet
            if (std::strcmp(ext, ".wallet") == 0 && !has(name, ".id-")) continue;
            if (endsWith(name, ext)) { hit = true; break; }
        }
        if (!hit && note)
            for (const char* w : f.markers) if (has(body, w)) { hit = true; break; }
        if (!hit) continue;
        m.matched = true;
        m.family = f.name;
        m.hasTool = true;
        m.officialUrl = kNmrUrl;
        m.hint = {"الملف ده شبه ملفات فدية " + m.family + ". ده احتمال مش تأكيد. فيه أداة مجانية على موقع No More Ransom، " + f.limit.eg +
                      ". قبل ما تجرّبها: نضّف الجهاز من الفيروس، وخد نسخة من الملفات المشفّرة زي ما هي. ومتدفعش الفدية.",
                  "هذا الملف يشبه ملفات فدية " + m.family + ". هذا احتمال وليس تأكيدًا. توجد أداة مجانية على موقع No More Ransom، " + f.limit.ar +
                      ". قبل تجربتها: نظّف الجهاز من البرنامج الخبيث، واحتفظ بنسخة من الملفات المشفّرة كما هي. ولا تدفع الفدية.",
                  "This file looks like those of " + m.family + " ransomware. That is a possibility, not a certainty. There is a free tool on No More Ransom, " + f.limit.en +
                      ". Before you try it: clean the malware off the PC and keep a copy of the encrypted files as they are. Do not pay the ransom."};
        return m;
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
