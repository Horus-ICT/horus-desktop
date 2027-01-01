// See horus/arrivals.h.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/arrivals.h"

#include <cstring>

namespace horus::arrivals {
namespace {
constexpr size_t kMost = 200;                  // files waiting at once
constexpr uint64_t kStill = 1500;              // the same size for this long: finished
constexpr uint64_t kGiveUp = 30 * 60 * 1000;   // still being written after half an hour
}

bool unfinished(const std::string& name) {
    static const char* kinds[] = {".crdownload", ".part", ".partial", ".download", ".opdownload", ".tmp", ".!ut", ".aria2", ".fdmdownload", ".idm"};
    std::string low = name;
    for (char& c : low) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    for (const char* k : kinds) { const size_t n = std::strlen(k); if (low.size() >= n && low.compare(low.size() - n, n, k) == 0) return true; }
    return low.rfind("~$", 0) == 0 || low == "desktop.ini" || low == "thumbs.db";
}

bool Waiting::note(const std::string& path, uint64_t now) {
    const auto it = files_.find(path);
    if (it != files_.end()) { it->second.since = now; it->second.size = -2; return true; }
    if (files_.size() >= kMost) return false;
    files_[path] = {now, now, -2};
    return true;
}

std::vector<std::string> Waiting::ready(uint64_t now, const std::function<int64_t(const std::string&)>& size) {
    std::vector<std::string> out;
    for (auto it = files_.begin(); it != files_.end();) {
        File& f = it->second;
        const int64_t s = size(it->first);
        if (s != f.size) { f.size = s; f.since = now; }
        if (s > 0 && now - f.since >= kStill) { out.push_back(it->first); it = files_.erase(it); }
        else if (now - f.first >= kGiveUp || (s <= 0 && now - f.since >= 60000)) it = files_.erase(it);   // gone, or empty
        else ++it;
    }
    return out;
}

std::optional<guard::Alert> alertFor(const std::string& path, const std::string& name, const av::FileLook& look) {
    if (!look.read || (!look.known && look.verdict.score < 30)) return std::nullopt;
    const bool danger = look.known || look.verdict.level == "danger";
    guard::Alert a;
    a.key = "file:" + path;
    a.sev = look.known ? Sev::Crit : danger ? Sev::High : Sev::Med;
    if (look.known) {
        a.title = {"ملف خبيث نزل على جهازك: " + name, "نزل ملف خبيث على جهازك: " + name, "Known malware arrived on your PC: " + name};
        a.body = {"الملف ده مطابق لبرنامج خبيث معروف. متفتحوش، وافحصه من Horus Shield واعزله.",
                  "هذا الملف مطابق لبرنامج خبيث معروف. لا تفتحه، وافحصه من Horus Shield واعزله.",
                  "It matches known malware. Do not open it. Check it in Horus Shield and quarantine it."};
    } else if (danger) {
        a.title = {"ملف خطر نزل على جهازك: " + name, "نزل ملف خطر على جهازك: " + name, "A dangerous file arrived on your PC: " + name};
        a.body = {"فيه علامات قوية من اللي بتكون في البرامج الخبيثة. متفتحوش غير لو واثق في مصدره.",
                  "فيه علامات قوية تظهر عادةً في البرامج الخبيثة. لا تفتحه إلا إذا كنت تثق في مصدره.",
                  "It has strong signs seen in malware. Do not open it unless you trust where it came from."};
    } else {
        a.title = {"ملف محتاج مراجعة: " + name, "ملف يحتاج إلى مراجعة: " + name, "A file to check before opening: " + name};
        a.body = {"راجع الملف جالك منين قبل ما تفتحه، وافحصه من Horus Shield.",
                  "راجع مصدر الملف قبل فتحه، وافحصه من Horus Shield.",
                  "Check where it came from before opening it, and check it in Horus Shield."};
    }
    a.evidence.push_back("File: " + path);
    if (!look.inside.empty()) a.evidence.push_back("Inside the ZIP: " + look.inside);
    if (!look.sha256.empty()) a.evidence.push_back("SHA-256: " + look.sha256);
    for (const auto& r : look.verdict.reasons) a.evidence.push_back("Sign: " + r);
    return a;
}

}  // namespace horus::arrivals
