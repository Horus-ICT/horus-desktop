// Every finding speaks the three languages: Egyptian Arabic, Modern Standard Arabic and English (working rule 5).
// A finding that leaves a language empty, writes English with Arabic letters, writes the Arabic ones without any, or
// copies the Egyptian text as its MSA fails here.
#pragma once
#include "horus/core.h"

#include <cstdio>
#include <string>
#include <vector>

/** True when the UTF-8 text holds at least one Arabic letter (U+0600..U+06FF: lead bytes 0xD8..0xDB). */
inline bool hasArabic(const std::string& s) {
    for (unsigned char c : s)
        if (c >= 0xD8 && c <= 0xDB) return true;
    return false;
}

inline bool threeLanguages(const horus::Text& t, const std::string& where) {
    bool ok = !t.eg.empty() && !t.ar.empty() && !t.en.empty() && hasArabic(t.eg) && hasArabic(t.ar) && !hasArabic(t.en);
    if (!ok) std::printf("  not in three languages (%s): eg \"%s\" | ar \"%s\" | en \"%s\"\n", where.c_str(), t.eg.c_str(), t.ar.c_str(), t.en.c_str());
    return ok;
}

inline bool threeLanguages(const std::vector<horus::Finding>& fs) {
    bool ok = true;
    for (const auto& f : fs) {
        ok = threeLanguages(f.title, f.key + " title") && ok;
        ok = threeLanguages(f.why, f.key + " why") && ok;
        ok = threeLanguages(f.todo, f.key + " todo") && ok;
        if (f.title.eg + f.why.eg + f.todo.eg == f.title.ar + f.why.ar + f.todo.ar) {
            std::printf("  MSA is a copy of the Egyptian text (%s)\n", f.key.c_str());
            ok = false;
        }
    }
    return ok;
}
