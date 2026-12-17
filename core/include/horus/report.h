// The report: allow list, verdict, score out of 100 and the JSON written for the screens. v0.7's rules, with an allow list
// that cannot hide indicators of compromise. No Windows calls here.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/core.h"

#include <string>
#include <vector>

namespace horus::report {

/**
 * What the person marked as known and fine. Only finding keys and SHA-256 hashes: v0.7 also took path patterns, but a
 * program dropped at an allowed path would then hide itself. The file is the person's, on their computer.
 */
struct AllowList { std::vector<std::string> keys, hashes; };

/** Parses allowlist.json ({"keys":[...],"hashes":[...]}); an unreadable file gives an empty list and [error] says why. */
AllowList parseAllowList(const std::string& json, std::string* error = nullptr);

/** Strong indicators that no allow list entry can hide: cleared logs, Defender threats, C2 contact, known malware hashes. */
bool unallowable(const Finding& f);

struct Report {
    std::string status;     // "compromised", "suspicious" or "clean" (v0.7's three)
    std::string headline, summary;
    int score = 100;        // v0.7: 100 minus 25 per critical, 8 per high, 3 per medium, 1 per low (at most 6); at most 20 when compromised
    std::string grade;
    int crit = 0, high = 0, med = 0, low = 0;
    std::vector<Finding> findings;   // sorted, most severe first
    std::vector<std::string> allowed;   // titles of findings the allow list set aside, always shown
    std::vector<std::string> refusedAllow;   // allow entries that matched an indicator no entry can hide
    int previousScore = -1;
};

/** Applies the allow list, sorts, and sets the verdict and score. */
Report build(std::vector<Finding> findings, const AllowList& allow, int previousScore = -1);

/** The report as JSON (UTF-8), with "findings" in the same shape as before. */
std::string toJson(const Report& r, const std::string& scannedAt);

}  // namespace horus::report
