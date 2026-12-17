// Horus threat intel (github.com/Horus-ICT/horus-intel) for Windows: the parts that need no Windows calls.
// The pack is only trusted after its RSA-SHA256 signature matches the Horus public key (verify: core/win/intel_win.cpp).
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/core.h"

#include <map>
#include <set>
#include <string>

namespace horus::intel {

/** The Horus intel public key (RSA-3072, e = 65537), base64 big-endian, the same key the Android app trusts. */
extern const char* const kModulus;
extern const char* const kExponent;

/** Where the pack is published. The signature decides; the host list only limits where a download may go. */
extern const char* const kBases[2];
bool allowedHost(const std::string& host);

struct Driver { std::string name, category; };   // category: "malicious" or "vulnerable" (LOLDrivers)

/** What the Windows scan uses from a verified pack. */
struct Pack {
    std::string generatedAt;                       // ISO 8601, compared to refuse an older pack (no rollback)
    std::set<std::string> malwareSha256;           // lowercase hex
    std::map<std::string, Driver> drivers;         // lowercase sha256 -> driver
    bool loaded = false;
};

/** Parses a pack's JSON (already verified). Throws std::exception on malformed input; schema must be 1. */
Pack parse(const std::string& json);

/** Base64 (standard alphabet, padding optional, whitespace ignored); throws on bad input. */
std::string base64Decode(const std::string& in);

/** True when [candidate] may replace [current]: not older (string order of ISO 8601 timestamps). */
bool newerOrSame(const std::string& candidateGeneratedAt, const std::string& currentGeneratedAt);

/** Autostarts whose file SHA-256 is a known malware hash in the pack: critical, an indicator. */
std::vector<Finding> checkKnownMalware(const std::vector<Autostart>& items, const Pack& pack);

}  // namespace horus::intel
