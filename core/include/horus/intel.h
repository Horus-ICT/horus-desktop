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

struct Driver { std::string name, category, id; };   // category: "malicious" or "vulnerable"; id: the loldrivers.io page

/** One version range of an exploited flaw (CISA KEV joined with NVD in horus-intel). */
struct KevRange {
    std::string startIncluding, startExcluding, endExcluding, endIncluding, exact;
    std::string cve, dateAdded, desc;
    bool ransomware = false;
    double epss = -1;
};

struct KevApp {
    std::string name, match;   // match: case-insensitive regex on the installed program's display name
    std::vector<KevRange> ranges;
};

/** A program as Windows lists it under Uninstall. */
struct InstalledApp {
    std::string name, version, publisher, location;
};

/** What the Windows scan uses from a verified pack. */
struct Pack {
    std::string generatedAt;                       // ISO 8601, compared to refuse an older pack (no rollback)
    std::set<std::string> malwareSha256;           // lowercase hex
    std::map<std::string, Driver> drivers;         // lowercase sha256 -> driver
    std::vector<KevApp> kevApps;
    std::string kevCatalog;                        // CISA catalog version
    bool loaded = false;
};

/** Parses a pack's JSON (already verified). Throws std::exception on malformed input; schema must be 1. */
Pack parse(const std::string& json);

/** Base64 (standard alphabet, padding optional, whitespace ignored); throws on bad input. */
std::string base64Decode(const std::string& in);

/** True when [candidate] may replace [current]: not older (string order of ISO 8601 timestamps). */
bool newerOrSame(const std::string& candidateGeneratedAt, const std::string& currentGeneratedAt);

/** A kernel driver registered on the machine. */
struct DriverItem {
    std::string name;
    bool running = false;
    FileInfo file;
};

/** Kernel protections that limit what a bad driver can do. Unknown values are left out of the findings. */
struct KernelProtection {
    std::optional<bool> blocklist;   // Microsoft Vulnerable Driver Blocklist (CI\Config VulnerableDriverBlocklistEnable)
    std::optional<bool> hvci;        // Memory integrity running (Win32_DeviceGuard)
};

/**
 * v0.7's driver rules: a LOLDrivers match (malicious: critical, indicator; vulnerable: high, BYOVD), an unsigned driver
 * that exists (high, indicator), and the blocklist switched off (medium; high when a vulnerable driver is present).
 */
std::vector<Finding> checkDrivers(const std::vector<DriverItem>& drivers, const Pack& pack, const KernelProtection& kp);

/** Compares versions by their numeric parts (missing parts are 0), as v0.7 did: -1, 0 or 1. */
int compareVersion(const std::string& a, const std::string& b);

/** v0.7's range test: exact, else start bounds, then the end bound; a range with no end matches nothing. */
bool inRange(const std::string& version, const KevRange& r);

/**
 * Installed programs whose version is in a range with an exploited flaw (v0.7 kev rule): high, critical when a ransomware
 * gang uses one of the flaws. The version comes from DisplayVersion, else from the name.
 */
std::vector<Finding> checkKev(const std::vector<InstalledApp>& apps, const Pack& pack);

/** Autostarts whose file SHA-256 is a known malware hash in the pack: critical, an indicator. */
std::vector<Finding> checkKnownMalware(const std::vector<Autostart>& items, const Pack& pack);

}  // namespace horus::intel
