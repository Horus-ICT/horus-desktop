// Horus threat intel (github.com/Horus-ICT/horus-intel) for Windows: the parts that need no Windows calls.
// The pack is only trusted after its RSA-SHA256 signature matches the Horus public key (verify: core/win/intel_win.cpp).
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/core.h"

#include <array>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <unordered_set>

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

/** Versions of a common program with serious flaws (CVSS 7 or more) that a newer version fixes (NVD, vulns.py in horus-intel). */
struct VulnRange {
    KevRange range;                  // startIncluding, and endExcluding or endIncluding
    int count = 0;                   // how many flaws share this range
    std::string worst;               // the most serious one
    double cvss = 0;
    std::vector<std::string> used;   // those used in real attacks
};
struct VulnApp {
    std::string name, match;
    std::vector<VulnRange> ranges;
};
struct WinFlaw { std::string cve; int ubr = 0; };   // used in real attacks; fixed by this update number of the build

/** A program as Windows lists it under Uninstall. */
struct InstalledApp {
    std::string name, version, publisher, location;
};

/** A product whose support cycles end (endoflife.date in horus-intel). */
struct EolProduct {
    std::string label, match, from;   // from: "name" (regex groups joined by '.') or "version" (first [parts] numbers)
    int parts = 1;
    std::vector<std::pair<std::string, std::string>> cycles;   // cycle -> end of support (YYYY-MM-DD)
};
struct EolStatic { std::string label, match, eol; };   // products that ended completely (Flash, Silverlight, ...)

struct WinCycle { std::string cycle, label, edition, eol; int build = 0; };   // edition: "w", "e", "iot"
struct WinBuild { int ubr = 0; std::string date, kb; };

/** This Windows, from HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion. */
struct OsInfo {
    int build = 0, ubr = 0;
    std::string editionId, productName, installationType, displayVersion;
    bool insider = false;
};

/** What the Windows scan uses from a verified pack. */
/**
 * Bloom filter built by horus-intel (build_intel.py bloom()), as the Android app reads it: SHA-256 of the item,
 * h1 = bytes 0-7, h2 = bytes 8-15 (big-endian, unsigned), bit j = (h1 mod m + i * (h2 mod m)) mod m for i < k;
 * byte j/8, mask 1 << (j % 8). "false" is always right; "true" is wrong about 1 time in 10,000.
 */
struct Bloom {
    uint64_t m = 0;
    int k = 0;
    std::string bits;
    bool has(const std::string& item) const;
};

struct Pack {
    std::string generatedAt;                       // ISO 8601, compared to refuse an older pack (no rollback)
    std::set<std::string> malwareSha256;           // lowercase hex
    std::unordered_set<uint64_t> malwareShort;     // every fingerprint seen so far, as the first 8 bytes of its SHA-256
    /** True when a file's SHA-256 (hex, any case) is a known malware file, in either list. */
    bool knownMalware(const std::string& sha256Hex) const;
    std::map<std::string, Driver> drivers;         // lowercase sha256 -> driver
    std::vector<VulnApp> vulnApps;
    std::map<int, std::vector<WinFlaw>> winUsed;   // build -> flaws used in attacks and the update that fixes them
    std::vector<KevApp> kevApps;
    std::string kevCatalog;                        // CISA catalog version
    std::vector<EolProduct> eolProducts;
    std::vector<EolStatic> eolStatic;
    std::vector<WinCycle> winCycles;
    std::map<int, std::vector<WinBuild>> winBuilds;   // build -> monthly updates
    std::map<std::string, std::string> c2Domains;     // domain -> "tag, source"
    std::map<std::string, std::string> c2Ips;         // ip -> "tag, source"
    std::map<std::string, std::string> oui;           // first 6 hex digits of a MAC (uppercase) -> maker
    // for the link check, as the Android app uses them
    std::map<std::string, std::string> c2DomainTags;  // domain -> tag only (the phone's wording)
    std::map<std::string, std::string> c2IpTags;
    std::set<std::string> malwareUrls;                // URLhaus, lowercase, without the scheme
    std::set<std::string> communityDomains;           // scam sites users reported and the Horus team confirmed
    Bloom phishing;                                   // active phishing domains (phishunt.io, kept 30 days)
    Bloom popular;                                    // the most visited domains; only ever used to call a site well known
    // the monthly popular.bin (about 1.5 million domains), described by the signed pack: used in place of [popular]
    // only when its SHA-256 and size match (popularFrom)
    std::string popularFileSha256;
    uint64_t popularFileM = 0;
    int popularFileK = 0;
    bool loaded = false;
};

/** Parses a pack's JSON (already verified). Throws std::exception on malformed input; schema must be 1. */
Pack parse(const std::string& json);

/**
 * The monthly popular list as a Bloom filter, or an empty one unless [bits] is exactly what the signed pack described:
 * the same SHA-256 (64 lowercase hex characters), m bits in m / 8 bytes, 1 <= k <= 32. The Android app's popularFrom.
 */
Bloom popularFrom(const std::string& sha256Hex, uint64_t m, int k, const std::string& bits);

/** SHA-256 of bytes, portable (the Windows collectors use BCrypt for files). */
std::array<uint8_t, 32> sha256(const std::string& data);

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

/**
 * Installed programs with serious flaws that a newer version fixes: one finding listing them, medium, or high when one of the flaws is
 * used in attacks. A program that checkKev already reported ([kev]) is left to that finding.
 */
std::vector<Finding> checkVulns(const std::vector<InstalledApp>& apps, const Pack& pack, const std::vector<Finding>& kev);

/** Installed programs whose support ended before [today] (YYYY-MM-DD): one medium finding listing them (v0.7 eol-apps). */
std::vector<Finding> checkEol(const std::vector<InstalledApp>& apps, const Pack& pack, const std::string& today);

/** The support cycle of this Windows: "e" for Enterprise/Education, "iot" for IoT, "w" otherwise; LTSC editions take the -lts cycle. */
const WinCycle* windowsCycle(const OsInfo& os, const Pack& pack);

/**
 * v0.7's Windows rules: this version out of support (high; medium when the machine still gets monthly updates after the end,
 * as with ESU) and missing cumulative updates (over 20 days behind: low, over 45 or when a flaw used in attacks is open: high). Server and Insider builds are skipped.
 */
std::vector<Finding> checkWindows(const OsInfo& os, const Pack& pack, const std::string& today);

/** Autostarts whose file SHA-256 is a known malware hash in the pack: critical, an indicator. */
std::vector<Finding> checkKnownMalware(const std::vector<Autostart>& items, const Pack& pack);

}  // namespace horus::intel
