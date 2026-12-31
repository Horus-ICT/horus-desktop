// Horus Shield for Windows: the portable core (rules, no Windows calls), so it is tested on any OS.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include <optional>
#include <string>
#include <vector>

namespace horus {

/** What the collector learnt about one file on disk. */
struct FileInfo {
    std::string path;           // as resolved from the command line
    bool exists = false;
    std::string signature;      // "Valid", "NotSigned", "HashMismatch", "Untrusted", ... (Authenticode)
    std::string signer;         // certificate subject, empty when not signed
    std::string sha256;         // lowercase hex, empty when not read
    bool own = false;           // one of Horus's own programs, in the folder the running one is in (isOwnProgram)
};

/** One thing that starts by itself: a Run key value, a Startup-folder item, a service, a scheduled task. */
struct Autostart {
    std::string kind;           // "run", "startup", "service", "task"
    std::string name;           // value name, file name, service or task name
    std::string where;          // registry key or folder, for the evidence
    std::string command;        // the raw command line
    std::string runAs;          // "Current user", "All users", "LocalSystem", ...
    FileInfo file;
};

enum class Sev { Low, Med, High, Crit };

/**
 * Words a person reads, in the three languages Horus speaks: Egyptian Arabic (v0.7's voice), Modern Standard Arabic and
 * English. Every finding fills all three; the screens pick one.
 */
struct Text {
    std::string eg, ar, en;
};

/** Joins pieces of text language by language; a plain string (a name, a number) goes into all three as it is. */
inline Text operator+(const Text& a, const Text& b) { return {a.eg + b.eg, a.ar + b.ar, a.en + b.en}; }
inline Text operator+(const Text& a, const std::string& s) { return {a.eg + s, a.ar + s, a.en + s}; }
inline Text operator+(const std::string& s, const Text& a) { return {s + a.eg, s + a.ar, s + a.en}; }

/** A name quoted the way each language quotes: «name» in Arabic, "name" in English. */
inline Text quoted(const std::string& name) { return {"«" + name + "»", "«" + name + "»", "\"" + name + "\""}; }

struct Finding {
    std::string key;            // stable id, used by the allowlist
    Sev sev = Sev::Low;
    bool ioc = false;           // an indicator of compromise, not only a weakness
    Text title;
    Text why;
    Text todo;
    std::vector<std::string> evidence;
    std::vector<std::string> attack;   // MITRE ATT&CK technique ids
};

/** Lower-case copy (ASCII only: paths and names). */
std::string lower(std::string s);

/** True for folders any program can write to: AppData, Temp, Public, ProgramData, Downloads, the Recycle Bin. */
bool userWritable(const std::string& path);

/**
 * The program a command line starts, as Horus Sec v0.7 read it: environment variables already expanded by the
 * caller; a quoted path, else the text up to the first known extension, else the first word; \??\ and \SystemRoot\
 * prefixes and a bare system32\ are turned into real paths using [systemRoot].
 */
std::string exeFromCommand(const std::string& command, const std::string& systemRoot = "C:\\Windows");

/** True for HorusShield.exe, horus-scan.exe or horus-guard.exe beside [running] (the full path of the Horus program that is
 *  running), so that Horus does not call itself an unknown unsigned program. The same names anywhere else are not trusted, and
 *  a known malware hash is reported whatever this says. */
bool isOwnProgram(const std::string& path, const std::string& running);

/** v0.7's judgement of a file: "none", "missing", "ok", "script-writable" or "unsigned". */
std::string judge(const FileInfo& f);

/** Findings for things that start by themselves (v0.7 Check-Persistence), plus the count of unsigned ones. */
std::vector<Finding> checkAutostarts(const std::vector<Autostart>& items, int* unsignedCount = nullptr);

/**
 * Things that start by themselves through a signed Windows script host (PowerShell, cmd, wscript, cscript, mshta,
 * rundll32, regsvr32). The host is signed, so v0.7's signature check let these through; the arguments decide:
 * encoded PowerShell or a download is high and an indicator; a script in a folder any program can write to is high;
 * a DLL or other file there, or a hidden PowerShell window alone, is medium.
 */
std::vector<Finding> checkScriptHosts(const std::vector<Autostart>& items);

/** The remote-control tool a name or path belongs to (anydesk, teamviewer, ...), or empty. */
std::string remoteTool(const std::string& text);

/** Findings for remote-control tools seen anywhere among the autostarts (installed, starting by itself). */
std::vector<Finding> checkRemoteTools(const std::vector<Autostart>& items);

/** An antivirus as Windows Security Center lists it (absent on Windows Server). */
struct AvProduct {
    std::string name;
    bool enabled = false;
    bool upToDate = true;
    bool isDefender = false;
};

/** Microsoft Defender and the other antivirus products on the machine. */
struct AvState {
    bool defenderRead = false;          // Defender's WMI status could be read at all
    bool realTime = false, amService = false;
    std::optional<bool> tamper;         // unknown on some editions
    int signatureAgeDays = -1;
    std::vector<std::string> exclusions;   // paths, processes, and extensions written as "*.ext"
    bool exclusionsHidden = false;      // not readable without administrator rights
    std::vector<std::string> threats;   // "name  active=.. executed=.."
    int activeThreats = 0;
    bool securityCenterRead = false;
    std::vector<AvProduct> products;
};

/** v0.7's Defender rules, corrected for another antivirus being in charge (Defender then switches itself off by design). */
std::vector<Finding> checkAntivirus(const AvState& s);

struct FirewallProfile {
    std::string name;                   // "Domain", "Private", "Public"
    bool enabled = true;
    bool inboundBlocked = true;         // default inbound action is block
};

struct FirewallRule {
    std::string name, program, profiles, protocol, ports;   // profiles: "Any" or e.g. "Private,Public"
    bool builtIn = false;               // part of a Windows rule group
};

/** Profiles switched off or open by default, and inbound allow rules for programs in writable folders or open everywhere. */
std::vector<Finding> checkFirewall(const std::vector<FirewallProfile>& profiles, const std::vector<FirewallRule>& inboundAllow);

/** The findings as JSON (UTF-8), for the CLI and the tests. */
std::string toJson(const std::vector<Finding>& findings);

}  // namespace horus
