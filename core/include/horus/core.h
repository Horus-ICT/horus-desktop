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

struct Finding {
    std::string key;            // stable id, used by the allowlist
    Sev sev = Sev::Low;
    bool ioc = false;           // an indicator of compromise, not only a weakness
    std::string title;          // Egyptian Arabic, like v0.7 (English and MSA come with the UI phase)
    std::string why;
    std::string todo;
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

/** The findings as JSON (UTF-8), for the CLI and the tests. */
std::string toJson(const std::vector<Finding>& findings);

}  // namespace horus
