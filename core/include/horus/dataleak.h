// Pure, portable PC Security & Data-Leak / Safe Banking auditor (hosts hijack, proxy/PAC, active RATs, risky browser extensions).
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved.
#pragma once
#include <string>
#include <vector>

namespace horus::dataleak {

struct ExtensionInfo {
    std::string browser;   // "Chrome" / "Edge"
    std::string id;
    std::string name;
    std::string manifestJson;
};

struct Snapshot {
    std::string hostsText;
    bool proxyEnabled = false;
    std::string proxyServer;
    std::string pacUrl;
    std::vector<std::string> runningProcs;
    std::vector<ExtensionInfo> extensions;
};

struct Issue {
    std::string id;
    std::string sev;   // "high", "med", "low"
    std::string eg;
    std::string ar;
    std::string en;
    std::string detail;
};

struct Report {
    std::string verdict = "clean";   // "clean", "warn", "danger"
    int checksPassed = 0;
    int checksTotal = 4;             // hosts, proxy, remote-access, browser-extensions
    std::vector<Issue> issues;
};

/** Returns non-loopback host redirections found in a Windows hosts file. */
std::vector<std::string> auditHosts(const std::string& hostsText);

/** True if process name matches a known remote-control / tunneling tool that can leak screens or data. */
bool isRiskyRemoteTool(const std::string& procName);

/** True if a Chrome/Edge manifest.json combines broad <all_urls> host access with sensitive spying permissions. */
bool isRiskyExtension(const std::string& manifestJson, std::string* whyOut = nullptr);

/** Runs the full offline Safe Banking & Data-Leak Audit on a collected snapshot. */
Report evaluate(const Snapshot& snap);

}  // namespace horus::dataleak
