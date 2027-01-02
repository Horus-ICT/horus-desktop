// Horus guard: what changed since the last look. The guard (guard/main.cpp) takes a snapshot every few seconds: apps using
// the camera or the microphone right now, the programs set to start at sign-in, remote (RDP) sessions, and contact with the
// pack's attacker servers; this compares two snapshots and words the alerts. No Windows calls here. Read only.
#pragma once
#include "horus/core.h"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace horus::guard {

struct Snapshot {
    std::set<std::string> camera, mic;               // apps using them now (Windows' own record)
    std::map<std::string, std::string> autostarts;   // "where | name" -> command
    std::set<std::string> remote;                    // remote sessions, "user from client"
    std::set<std::string> c2;                        // evidence lines from the C2 check
    std::string gatewayIp, gatewayMac;               // default gateway IP & MAC (ARP spoofing detection)
    std::map<std::string, std::string> lanDevices;   // normalized MAC -> IP (new home Wi-Fi device alerts)
};

struct Alert {
    std::string key;    // camera:<app>, mic:<app>, autostart:<where | name>, remote:<session>, c2
    Sev sev = Sev::Med;
    Text title, body;
    std::vector<std::string> evidence;
};

/** Alerts for what is new in [now]. The first look only sets the baseline for start-up programs and sessions. */
std::vector<Alert> compare(const Snapshot& before, const Snapshot& now);

/** Windows' restore copies, by name: whatever deleted them (any command, any program), their going is seen. Backup programs
 *  make a copy for some minutes and remove it, so only copies that stayed [oldSec] count, and only the loss of every copy is
 *  told: Windows itself drops the oldest when it needs room. */
struct CopyWatch {
    std::map<std::string, uint64_t> seen;   // copy -> first seen, in seconds
};
/** [now] is nothing when Windows did not say; then nothing is concluded. */
std::optional<Alert> copiesGone(CopyWatch& w, const std::optional<std::set<std::string>>& now, uint64_t nowSec, uint64_t oldSec = 1800);

/** A readable app name from Windows' capability record: "C:#Program Files#Zoom#bin#Zoom.exe" -> "Zoom.exe",
 *  "Microsoft.WindowsCamera_8wekyb3d8bbwe" -> "Microsoft.WindowsCamera". */
std::string appName(const std::string& recordKey);

}  // namespace horus::guard
