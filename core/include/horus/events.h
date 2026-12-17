// Windows event logs: v0.7's event rules, read from the events' structured fields (EventData/UserData), not from their
// message text, so they work the same on Arabic and English Windows. No Windows calls here.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/core.h"

#include <map>
#include <string>
#include <vector>

namespace horus::events {

struct Event {
    std::string log;                          // "Security", "System", "PowerShell", "RDP"
    int id = 0;
    std::string time;                         // SystemTime, ISO 8601 UTC
    std::map<std::string, std::string> data;  // named fields
};

/** Reads an event's rendered XML: EventID, TimeCreated/@SystemTime, every <Data Name='x'>, and simple elements under <UserData>. */
Event fromXml(const std::string& xml, const std::string& log);

/** Everything read from the logs for the last [days] days. */
struct Logs {
    int days = 14;
    std::vector<Event> cleared;        // Security 1102, System 104
    int failedLogons = 0;              // Security 4625 (count, up to the cap)
    std::vector<Event> failedSample;   // first 50
    std::vector<Event> accounts;       // Security 4720 created, 4732 added to a local group
    std::vector<Event> newServices;    // System 7045
    std::vector<Event> rdp;            // TerminalServices-LocalSessionManager 21, 25
    std::vector<Event> scriptBlocks;   // PowerShell/Operational 4104 (warning level: what PowerShell itself found suspicious, plus any logged)
    bool securityReadable = true;      // the Security log needs administrator rights
};

std::vector<Finding> check(const Logs& logs);

}  // namespace horus::events
