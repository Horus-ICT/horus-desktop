// Horus Lockdown: one switch that closes the doors attacks come through on Windows, for a time the person chooses, and then puts
// everything back as it was. Here: which doors, what closing each one costs, and the rules about time. core/win/lockdown_win.cpp
// does it. Portable.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/core.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace horus::lockdown {

struct Lock {
    const char* id;
    Text title;       // the door that is closed
    Text cost;        // what stops working meanwhile
};
/** In the order they are closed and shown. */
const std::vector<Lock>& locks();
const Lock* lock(const std::string& id);

/** A number in the registry that belongs to a door. */
struct Setting {
    const char* lock;
    bool user;             // under the person's own hive, not the machine's
    const char* subkey;
    const char* value;
    uint32_t set;
};
const std::vector<Setting>& settings();

/** Programs of Windows that malware uses to fetch the rest of itself. They are kept off the internet, not stopped. */
const std::vector<std::string>& fetchers();

/** What a door is now. Failed: it should be closed and is not. Opened: it was closed, and something opened it since. */
enum class State { Open, Closed, AlreadyClosed, Unavailable, Failed, Opened };
const char* name(State s);

constexpr int kDefaultHours = 24, kMostHours = 24 * 30;
/** When it ends, in seconds since 1970; 0 for "until I turn it off". Nothing for hours outside 0 to 30 days. */
std::optional<int64_t> until(int hours, int64_t now);
bool over(int64_t until, int64_t now);

/** What a value was before, as kept: "none", or a number. Nothing for anything else. */
struct Before { bool has = false; uint32_t value = 0; };
std::string keep(const Before& b);
std::optional<Before> kept(const std::string& text);

/** What this computer uses that the doors would stop, told before the person turns it on. */
struct Facts {
    std::vector<std::string> shares;      // folders and printers shared with the network
    bool remoteDesktop = false;
    std::vector<std::string> scripts;     // programs that start with Windows and are scripts (.vbs, .js)
    bool managed = false;                 // joined to a company's network: its settings are left alone
    bool defender = true;                 // folder protection needs Microsoft Defender
};
std::vector<Text> costsHere(const Facts& f);

}  // namespace horus::lockdown
