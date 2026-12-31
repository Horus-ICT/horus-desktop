// What to do with an adapter's DNS when one of Horus's choices (ad blocker, family, security) is switched on or off, so that
// switching it off gives the person back the servers they had, not Windows' automatic ones. No Windows calls.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include <optional>
#include <string>
#include <vector>

namespace horus::dns {

/** The two servers of a choice ("family", "security", "adblock", "adblock-family"); empty for any other name. */
std::vector<std::string> preset(const std::string& name);
/** The IPv4 addresses in Windows' NameServer value (separated by commas or spaces). Anything else in it is left out. */
std::vector<std::string> parse(const std::string& nameServer);
std::string join(const std::vector<std::string>& servers);
/** True when these are exactly the servers of one of Horus's choices. */
bool isOurs(const std::vector<std::string>& servers);

/** Before switching a choice on: what to remember for the adapter, or nothing when what is remembered must stay.
 *  [remembered] is what an earlier switch-on kept (empty text: automatic), [now] the servers set by hand (empty: automatic). */
std::optional<std::string> remember(const std::optional<std::string>& remembered, const std::vector<std::string>& now);

struct Restore {
    bool change = false;                 // false: the person has changed it since, so it is theirs and stays
    std::vector<std::string> servers;    // empty with change: back to automatic
};
/** When switching off. */
Restore restore(const std::optional<std::string>& remembered, const std::vector<std::string>& now);

}  // namespace horus::dns
