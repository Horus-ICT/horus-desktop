// The bait file on Windows: placed in Documents only when the person asks; its record in %LOCALAPPDATA%\HorusShield.
#pragma once
#include "horus/bait.h"

namespace horus::win {

/** Writes the bait file into Documents and its record; returns the path, or empty on failure. Only on the person's request. */
std::string placeBait();
/** The record of the bait Horus placed (empty path if none). */
horus::bait::Record baitRecord();
/** What is at the bait's place now. */
horus::bait::Seen baitSeen(const horus::bait::Record& r);

}  // namespace horus::win
