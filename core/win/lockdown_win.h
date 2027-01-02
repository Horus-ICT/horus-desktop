// Horus Lockdown on Windows (horus/lockdown.h). Turning it on or off needs administrator rights: the app runs
// "horus-scan --lockdown on [hours]" and "--lockdown off".
#pragma once
#include "horus/lockdown.h"

#include <string>

namespace horus::win::lockdown {

/** Turns it on for [hours] (0: until turned off). What each setting was is written down first, under HKLM where only an
 *  administrator can write; a door whose old state cannot be read is left as it is. Returns the same JSON as status(). */
std::string on(int hours);
/** Puts back what Horus changed, and only that. With [onlyIfOver], nothing happens before the time is up (the scheduled task). */
std::string off(bool onlyIfOver = false);
/** Is it on, until when, and how each door is now. [quick]: without asking Defender, which takes a second. Any user may ask. */
std::string status(bool quick = false);
/** What it would stop on this computer. */
std::string look();

}  // namespace horus::win::lockdown
