// The guard's snapshot on Windows: light reads only (no file hashing or signature checks), so it can run every few seconds.
#pragma once
#include "horus/guard.h"
#include "horus/intel.h"

namespace horus::win {

/** Camera and microphone use now, start-up programs and remote sessions; C2 contact only when [withC2] (it reads the network state). */
horus::guard::Snapshot guardSnapshot(const horus::intel::Pack& pack, bool withC2);

/** The restore copies Windows has now, by their device names; any user may ask. Nothing when it did not answer. */
std::optional<std::set<std::string>> restoreCopies();

}  // namespace horus::win
