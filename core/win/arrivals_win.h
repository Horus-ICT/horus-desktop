// Windows side of horus/arrivals.h: listens for new files in Downloads and on the Desktop and looks at each when it is whole.
#pragma once
#include "horus/guard.h"
#include "horus/intel.h"

#include <atomic>
#include <functional>

namespace horus::win {

/** Runs until [stop]. Reads files only; a file that is only in the cloud is left there. [pack] gives the known malware list. */
void watchArrivals(const std::atomic<bool>& stop, const std::atomic<bool>& paused, const std::function<const horus::intel::Pack&()>& pack,
                   const std::function<void(const horus::guard::Alert&)>& alert);

}  // namespace horus::win
