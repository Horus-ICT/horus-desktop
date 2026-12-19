// Removable drives on Windows: the root of each flash drive or external disk, read only.
#pragma once
#include "horus/usb.h"

namespace horus::win {

/** The root of every removable drive (or of [testRoot], treated as a drive, for the CI). At most 500 items a drive. */
std::vector<horus::usb::Entry> usbEntries(const std::string& testRoot = "");

}  // namespace horus::win
