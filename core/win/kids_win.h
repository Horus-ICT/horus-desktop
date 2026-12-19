// Kids mode on Windows: browsers' own DNS settings (Chrome, Edge, Firefox). Read only.
#pragma once
#include "horus/kids.h"

namespace horus::win {

std::vector<horus::kids::BrowserDns> browserDns();

}  // namespace horus::win
