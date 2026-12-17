// Event logs on Windows (wevtapi). Copyright (c) 2026 Horus ICT. All rights reserved.
#pragma once
#include "horus/events.h"

namespace horus::win {
/** The last [days] days of the events v0.7 read (Security needs administrator rights; without them it is marked unreadable). */
horus::events::Logs eventLogs(int days = 14);
}
