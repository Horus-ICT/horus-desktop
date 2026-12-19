// USB drives: what a USB worm leaves at the root of a flash drive or external disk. Read only; nothing is opened or run.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/intel.h"

#include <string>
#include <vector>

namespace horus::usb {

/** One item at the root of a removable drive. */
struct Entry {
    std::string drive;          // "E:"
    std::string name;           // file or folder name
    bool dir = false, hidden = false, system = false;
    std::string lnkTarget, lnkArgs;   // shortcuts: where they point and with what
    std::string autorunCommand;       // autorun.inf: its open=/shellexecute=/shell...command= line
    FileInfo file;              // programs and scripts: signature and SHA-256
};

/**
 * Shortcuts that run a command interpreter or a hidden file on the drive (the USB worms Raspberry Robin, Andromeda),
 * a hidden folder with a shortcut of the same name (the worm hid the person's files): high, indicator. A program with a
 * document's name (invoice.pdf.exe) or a hidden program or script: high, indicator. Known malware by SHA-256:
 * critical. autorun.inf with a command: high. Unsigned programs or scripts at the root: medium.
 */
std::vector<Finding> check(const std::vector<Entry>& entries, const horus::intel::Pack& pack);

}  // namespace horus::usb
