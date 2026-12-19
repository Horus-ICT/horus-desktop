// The bait file: a document the person chooses to place in Documents, which nobody should ever change. Ransomware
// encrypts or renames it like every other document, so a changed or renamed bait is a strong sign. Placed only when
// the person asks (it is the one file Horus writes outside its own folder, and they can delete it any time).
#pragma once
#include "horus/core.h"

#include <string>
#include <vector>

namespace horus::bait {

/** What Horus wrote: kept in %LOCALAPPDATA%\HorusShield\bait.json. */
struct Record {
    std::string path, sha256, placedAt;
};

/** What is there now. */
struct Seen {
    bool exists = false;
    std::string sha256;
    std::vector<std::string> lookalikes;   // files in the same folder whose name starts with the bait's (bait.txt.locked)
};

/** The bait's words: what it is, in the three languages, so nobody at home is confused if they open it. */
std::string content();
/** The file name: "Passwords - كلمات السر.txt". */
std::string fileName();

/**
 * Changed, or gone with a file of the same name plus an ending next to it (bait.txt.locked): critical, indicator
 * (ransomware). Gone with nothing in its place: low (someone deleted or moved it; place it again).
 */
std::vector<Finding> check(const Record& r, const Seen& s);

}  // namespace horus::bait
