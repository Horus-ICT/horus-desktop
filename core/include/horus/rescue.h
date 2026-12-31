// Horus Shield Ransomware Family Identifier (Offline No More Ransom Catalog), Local XOR Known-Plaintext Decryptor,
// and Wi-Fi Evil Twin / Rogue AP Detector (portable core).
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/core.h"
#include <map>
#include <string>
#include <vector>

namespace horus::rescue {

struct FamilyMatch {
    bool matched = false;
    std::string family;
    bool hasTool = false;    // a free tool exists for some victims of this family; never a promise that it works
    std::string officialUrl; // always No More Ransom
    Text hint;               // what it may be, whom the tool can help, and what to do first
};

/**
 * Offline identification of ransomware family from an encrypted filename and/or ransom note text.
 * Never uploads user files. It is a guess from the name's ending, or from a real ransom note's words; a text that only
 * mentions a family is not a match. The hint always says which victims the family's free tool can help.
 */
FamilyMatch identify(const std::string& filename, const std::string& sampleBytes);

/**
 * Known-plaintext repeating-key XOR recovery: given an intact original file and its encrypted counterpart,
 * attempts to recover a repeating key (length 1..256) and decrypt [targetEncrypted].
 * Returns empty string if no consistent repeating XOR keystream explains the pair.
 */
std::string tryRepeatingXorDecrypt(const std::string& originalPlain, const std::string& originalEncrypted, const std::string& targetEncrypted);

struct WifiPin {
    std::string bssid; // normalized lowercase aa:bb:cc:dd:ee:ff
    std::string auth;  // e.g. "WPA2-Personal", "WPA3-Personal", "Open"
};

struct EvilTwinAlert {
    bool alert = false;
    bool downgraded = false;
    bool bssidChanged = false;
    std::string detail;
};

/**
 * Compares the currently connected Wi-Fi (ssid, bssid, auth) against previously pinned home Wi-Fi networks.
 * Flags an Evil Twin / Rogue AP if encryption was downgraded (e.g. WPA2/WPA3 -> Open/WEP) or BSSID changed unexpectedly.
 */
EvilTwinAlert checkEvilTwin(const std::string& ssid, const std::string& bssid, const std::string& auth, const std::map<std::string, WifiPin>& pinned);

}  // namespace horus::rescue
