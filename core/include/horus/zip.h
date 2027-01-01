// Reads what is inside a ZIP file, without writing anything out. Portable. Every size and place is checked: the files opened
// here can be broken on purpose, or made to unpack to far more than the computer can hold.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include <cstdint>
#include <istream>
#include <string>
#include <vector>

namespace horus::zip {

struct Entry {
    std::string name;          // as written in the file
    uint64_t size = 0;         // unpacked, as the file says
    uint64_t packed = 0, at = 0;
    uint16_t method = 0;       // 0 stored, 8 deflate; others are not read
    bool locked = false;       // needs a password
    uint32_t crc = 0;
};

/** True when the file starts as a ZIP file does. */
bool isZip(const std::string& head);

/** The list of files inside, folders left out. False: not a ZIP file that can be read (or one of more than 4 GB). */
bool list(std::istream& in, std::vector<Entry>& out);

/** Unpacks one file. False when it is locked, packed in another way, damaged, or bigger than [most]. */
bool read(std::istream& in, const Entry& e, uint64_t most, std::string& out);

/** Raw deflate (RFC 1951). False on damaged data or when the result would pass [most]. */
bool inflate(const std::string& in, uint64_t most, std::string& out);

}  // namespace horus::zip
