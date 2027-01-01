// What Horus measures in a Windows program without running it: sizes, byte counts, headers, sections, the functions it asks
// Windows for, and words in its text. The file model (filemodel.h) judges these numbers. The reading follows pefile, the library
// the training data (EMBER2024) was made with; tests/parity compares the two on real programs. No Windows calls.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include <array>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace horus::pe {

struct Section {
    std::string name;            // lower case
    uint32_t size = 0, vsize = 0, flags = 0;
    double entropy = 0;
};

struct Facts {
    uint64_t size = 0;
    double entropy = 0;
    std::array<uint32_t, 256> bytes{};         // how often each byte appears
    std::array<uint32_t, 256> byteEntropy{};   // [entropy of the window 0-15][high half of the byte 0-15]
    uint32_t strings = 0;                      // runs of five or more printable characters
    double stringLength = 0, stringEntropy = 0;
    uint64_t printables = 0;
    std::array<uint32_t, 96> stringChars{};
    std::vector<uint32_t> words;               // strings holding each of wordList()
    std::vector<double> header;                // headerCount() numbers
    std::vector<Section> sections;             // by address in memory
    std::string entry;                         // the section the program starts in
    uint64_t overlay = 0;                      // bytes after the last part Windows loads
    double overlayEntropy = 0;
    std::vector<std::pair<std::string, std::vector<std::string>>> imports;
    std::vector<std::string> exports;
    std::array<std::array<uint32_t, 2>, 15> directories{};   // size, address
    std::vector<uint32_t> rich;                // the build tools' mark, in pairs
};

/** False when this is not a Windows program Windows itself could read. */
bool read(const std::string& file, Facts& out);

/** Takes a signature of [size] bytes out of what follows the program, so that being signed is not what the model goes by. */
void hideSignature(Facts& f, uint64_t size);

enum class Kind { Win32 = 0, Win64 = 1, DotNet = 2 };
Kind kindOf(const Facts& f);

/** The words looked for, by the name the training data gives them. */
const std::vector<std::string>& wordNames();
size_t headerCount();

/** The numbers the model is given, always the same count and order. */
std::vector<float> features(const Facts& f);
size_t featureCount();

}  // namespace horus::pe
