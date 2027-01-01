// The file model: decision trees trained by Horus on measurements of about a million programs (EMBER2024), that say how much a
// program Windows has not vouched for looks like malware. It runs on the computer, on the numbers of pefacts.h; nothing is sent.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#pragma once
#include "horus/pefacts.h"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace horus::pe {

class Model {
public:
    /** Reads a model made by ml/train.py. False, and nothing changed, when the bytes are not a whole model for these features. */
    bool load(const std::string& bytes);
    bool ready() const { return !trees_.empty(); }
    /** 0 (ordinary) to 1 (malware). 0 when there is no model. */
    double score(const std::vector<float>& features) const;
    /** At or above these the file is called malware, or looks like it: set in training from ordinary programs wrongly called,
     *  for each kind of program by itself (.NET programs are called wrongly more easily than others). */
    double danger(Kind k) const { return levels_[static_cast<size_t>(k)][0]; }
    double suspicious(Kind k) const { return levels_[static_cast<size_t>(k)][1]; }

private:
    struct Node { float at; uint16_t feature; int16_t left, right; };   // a negative branch is leaf ~branch
    struct Tree { uint32_t nodes, leaves; uint32_t count; };
    std::vector<Node> nodes_;
    std::vector<float> leaves_;
    std::vector<Tree> trees_;
    std::array<std::array<double, 2>, 3> levels_{{{1, 1}, {1, 1}, {1, 1}}};
};

}  // namespace horus::pe
