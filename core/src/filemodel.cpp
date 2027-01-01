// See horus/filemodel.h. Layout, little endian: "HFM2", features u32, trees u32, danger and suspicious f64
// for each of the three kinds, then for each tree
// its node count u16, the nodes (at f32, feature u16, left i16, right i16) and count + 1 leaves f32.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/filemodel.h"

#include "horus/pefacts.h"

#include <cmath>
#include <cstring>

namespace horus::pe {

bool Model::load(const std::string& b) {
    size_t at = 0;
    bool ok = true;
    auto take = [&](auto& v) { if (b.size() - at < sizeof v) { ok = false; v = {}; return; } std::memcpy(&v, b.data() + at, sizeof v); at += sizeof v; };
    Model m;
    uint32_t magic = 0, features = 0, trees = 0;
    take(magic); take(features); take(trees);
    for (auto& l : m.levels_) { take(l[0]); take(l[1]); }
    if (!ok || magic != 0x324D4648u || features != featureCount() || !trees || trees > 20000) return false;
    for (const auto& l : m.levels_) if (!(l[1] > 0 && l[1] <= l[0] && l[0] <= 1)) return false;
    for (uint32_t t = 0; t < trees; ++t) {
        uint16_t n = 0;
        take(n);
        if (!ok || n > 32000) return false;
        m.trees_.push_back({static_cast<uint32_t>(m.nodes_.size()), static_cast<uint32_t>(m.leaves_.size()), n});
        for (uint16_t i = 0; i < n; ++i) {
            Node x{};
            take(x.at); take(x.feature); take(x.left); take(x.right);
            // a branch only ever goes forward, so that a damaged file can't make the walk go round for ever
            for (const int16_t to : {x.left, x.right}) if (to >= 0 ? to <= i || to >= n : ~to > n) return false;
            if (!ok || x.feature >= features) return false;
            m.nodes_.push_back(x);
        }
        for (uint32_t i = 0; i <= n; ++i) { float v = 0; take(v); m.leaves_.push_back(v); }
        if (!ok) return false;
    }
    if (at != b.size()) return false;
    *this = std::move(m);
    return true;
}

double Model::score(const std::vector<float>& f) const {
    if (trees_.empty() || f.size() != featureCount()) return 0;
    double sum = 0;
    for (const Tree& t : trees_) {
        int i = t.count ? 0 : ~0;
        while (i >= 0) { const Node& n = nodes_[t.nodes + static_cast<uint32_t>(i)]; i = f[n.feature] <= n.at ? n.left : n.right; }
        sum += leaves_[t.leaves + static_cast<uint32_t>(~i)];
    }
    return 1 / (1 + std::exp(-sum));
}

}  // namespace horus::pe
