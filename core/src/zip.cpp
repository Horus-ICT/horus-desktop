// See horus/zip.h.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/zip.h"

#include <algorithm>
#include <array>
#include <cstring>

namespace horus::zip {
namespace {

uint16_t u16(const std::string& b, size_t at) { return static_cast<uint16_t>(static_cast<unsigned char>(b[at]) | static_cast<unsigned char>(b[at + 1]) << 8); }
uint32_t u32(const std::string& b, size_t at) { return u16(b, at) | static_cast<uint32_t>(u16(b, at + 2)) << 16; }

bool grab(std::istream& in, uint64_t at, size_t n, std::string& out) {
    in.clear();
    in.seekg(static_cast<std::streamoff>(at));
    out.resize(n);
    if (!in) return false;
    in.read(out.data(), static_cast<std::streamsize>(n));
    return static_cast<size_t>(in.gcount()) == n;
}

uint32_t crc32(const std::string& d) {
    static const auto table = [] {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) { uint32_t c = i; for (int k = 0; k < 8; ++k) c = c & 1 ? 0xEDB88320u ^ (c >> 1) : c >> 1; t[i] = c; }
        return t;
    }();
    uint32_t c = 0xFFFFFFFFu;
    for (const char x : d) c = table[(c ^ static_cast<unsigned char>(x)) & 0xFF] ^ (c >> 8);
    return ~c;
}

struct Bits {
    const std::string& in;
    size_t at = 0;
    uint32_t hold = 0;
    int have = 0;
    bool bad = false;
    uint32_t take(int n) {
        while (have < n) {
            if (at >= in.size()) { bad = true; return 0; }
            hold |= static_cast<uint32_t>(static_cast<unsigned char>(in[at++])) << have;
            have += 8;
        }
        const uint32_t v = hold & ((1u << n) - 1);
        hold >>= n; have -= n;
        return v;
    }
};

/** Codes by length: count[n] codes of n bits, and the symbols in order. */
struct Codes {
    std::array<uint16_t, 16> count{};
    std::array<uint16_t, 288> symbol{};
    std::array<uint16_t, 512> quick{};   // the next nine bits -> length << 12 | symbol, for codes that short
    /** False when the lengths describe more codes than there is room for. */
    bool build(const uint8_t* len, int n) {
        count.fill(0);
        for (int i = 0; i < n; ++i) ++count[len[i]];
        count[0] = 0;
        int left = 1;
        for (int i = 1; i < 16; ++i) { left = left * 2 - count[static_cast<size_t>(i)]; if (left < 0) return false; }
        std::array<uint16_t, 16> next{};
        for (size_t i = 1; i < 15; ++i) next[i + 1] = static_cast<uint16_t>(next[i] + count[i]);
        for (int i = 0; i < n; ++i) if (len[i]) symbol[next[len[i]]++] = static_cast<uint16_t>(i);
        quick.fill(0);
        for (int l = 1, code = 0, at = 0; l <= 9; ++l, code <<= 1)
            for (int k = count[static_cast<size_t>(l)]; k--; ++code, ++at) {
                int flip = 0;
                for (int i = 0; i < l; ++i) flip |= (code >> i & 1) << (l - 1 - i);
                for (int i = flip; i < 512; i += 1 << l) quick[static_cast<size_t>(i)] = static_cast<uint16_t>(l << 12 | symbol[static_cast<size_t>(at)]);
            }
        return true;
    }
    int read(Bits& b) const {
        while (b.have <= 24 && b.at < b.in.size()) { b.hold |= static_cast<uint32_t>(static_cast<unsigned char>(b.in[b.at++])) << b.have; b.have += 8; }
        const uint16_t q = quick[b.hold & 511];
        if (q && (q >> 12) <= b.have) { b.hold >>= q >> 12; b.have -= q >> 12; return q & 0xFFF; }
        int code = 0, first = 0, index = 0;
        for (size_t i = 1; i < 16; ++i) {
            code |= static_cast<int>(b.take(1));
            if (b.bad) return -1;
            const int c = count[i];
            if (code - c < first) return symbol[static_cast<size_t>(index + code - first)];
            index += c;
            first = (first + c) << 1;
            code <<= 1;
        }
        return -1;
    }
};

}  // namespace

bool inflate(const std::string& in, uint64_t most, std::string& out) {
    static const uint16_t lenBase[] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    static const uint8_t lenMore[] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    static const uint16_t farBase[] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    static const uint8_t farMore[] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
    static const uint8_t order[] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    out.clear();
    Bits b{in};
    for (bool last = false; !last;) {
        last = b.take(1) != 0;
        const uint32_t kind = b.take(2);
        if (b.bad || kind == 3) return false;
        if (kind == 0) {
            b.at -= static_cast<size_t>(b.have / 8);   // whole bytes taken ahead go back
            b.hold = 0; b.have = 0;
            if (in.size() - b.at < 4) return false;
            const uint16_t n = u16(in, b.at), check = u16(in, b.at + 2);
            b.at += 4;
            if (n != static_cast<uint16_t>(~check) || in.size() - b.at < n || out.size() + n > most) return false;
            out.append(in, b.at, n);
            b.at += n;
            continue;
        }
        Codes lengths, far;
        uint8_t len[320] = {};
        if (kind == 1) {
            for (int i = 0; i < 288; ++i) len[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
            lengths.build(len, 288);
            std::fill(len, len + 30, static_cast<uint8_t>(5));
            far.build(len, 30);
        } else {
            const int nl = static_cast<int>(b.take(5)) + 257, nd = static_cast<int>(b.take(5)) + 1, nc = static_cast<int>(b.take(4)) + 4;
            if (b.bad || nl > 286 || nd > 30) return false;
            for (int i = 0; i < nc; ++i) len[order[i]] = static_cast<uint8_t>(b.take(3));
            Codes c;
            if (b.bad || !c.build(len, 19)) return false;
            uint8_t all[320] = {};
            for (int i = 0; i < nl + nd;) {
                const int s = c.read(b);
                if (s < 0) return false;
                if (s < 16) { all[i++] = static_cast<uint8_t>(s); continue; }
                if (s == 16 && i == 0) return false;
                const uint8_t v = s == 16 ? all[i - 1] : 0;
                int n = s == 16 ? 3 + static_cast<int>(b.take(2)) : s == 17 ? 3 + static_cast<int>(b.take(3)) : 11 + static_cast<int>(b.take(7));
                if (b.bad || i + n > nl + nd) return false;
                while (n--) all[i++] = v;
            }
            if (!all[256] || !lengths.build(all, nl) || !far.build(all + nl, nd)) return false;
        }
        for (;;) {
            const int s = lengths.read(b);
            if (s < 0) return false;
            if (s < 256) { if (out.size() >= most) return false; out.push_back(static_cast<char>(s)); continue; }
            if (s == 256) break;
            if (s > 285) return false;
            size_t n = lenBase[s - 257] + b.take(lenMore[s - 257]);
            const int d = far.read(b);
            if (d < 0 || d > 29) return false;
            const size_t back = farBase[d] + b.take(farMore[d]);
            if (b.bad || back > out.size() || out.size() + n > most) return false;
            for (size_t from = out.size() - back; n--; ++from) out.push_back(out[from]);
        }
    }
    return true;
}

bool isZip(const std::string& h) { return h.size() >= 4 && h[0] == 'P' && h[1] == 'K' && ((h[2] == 3 && h[3] == 4) || (h[2] == 5 && h[3] == 6)); }

bool list(std::istream& in, std::vector<Entry>& out) {
    out.clear();
    in.clear();
    in.seekg(0, std::ios::end);
    const auto end = in.tellg();
    if (!in || end < std::streamoff(22)) return false;
    const uint64_t size = static_cast<uint64_t>(end);
    const size_t tail = static_cast<size_t>(std::min<uint64_t>(size, 65557));
    std::string b;
    if (!grab(in, size - tail, tail, b)) return false;
    size_t e = tail - 22;
    while (u32(b, e) != 0x06054b50u) { if (e == 0) return false; --e; }
    const uint32_t count = u16(b, e + 10), dirSize = u32(b, e + 12), dirAt = u32(b, e + 16);
    const uint64_t endAt = size - tail + e;
    if (count == 0xFFFF || dirAt == 0xFFFFFFFFu || dirSize > endAt || dirSize > 64u << 20) return false;
    // something may stand before the ZIP (a self-extracting program): places count from where the ZIP really starts
    const uint64_t dir = endAt - dirSize;
    if (dir < dirAt) return false;
    const uint64_t shift = dir - dirAt;
    std::string d;
    if (!grab(in, dir, dirSize, d)) return false;
    for (size_t at = 0, i = 0; i < count; ++i) {
        if (d.size() - at < 46 || u32(d, at) != 0x02014b50u) return false;
        const size_t n = u16(d, at + 28), more = u16(d, at + 30), note = u16(d, at + 32);
        if (d.size() - at - 46 < n + more + note) return false;
        Entry x;
        x.name = d.substr(at + 46, n);
        x.locked = (u16(d, at + 8) & 1) != 0;
        x.method = u16(d, at + 10);
        x.crc = u32(d, at + 16);
        x.packed = u32(d, at + 20);
        x.size = u32(d, at + 24);
        x.at = u32(d, at + 42) + shift;
        at += 46 + n + more + note;
        if (!x.name.empty() && x.name.back() != '/') out.push_back(x);
    }
    return true;
}

bool read(std::istream& in, const Entry& e, uint64_t most, std::string& out) {
    out.clear();
    if (e.locked || (e.method != 0 && e.method != 8) || e.size > most || e.packed > most) return false;
    std::string h, data;
    if (!grab(in, e.at, 30, h) || u32(h, 0) != 0x04034b50u) return false;
    in.seekg(0, std::ios::end);
    const uint64_t from = e.at + 30 + u16(h, 26) + u16(h, 28), size = static_cast<uint64_t>(in.tellg());
    if (from > size || e.packed > size - from || !grab(in, from, static_cast<size_t>(e.packed), data)) return false;
    if (e.method == 0) out = std::move(data);
    else if (!inflate(data, std::min(most, e.size), out)) { out.clear(); return false; }
    if (out.size() != e.size || crc32(out) != e.crc) { out.clear(); return false; }
    return true;
}

}  // namespace horus::zip
