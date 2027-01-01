// See horus/pefacts.h. Every read is checked against the file's size: the files looked at here are often broken on purpose.
// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/pefacts.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <map>
#include <set>

namespace horus::pe {
namespace {

struct Ordinal { const char* dll; int number; const char* name; };
const Ordinal kOrdinals[] = {
#include "ordinals.inc"
};

/** name: as the training data calls it; text: what is looked for; [fold]: any case. ".click(" is any character, then "click". */
struct Word { const char* name; const char* text; bool fold; bool any; };
const Word kWords[] = {
    {"dos_msg", "!This program ", false, false}, {"/dev/", "/dev/", false, false}, {"/proc/", "/proc/", false, false},
    {"/bin/", "/bin/", false, false}, {"/usr/", "/usr/", false, false}, {"/tmp/", "/tmp/", false, false}, {"/URI", "/URI", false, false},
    {"/FlateDecode", "/FlateDecode", false, false}, {"/EmbeddedFile", "/EmbeddedFile", false, false}, {"html", "html", true, false},
    {"javascript", "javascript", true, false}, {"<script", "<script", true, false}, {".click(", "click", true, true}, {"onlick", "onclick", true, false},
    {"powershell", "powershell", true, false}, {"Invoke-Expression", "Invoke-Expression", false, false}, {"Invoke-Command", "Invoke-Command", false, false},
    {"Start-process", "Start-process", false, false}, {"get", "get /", true, false}, {"post", "post /", true, false}, {"http", "http/", true, false},
    {"http://", "http://", true, false}, {"https://", "https://", true, false}, {"ftp", "ftp:", true, false}, {"useragent", "user-agent", true, false},
    {"cookie", "cookie", true, false}, {"internet", "internet", true, false}, {"download", "download", true, false}, {"connect", "connect", true, false},
    {"base64", "base64", true, false}, {"base64string", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/", false, false},
    {"crypt", "crypt", false, false}, {"encode", "encode", true, false}, {"decode", "decode", true, false}, {"cache", "cache", true, false},
    {"certificate", "certificate", true, false}, {"clipboard", "clipboard", true, false}, {"command", "command", true, false}, {"create", "create", true, false},
    {"debug", "debug", true, false}, {"delete", "delete", true, false}, {"desktop", "desktop", true, false}, {"directory", "directory", true, false},
    {"disk", "disk", true, false}, {"environment", "environment", true, false}, {"enum", "enum", true, false}, {"exit", "exit", true, false},
    {"file", "file", true, false}, {"hostname", "hostname", true, false}, {"install", "install", true, false}, {"hidden", "hidden", true, false},
    {"keyboard", "keyboard", true, false}, {"memory", "memory", true, false}, {"module", "module", true, false}, {"mutex", "mutex", true, false},
    {"password", "password", true, false}, {"privilege", "privilege", true, false}, {"process", "process", true, false}, {"remote", "remote", true, false},
    {"resource", "resource", true, false}, {"security", "security", true, false}, {"service", "service", true, false}, {"shell", "shell", true, false},
    {"snapshot", "snapshot", true, false}, {"system", "system", true, false}, {"thread", "thread", true, false}, {"token", "token", true, false},
    {"wallet", "wallet", true, false}, {"window", "window", true, false},
};
constexpr size_t kWordCount = sizeof kWords / sizeof kWords[0];

char low(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; }
std::string lower(std::string s) { for (char& c : s) c = low(c); return s; }

double entropyOf(const char* p, size_t n) {
    if (!n) return 0;
    std::array<uint64_t, 256> c{};
    for (size_t i = 0; i < n; ++i) ++c[static_cast<unsigned char>(p[i])];
    double h = 0;
    for (const uint64_t x : c) if (x) { const double q = static_cast<double>(x) / static_cast<double>(n); h -= q * std::log2(q); }
    return h;
}

/** numpy's order of adding up to 128 floats, so that a window on the edge of two steps falls on the same side. */
float sumLikeNumpy(const float* a, size_t n) {
    if (n < 8) { float r = 0; for (size_t i = 0; i < n; ++i) r += a[i]; return r; }
    float r[8];
    for (size_t i = 0; i < 8; ++i) r[i] = a[i];
    size_t i = 8;
    for (; i + 8 <= n; i += 8) for (size_t k = 0; k < 8; ++k) r[k] += a[i + k];
    float s = ((r[0] + r[1]) + (r[2] + r[3])) + ((r[4] + r[5]) + (r[6] + r[7]));
    for (; i < n; ++i) s += a[i];
    return s;
}

void readBytes(const std::string& f, Facts& o) {
    o.size = f.size();
    for (const char c : f) ++o.bytes[static_cast<unsigned char>(c)];
    o.entropy = entropyOf(f.data(), f.size());
    constexpr size_t window = 2048, step = 1024;
    auto block = [&](size_t at, size_t n) {
        std::array<uint32_t, 16> c{};
        for (size_t i = 0; i < n; ++i) ++c[static_cast<unsigned char>(f[at + i]) >> 4];
        float part[16];
        size_t k = 0;
        for (const uint32_t x : c) if (x) { const float p = static_cast<float>(x) / static_cast<float>(window); part[k++] = -p * std::log2(p); }
        int bin = static_cast<int>(sumLikeNumpy(part, k) * 2 * 2);
        bin = std::clamp(bin, 0, 15);
        for (size_t i = 0; i < 16; ++i) o.byteEntropy[static_cast<size_t>(bin) * 16 + i] += c[i];
    };
    if (f.size() < window) block(0, f.size());
    else for (size_t at = 0; at + window <= f.size(); at += step) block(at, window);
}

void readStrings(const std::string& f, Facts& o) {
    o.words.assign(kWordCount, 0);
    // for each byte, the words that can begin with it
    std::array<std::vector<uint8_t>, 256> first;
    for (size_t w = 0; w < kWordCount; ++w) {
        const unsigned char c = static_cast<unsigned char>(kWords[w].text[0]);
        first[c].push_back(static_cast<uint8_t>(w));
        if (kWords[w].fold && c >= 'a' && c <= 'z') first[c - 32].push_back(static_cast<uint8_t>(w));
    }
    std::array<size_t, kWordCount> len{};
    for (size_t w = 0; w < kWordCount; ++w) len[w] = std::strlen(kWords[w].text);
    std::vector<uint32_t> seen(kWordCount, 0);
    for (size_t i = 0; i < f.size();) {
        auto printable = [&](size_t k) { const unsigned char c = static_cast<unsigned char>(f[k]); return c >= 0x20 && c <= 0x7f; };
        if (!printable(i)) { ++i; continue; }
        size_t j = i;
        while (j < f.size() && printable(j)) ++j;
        if (j - i >= 5) {
            const uint32_t id = ++o.strings;
            o.printables += j - i;
            for (size_t k = i; k < j; ++k) {
                const unsigned char c = static_cast<unsigned char>(f[k]);
                ++o.stringChars[c - 0x20];
                for (const uint8_t w : first[c]) {
                    if (seen[w] == id || j - k < len[w] || (kWords[w].any && k == i)) continue;
                    bool same = true;
                    for (size_t x = 1; same && x < len[w]; ++x) same = (kWords[w].fold ? low(f[k + x]) : f[k + x]) == kWords[w].text[x];
                    if (same) { seen[w] = id; ++o.words[w]; }
                }
            }
        }
        i = j;
    }
    if (!o.strings) return;
    o.stringLength = static_cast<double>(o.printables) / o.strings;
    for (const uint32_t x : o.stringChars) if (x) { const double p = static_cast<double>(x) / static_cast<double>(o.printables); o.stringEntropy -= p * std::log2(p); }
}

/** The file as Windows lays it out in memory, with pefile's rules for broken ones. */
struct Image {
    const std::string& f;
    struct Part { Section s; uint32_t va = 0, raw = 0; uint64_t vaAdj = 0, rawAdj = 0, lo = 0, hi = 0; };
    std::vector<Part> parts;
    uint32_t sectionAlign = 0, fileAlign = 0;
    size_t header = 0;      // bytes that belong to the headers
    bool plus = false;      // 64-bit

    bool has(uint64_t at, uint64_t n) const { return at <= f.size() && n <= f.size() - at; }
    uint16_t u16(uint64_t at) const { uint16_t v = 0; if (has(at, 2)) std::memcpy(&v, f.data() + at, 2); return v; }
    uint32_t u32(uint64_t at) const { uint32_t v = 0; if (has(at, 4)) std::memcpy(&v, f.data() + at, 4); return v; }
    uint64_t u64(uint64_t at) const { uint64_t v = 0; if (has(at, 8)) std::memcpy(&v, f.data() + at, 8); return v; }

    uint64_t alignVa(uint32_t v) const {
        const uint32_t a = sectionAlign < 0x1000 ? fileAlign : sectionAlign;
        return a && v % a ? static_cast<uint64_t>(a) * (v / a) : v;
    }
    const Part* at(uint64_t rva) const {
        for (const auto& p : parts) if (rva >= p.lo && rva < p.hi) return &p;
        return nullptr;
    }
    /** Where the address is in the file, and how many of the [n] bytes asked for are really there. False: nowhere. */
    bool find(uint64_t rva, uint64_t n, uint64_t& off, uint64_t& got) const {
        if (const Part* p = at(rva)) {
            off = rva - p->vaAdj + p->rawAdj;
            uint64_t end = std::min<uint64_t>(off + n, static_cast<uint64_t>(p->raw) + p->s.size);
            end = std::min<uint64_t>(end, f.size());
            got = end > off ? end - off : 0;
            return true;
        }
        const uint64_t end = rva < header ? header : f.size();
        if (rva >= end) return false;
        off = rva;
        got = std::min<uint64_t>(n, end - off);
        return true;
    }
    bool offset(uint64_t rva, uint64_t& off) const {
        if (const Part* p = at(rva)) { off = rva - p->vaAdj + p->rawAdj; return true; }
        off = rva;
        return rva < f.size();
    }
    std::string text(uint64_t rva, uint64_t most) const {
        uint64_t off = 0, got = 0;
        if (at(rva)) { if (!find(rva, most, off, got)) return {}; }
        else { if (rva >= f.size()) return {}; off = rva; got = std::min<uint64_t>(most, f.size() - rva); }
        const void* z = got ? std::memchr(f.data() + off, 0, got) : nullptr;
        return got ? std::string(f.data() + off, z ? static_cast<size_t>(static_cast<const char*>(z) - (f.data() + off)) : static_cast<size_t>(got)) : std::string();
    }
};

bool letters(const std::string& s, const char* more) {
    return std::all_of(s.begin(), s.end(), [&](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || (c && std::strchr(more, c));
    });
}

/** One table of imported functions. 0: nothing usable; 1: read; -1: it points outside the file. */
int importTable(const Image& m, uint64_t rva, uint64_t most, uint32_t& total, std::vector<uint64_t>& out) {
    const uint64_t size = m.plus ? 8 : 4, flag = m.plus ? 0x8000000000000000ull : 0x80000000ull, start = rva;
    std::set<uint64_t> seen;
    uint64_t lo[2] = {~0ull, ~0ull}, hi[2] = {0, 0};
    int repeated = 0;
    while (rva) {
        if (rva >= start + most || total > 0x2000) break;
        ++total;
        if (repeated >= 15) { out.clear(); return 0; }
        for (int k = 0; k < 2; ++k) if (hi[k] > lo[k] && hi[k] - lo[k] > (128ull << 20)) { out.clear(); return 0; }
        uint64_t off = 0, got = 0;
        if (!m.find(rva, size, off, got) || got != size) { out.clear(); return -1; }
        const uint64_t v = m.plus ? m.u64(off) : m.u32(off);
        if (v >= start && v <= rva) break;
        if (!v) break;
        if (v & flag) { if ((v & 0x7FFFFFFF) > 0xFFFF) { out.clear(); return 0; } }
        else {
            const int k = v >= 0x100000000ull ? 1 : 0;
            if (!seen.insert(v).second) ++repeated;
            lo[k] = std::min(lo[k], v); hi[k] = std::max(hi[k], v);
        }
        rva += size;
        out.push_back(v);
    }
    return 1;
}

void readImports(const Image& m, uint64_t rva, Facts& o) {
    if (!rva) return;
    uint32_t total = 0;
    int errors = 0;
    std::map<std::string, size_t> where;
    for (int n = 0; n < 4096; ++n) {
        uint64_t off = 0, got = 0;
        if (!m.find(rva, 20, off, got) || got < 20) break;
        const uint32_t ilt = m.u32(off), fwd = m.u32(off + 8), name = m.u32(off + 12), iat = m.u32(off + 16);
        if (!ilt && !m.u32(off + 4) && !fwd && !name && !iat) break;
        rva += 20;
        uint64_t most = m.f.size() - std::min<uint64_t>(off, m.f.size());
        if (rva > ilt || rva > iat) most = std::max<uint64_t>(rva > ilt ? rva - ilt : 0, rva > iat ? rva - iat : 0);
        std::vector<uint64_t> a, b;
        importTable(m, ilt, most, total, a);
        importTable(m, iat, most, total, b);
        const std::vector<uint64_t>& t = a.empty() ? b : a;
        const uint64_t flag = m.plus ? 0x8000000000000000ull : 0x80000000ull;
        struct Fn { std::string name; int number; };
        std::vector<Fn> fns;
        size_t bad = 0;
        for (size_t i = 0; i < t.size(); ++i) {
            if (t[i] & flag) { if (t[i] & 0xFFFF) fns.push_back({"", static_cast<int>(t[i] & 0xFFFF)}); continue; }
            uint64_t o2 = 0, g2 = 0;
            const uint64_t at = t[i] & (m.plus ? 0x7FFFFFFFFFFFFFFFull : 0x7FFFFFFFull);
            if (!m.find(at, 2, o2, g2)) { fns.clear(); break; }
            const std::string s = m.text(at + 2, 0x200);
            if (!letters(s, "._?@$()<>")) { if (bad > 1000 && bad == i) { fns.clear(); break; } ++bad; continue; }
            if (!s.empty()) fns.push_back({s, 0});
        }
        if (errors > 5) break;
        if (fns.empty()) { ++errors; continue; }
        std::string dll = m.text(name, 0x200);
        if (!letters(dll, "!#$%&'()-@^_`{}~+,.;=[]:\\/")) dll = "*invalid*";
        if (dll.empty()) continue;
        const std::string l = lower(dll);
        const bool known = l == "oleaut32.dll" || l == "ws2_32.dll" || l == "wsock32.dll";
        std::vector<std::string> names;
        for (auto& x : fns) {
            if (x.name.empty() && known) {
                x.name = "ord" + std::to_string(x.number);
                for (const auto& k : kOrdinals) if (k.number == x.number && l == k.dll) { x.name = k.name; break; }
            }
            names.push_back(x.name.empty() ? dll + ":ordinal" + std::to_string(x.number) : x.name);
        }
        // the same library twice: the later list takes the place of the earlier one, as in the training data
        if (const auto it = where.find(dll); it != where.end()) o.imports[it->second].second = std::move(names);
        else { where[dll] = o.imports.size(); o.imports.emplace_back(dll, std::move(names)); }
    }
}

void readExports(const Image& m, uint64_t rva, Facts& o) {
    uint64_t off = 0, got = 0;
    if (!rva || !m.find(rva, 40, off, got) || got < 40) return;
    const uint32_t count = m.u32(off + 24), fnCount = m.u32(off + 20), fns = m.u32(off + 28), names = m.u32(off + 32), ords = m.u32(off + 36);
    uint64_t fo = 0, fg = 0, no = 0, ng = 0, oo = 0, og = 0;
    if (!m.find(fns, 4ull * fnCount, fo, fg) || !m.find(names, 4ull * count, no, ng) || !m.find(ords, 4ull * count, oo, og)) return;
    std::set<std::string> seen;
    for (uint32_t i = 0; i < count && 4ull * i + 4 <= ng && o.exports.size() < 0x2000; ++i) {
        if (2ull * i + 2 > og) break;
        const uint32_t k = m.u16(oo + 2ull * i);
        if (4ull * k >= fg) { o.exports.clear(); return; }
        if (!m.u32(fo + 4ull * k)) continue;
        const std::string s = m.text(m.u32(no + 4ull * i), 0x200);
        if (!letters(s, "!\"#$%&'()*+,-./:<>?[\\]^_`{|}~@")) break;
        if (!s.empty()) o.exports.push_back(s);
    }
}

void readRich(const Image& m, uint64_t optional, Facts& o) {
    const size_t at = m.f.find("Rich", 0x80);
    if (at == std::string::npos || at + 4 > optional) return;
    const size_t n = (at + 8 - 0x80) / 4;
    std::vector<uint32_t> d;
    for (size_t i = 0; i < n && m.has(0x80 + 4 * i, 4); ++i) d.push_back(m.u32(0x80 + 4 * i));
    const auto r = std::find(d.begin(), d.end(), 0x68636952u);
    if (r == d.end() || r + 1 == d.end()) return;
    const uint32_t key = *(r + 1);
    for (size_t i = 4; i + 1 < d.size() && d[i] != 0x68636952u; i += 2) { o.rich.push_back(d[i] ^ key); o.rich.push_back(d[i + 1] ^ key); }
}

// --- to numbers -------------------------------------------------------------------------------------------------------------

uint32_t hashOf(const std::string& a, const char* sep = "", const std::string& b = {}) {
    uint32_t h = 2166136261u;
    auto add = [&](const char* p, size_t n) { for (size_t i = 0; i < n; ++i) { h ^= static_cast<unsigned char>(p[i]); h *= 16777619u; } };
    add(a.data(), a.size()); add(sep, std::strlen(sep)); add(b.data(), b.size());
    h ^= h >> 16; h *= 0x85ebca6bu; h ^= h >> 13; h *= 0xc2b2ae35u; h ^= h >> 16;   // the plain sum's low bits mix poorly
    return h;
}

constexpr size_t kHeader = 27 + 16 + 11 + 16;
constexpr size_t kLibs = 128, kFns = 1024, kExports = 64, kSec = 32, kRich = 32;
const std::pair<uint32_t, const char*> kFlags[] = {{0x20, "code"}, {0x40, "data"}, {0x80, "bss"}, {0x02000000, "discard"}, {0x10000000, "shared"},
                                                   {0x20000000, "x"}, {0x40000000, "r"}, {0x80000000, "w"}};
}  // namespace

const std::vector<std::string>& wordNames() {
    static const std::vector<std::string> v = [] { std::vector<std::string> x; for (const auto& w : kWords) x.push_back(w.name); return x; }();
    return v;
}
size_t headerCount() { return kHeader; }
size_t featureCount() { return 2 + 256 + 256 + 4 + 96 + kWordCount + kHeader + 11 + 3 * kSec + kSec + 16 + 3 + 2 + kLibs + kFns + 1 + kExports + 28 + 1 + kRich; }

void hideSignature(Facts& o, uint64_t size) {
    o.overlay -= std::min(o.overlay, size);
    if (o.overlay < 16) { o.overlay = 0; o.overlayEntropy = 0; }   // up to 15 bytes round the signature up
}

bool read(const std::string& f, Facts& o) {
    o = Facts{};
    Image m{f, {}, 0, 0, 0, false};
    if (f.size() < 64 || f[0] != 'M' || f[1] != 'Z') return false;
    const uint32_t nt = m.u32(60);
    if (!m.has(nt, 24) || m.u32(nt) != 0x4550) return false;
    const uint64_t coff = nt + 4ull, opt = coff + 20;
    if (!m.has(opt, 69)) return false;
    const uint16_t magic = m.u16(opt), count = m.u16(coff + 2), optSize = m.u16(coff + 16);
    m.plus = magic == 0x20b;
    const size_t fixed = m.plus ? 112 : 96;
    m.sectionAlign = m.u32(opt + 32);
    m.fileAlign = m.u32(opt + 36);
    readBytes(f, o);
    readStrings(f, o);

    for (size_t i = 0; i < std::min<size_t>(count, 0x800); ++i) {
        const uint64_t at = opt + optSize + 40ull * i;
        if (!m.has(at, 40) || std::all_of(f.begin() + static_cast<std::ptrdiff_t>(at), f.begin() + static_cast<std::ptrdiff_t>(at + 40), [](char c) { return !c; })) break;
        Image::Part p;
        std::string name(f.data() + at, 8);
        while (!name.empty() && !name.back()) name.pop_back();
        while (!name.empty() && !name.front()) name.erase(0, 1);
        for (const char c : name) if (static_cast<unsigned char>(c) < 0x80) p.s.name += low(c);
        p.s.vsize = m.u32(at + 8); p.va = m.u32(at + 12); p.s.size = m.u32(at + 16); p.raw = m.u32(at + 20); p.s.flags = m.u32(at + 36);
        p.vaAdj = m.alignVa(p.va);
        int wrong = 0;
        wrong += static_cast<uint64_t>(p.s.size) + p.raw > f.size();
        wrong += (p.raw & ~0x1FFu) > f.size();
        wrong += p.s.vsize > 0x10000000;
        wrong += p.vaAdj > 0x10000000;
        wrong += m.fileAlign && p.raw % m.fileAlign;
        if (wrong >= 3) break;
        p.rawAdj = m.sectionAlign < 0x1000 && p.raw == p.va ? p.va : (p.raw & ~0x1FFu);
        m.parts.push_back(p);
    }
    std::stable_sort(m.parts.begin(), m.parts.end(), [](const auto& a, const auto& b) { return a.va < b.va; });
    uint64_t lowest = 0;
    for (size_t i = 0; i < m.parts.size(); ++i) {
        auto& p = m.parts[i];
        const bool real = static_cast<int64_t>(f.size()) - static_cast<int64_t>(p.rawAdj) >= static_cast<int64_t>(p.s.size);
        uint64_t n = real ? std::max(p.s.size, p.s.vsize) : p.s.vsize;
        if (i + 1 < m.parts.size() && m.parts[i + 1].va > p.va && p.vaAdj + n > m.parts[i + 1].va) n = m.parts[i + 1].va - p.vaAdj;
        p.lo = p.vaAdj; p.hi = p.vaAdj + n;
        const uint64_t end = std::min<uint64_t>({p.rawAdj + p.s.size, static_cast<uint64_t>(p.raw) + p.s.size, f.size()});
        if (end > p.rawAdj) p.s.entropy = entropyOf(f.data() + p.rawAdj, end - p.rawAdj);
        if (p.raw > 0) { const uint64_t r = p.raw & ~0x1FFu; if (!lowest || r < lowest) lowest = r; if (!r) lowest = 0; }
        o.sections.push_back(p.s);
    }
    const uint64_t tableEnd = opt + optSize + (m.parts.empty() ? 0 : 40ull * count);
    m.header = static_cast<size_t>(std::min<uint64_t>(!lowest || lowest < tableEnd ? tableEnd : lowest, f.size()));

    const uint32_t entry = m.u32(opt + 16);
    for (const auto& p : m.parts) if (entry >= p.lo && entry < p.hi) o.entry = p.s.name;
    for (size_t i = 0; o.entry.empty() && i < m.parts.size(); ++i) if (m.parts[i].s.flags & 0x20000000) o.entry = m.parts[i].s.name;

    const uint32_t dirs = std::min<uint32_t>(m.u32(opt + fixed - 4) & 0x7FFFFFFF, 16);
    std::array<std::array<uint32_t, 2>, 16> dir{};
    for (uint32_t i = 0; i < dirs && m.has(opt + fixed + 8ull * i, 8); ++i) dir[i] = {m.u32(opt + fixed + 8ull * i + 4), m.u32(opt + fixed + 8ull * i)};
    for (size_t i = 0; i < 15; ++i) o.directories[i] = dir[i];
    o.directories[4] = {0, 0};   // the signature: Windows is asked about it, the model is not

    // bytes after everything the headers describe; a signature at the end is not counted as hidden data
    uint64_t end = optSize + opt <= f.size() ? opt + optSize : 0;
    for (const auto& p : m.parts) if (const uint64_t e = static_cast<uint64_t>(p.raw) + p.s.size; e > end && e <= f.size()) end = e;
    for (size_t i = 0; i < 16 && i < dirs; ++i) {
        uint64_t off = 0;
        if (i == 4 || !m.offset(dir[i][1], off)) continue;
        if (const uint64_t e = off + dir[i][0]; e > end && e <= f.size()) end = e;
    }
    if (f.size() > end) { o.overlay = f.size() - end; o.overlayEntropy = entropyOf(f.data() + end, f.size() - end); }
    hideSignature(o, dir[4][0]);

    auto& h = o.header;
    const uint16_t flags = m.u16(coff + 18), dll = m.u16(opt + 70), machine = m.u16(coff);
    h = {m.u32(coff + 4) ? 0.0 : 1.0, double(count), double(m.u32(coff + 12)), double(optSize), double(m.u32(coff + 8)),
         machine == 0x14c ? 1.0 : machine == 0x8664 ? 2.0 : machine == 0xAA64 ? 3.0 : machine == 0x1c4 ? 4.0 : 0.0, double(m.u16(opt + 68)),
         double(m.u16(opt + 44)), double(m.u16(opt + 46)), double(static_cast<unsigned char>(f[opt + 2])), double(static_cast<unsigned char>(f[opt + 3])),
         double(m.u16(opt + 40)), double(m.u16(opt + 42)), double(m.u16(opt + 48)), double(m.u16(opt + 50)),
         double(m.u32(opt + 4)), double(m.u32(opt + 60)), double(m.u32(opt + 56)), double(m.u32(opt + 8)), double(m.u32(opt + 12)),
         m.plus ? double(m.u64(opt + 72)) : double(m.u32(opt + 72)), m.plus ? double(m.u64(opt + 80)) : double(m.u32(opt + 76)),
         m.plus ? double(m.u64(opt + 88)) : double(m.u32(opt + 80)), double(entry), double(m.u32(opt + 20)), double(m.sectionAlign),
         m.u32(opt + 64) ? 1.0 : 0.0};
    for (int i = 0; i < 16; ++i) h.push_back(flags >> i & 1);
    for (int i = 5; i < 16; ++i) h.push_back(dll >> i & 1);
    for (const int at : {2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 36, 38}) h.push_back(m.u16(static_cast<uint64_t>(at)));
    h.push_back(nt);

    readImports(m, dir[1][1], o);
    readExports(m, dir[0][1], o);
    readRich(m, opt, o);
    return true;
}

Kind kindOf(const Facts& f) {
    if (f.directories[14][1]) return Kind::DotNet;
    return f.header.size() > 5 && (f.header[5] == 2 || f.header[5] == 3) ? Kind::Win64 : Kind::Win32;
}

std::vector<float> features(const Facts& f) {
    std::vector<float> v;
    v.reserve(featureCount());
    auto put = [&](double x) { v.push_back(static_cast<float>(x)); };
    auto buckets = [&](size_t n) { const size_t at = v.size(); v.resize(at + n, 0.f); return at; };
    put(static_cast<double>(f.size)); put(f.entropy);
    double n = 0;
    for (const uint32_t x : f.bytes) n += x;
    for (const uint32_t x : f.bytes) put(n ? x / n : 0);
    n = 0;
    for (const uint32_t x : f.byteEntropy) n += x;
    for (const uint32_t x : f.byteEntropy) put(n ? x / n : 0);
    put(f.strings); put(f.stringLength); put(static_cast<double>(f.printables)); put(f.stringEntropy);
    for (const uint32_t x : f.stringChars) put(f.printables ? static_cast<double>(x) / static_cast<double>(f.printables) : 0);
    for (size_t i = 0; i < kWordCount; ++i) put(i < f.words.size() ? f.words[i] : 0);
    for (size_t i = 0; i < kHeader; ++i) put(i < f.header.size() ? f.header[i] : 0);

    const double size = static_cast<double>(std::max<uint64_t>(f.size, 1));
    int zero = 0, empty = 0, rx = 0, w = 0;
    double eHi = f.overlayEntropy, eLo = 0, sHi = static_cast<double>(f.overlay) / size, sLo = 0, vHi = 0, vLo = 0;
    for (const auto& s : f.sections) {
        zero += s.size == 0; empty += s.name.empty(); w += s.flags >> 31 & 1;
        rx += (s.flags & 0x60000000) == 0x60000000;
        eHi = std::max(eHi, s.entropy); sHi = std::max(sHi, s.size / size); vHi = std::max(vHi, double(s.size) / std::max(s.vsize, 1u));
    }
    for (const double x : {double(f.sections.size()), double(zero), double(empty), double(rx), double(w), eHi, eLo, sHi, sLo, vHi, vLo}) put(x);
    const size_t a = buckets(kSec), b = buckets(kSec), c = buckets(kSec), d = buckets(kSec), e = buckets(16);
    for (const auto& s : f.sections) {
        const size_t k = hashOf(s.name) % kSec;
        v[a + k] += static_cast<float>(s.size); v[b + k] += static_cast<float>(s.vsize); v[c + k] += static_cast<float>(s.entropy);
        for (const auto& [bit, name] : kFlags) if (s.flags & bit) v[d + hashOf(s.name, ":", name) % kSec] += 1;
    }
    v[e + hashOf(f.entry) % 16] = 1;
    put(static_cast<double>(f.overlay)); put(static_cast<double>(f.overlay) / size); put(f.overlayEntropy);

    std::set<std::string> libs;
    size_t fns = 0;
    for (const auto& [lib, list] : f.imports) { libs.insert(lower(lib)); fns += list.size(); }
    put(static_cast<double>(fns)); put(static_cast<double>(libs.size()));
    const size_t l = buckets(kLibs), g = buckets(kFns);
    for (const auto& x : libs) v[l + hashOf(x) % kLibs] += 1;
    for (const auto& [lib, list] : f.imports) { const std::string low = lower(lib); for (const auto& x : list) v[g + hashOf(low, ":", x) % kFns] += 1; }
    put(static_cast<double>(f.exports.size()));
    const size_t ex = buckets(kExports);
    for (const auto& x : f.exports) v[ex + hashOf(x) % kExports] += 1;
    for (size_t i = 0; i < 15; ++i) if (i != 4) { put(f.directories[i][0]); put(f.directories[i][1]); }
    put(static_cast<double>(f.rich.size() / 2));
    const size_t r = buckets(kRich);
    for (size_t i = 0; i + 1 < f.rich.size(); i += 2) v[r + hashOf(std::to_string(f.rich[i])) % kRich] += static_cast<float>(f.rich[i + 1]);
    return v;
}

}  // namespace horus::pe
