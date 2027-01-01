// The file model: the numbers Horus measures in a program are the ones the training data's library measures, a damaged program or
// model gives an answer and never a crash, and what the model says becomes the right verdict.
#include "horus/filelook.h"
#include "horus/pefacts.h"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <random>
#include <sstream>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

namespace fs = std::filesystem;
using namespace horus;

static std::string slurp(const fs::path& p) { std::ifstream f(p, std::ios::binary); std::ostringstream s; s << f.rdbuf(); return s.str(); }

/** A model of one question: feature [f] at most [at]? then [low], else [high]. */
static std::string tiny(uint16_t f, float at, float low, float high, double danger, double suspicious, int16_t left = -1, uint32_t count = 0) {
    std::string b = "HFM2";
    auto put = [&](auto v) { b.append(reinterpret_cast<const char*>(&v), sizeof v); };
    put(count ? count : static_cast<uint32_t>(pe::featureCount())); put(uint32_t{1});
    for (int i = 0; i < 3; ++i) { put(danger); put(suspicious); }
    put(uint16_t{1}); put(at); put(f); put(left); put(int16_t{-2}); put(low); put(high);
    return b;
}

int main() {
    const fs::path data = fs::path(DATA) / "pe";
    for (const char* name : {"made32", "made64"}) {
        const std::string b = slurp(data / (std::string(name) + ".bin")), want = slurp(data / (std::string(name) + ".numbers"));
        pe::Facts f;
        CHECK(pe::read(b, f));
        CHECK(pe::kindOf(f) == (std::string(name) == "made64" ? pe::Kind::Win64 : pe::Kind::Win32));
        const auto v = pe::features(f);
        CHECK(v.size() == pe::featureCount() && want.size() == v.size() * sizeof(float));
        int off = 0;
        for (size_t i = 0; i < v.size() && want.size() == v.size() * sizeof(float); ++i) {
            float w; std::memcpy(&w, want.data() + i * sizeof w, sizeof w);
            if (std::fabs(v[i] - w) > 1e-4f * std::max(1.f, std::fabs(w))) { ++off; std::printf("%s number %zu: %g, the library %g\n", name, i, v[i], w); }
        }
        CHECK(off == 0);
        // broken on purpose, in the headers most of all
        std::mt19937 r(5);
        for (int i = 0; i < 1500; ++i) {
            std::string x = b;
            for (int k = 0; k < 1 + i % 12; ++k) x[r() % (i % 3 ? 0x300 : x.size())] = static_cast<char>(r() % 4 ? r() : 0xFF);
            if (i % 7 == 0) x.resize(r() % x.size());
            pe::Facts g;
            if (pe::read(x, g)) { const auto n = pe::features(g); bool fine = n.size() == pe::featureCount(); for (const float q : n) fine = fine && std::isfinite(q); if (!fine) CHECK(fine); }
        }
        ++passed;
    }
    pe::Facts none;
    CHECK(!pe::read("", none) && !pe::read("MZ", none) && !pe::read(std::string(5000, 'M'), none) && !pe::read("MZ" + std::string(5000, '\0'), none));

    // the model file
    pe::Model m;
    const std::string good = tiny(0, 1000, -5, 5, 0.9, 0.5);
    CHECK(!m.ready() && m.score(std::vector<float>(pe::featureCount())) == 0);
    for (size_t n = 0; n < good.size(); ++n) if (m.load(good.substr(0, n))) CHECK(false);
    CHECK(!m.load(good + "x") && !m.load(tiny(60000, 0, 0, 1, 0.9, 0.5)) && !m.load(tiny(0, 0, 0, 1, 0.9, 0.5, 0)));   // no feature 60000; a loop
    CHECK(!m.load(tiny(0, 0, 0, 1, 0.5, 0.9)) && !m.load(tiny(0, 0, 0, 1, 0.9, 0)) && !m.load(tiny(0, 0, 0, 1, 0.9, 0.5, -1, 12)) && !m.ready());
    CHECK(m.load(good) && m.ready());
    std::vector<float> x(pe::featureCount());
    x[0] = 1000; CHECK(m.score(x) < 0.01);
    x[0] = 1001; CHECK(m.score(x) > 0.99);

    // what it says becomes the verdict, unless Windows vouches for the program
    intel::Pack pack;
    av::FileHooks os;
    bool isSigned = false;
    os.hash = [](const fs::path&) { return std::string(64, 'a'); };
    os.signedOk = [&](const fs::path&) { return isSigned; };
    os.model = &m;
    const fs::path file = data / "made32.bin";
    auto look = [&] { return av::lookAt(file, "setup.exe", pack, os); };
    auto r = look();
    CHECK(r.model > 0.99 && r.verdict.level == "danger" && r.verdict.score == 75 && r.verdict.reasons == std::vector<std::string>{"file-model-malware"});
    isSigned = true; r = look(); CHECK(r.model == -1 && r.verdict.level == "clean"); isSigned = false;
    CHECK(m.load(tiny(0, 1000, -5, 1, 0.9, 0.5))); r = look(); CHECK(r.verdict.level == "suspicious" && r.verdict.score == 40);
    CHECK(m.load(tiny(0, 1e9f, -5, 5, 0.9, 0.5))); r = look(); CHECK(r.verdict.level == "clean" && r.verdict.score == 0 && r.model >= 0 && r.model < 0.01);
    av::LookLimits small; small.head = 1000; small.model = 2000;
    CHECK(av::lookAt(file, "setup.exe", pack, os, small).modelSkipped);
    small.model = 100000;
    CHECK(av::lookAt(file, "setup.exe", pack, os, small).model >= 0);

    // the model that ships is whole
    pe::Model shipped;
    CHECK(shipped.load(slurp(MODEL)));
    for (const auto k : {pe::Kind::Win32, pe::Kind::Win64, pe::Kind::DotNet}) CHECK(shipped.danger(k) > 0.8 && shipped.suspicious(k) > 0.5);   // levels that would call too many ordinary programs are refused

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
