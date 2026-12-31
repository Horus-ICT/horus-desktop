// The quick file scan against real files in a temporary folder.
#include "horus/quickscan.h"

#include <cstdio>
#include <fstream>
#include <sstream>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

namespace fs = std::filesystem;
using namespace horus::av;

static std::string hex(const std::string& data) {
    std::string out;
    for (uint8_t b : horus::intel::sha256(data)) { char t[3]; std::snprintf(t, sizeof t, "%02x", b); out += t; }
    return out;
}
static std::string slurp(const fs::path& p) { std::ifstream f(p, std::ios::binary); std::ostringstream s; s << f.rdbuf(); return s.str(); }
static void put(const fs::path& p, const std::string& d) { fs::create_directories(p.parent_path()); std::ofstream(p, std::ios::binary) << d; }
static const ScanHit* hit(const ScanResult& r, const char* name) { for (const auto& h : r.hits) if (h.path.filename() == name) return &h; return nullptr; }

int main() {
    const fs::path root = fs::temp_directory_path() / "horus-quickscan-test";
    fs::remove_all(root);
    const std::string plainExe = "MZ" + std::string(4000, '\0') + "one", bigExe = "MZ" + std::string(9 * 1024 * 1024, 'a') + "two",
                      deepExe = "MZ" + std::string(4000, '\0') + "three", note = "just some words, three", ok = "MZ" + std::string(4000, '\0') + "fine";
    put(root / "setup.exe", plainExe);          // nothing odd about it: only the list knows it
    put(root / "big.exe", bigExe);              // over the 8 MB the old scan stopped at
    put(root / "a" / "b" / "deep.exe", deepExe);
    put(root / "notes.txt", note);              // a known file that is not a program
    put(root / "honest.exe", ok);
    put(root / "invoice.pdf.exe", ok + "x");

    horus::intel::Pack pack;
    pack.malwareSha256 = {hex(plainExe), hex(deepExe)};
    pack.malwareShort = {std::strtoull(hex(bigExe).substr(0, 16).c_str(), nullptr, 16), std::strtoull(hex(note).substr(0, 16).c_str(), nullptr, 16)};
    ScanHooks os;
    os.hash = [](const fs::path& p) { return hex(slurp(p)); };
    os.signedOk = [](const fs::path&) { return false; };
    os.fromWeb = [](const fs::path&) { return true; };

    const auto r = quickScan({root}, pack, os);
    CHECK(r.scanned == 6 && r.skipped == 0 && !r.partial && r.listLoaded);
    for (const char* n : {"setup.exe", "big.exe", "deep.exe", "notes.txt"}) {
        const auto* h = hit(r, n);
        CHECK(h && h->known && h->verdict.level == "danger");
    }
    CHECK(!hit(r, "honest.exe"));               // an ordinary unsigned program is not accused
    const auto* d = hit(r, "invoice.pdf.exe");
    CHECK(d && !d->known);
    CHECK(quickScan({root, root}, pack, os).scanned == 6);   // the same folder twice is one folder

    // every limit is said, never silent
    ScanLimits few; few.maxFiles = 2;
    CHECK(quickScan({root}, pack, os, few).partial);
    ScanLimits flat; flat.maxDepth = 0;
    CHECK(quickScan({root}, pack, os, flat).partial);
    ScanLimits small; small.maxSize = 1024 * 1024;
    CHECK(quickScan({root}, pack, os, small).skipped == 1);
    ScanLimits none; none.maxTime = std::chrono::seconds(0);
    CHECK(quickScan({root}, pack, os, none).partial);

    // a file that is only in the cloud is left there: not read, and counted
    int read = 0;
    auto cloud = os;
    cloud.hash = [&](const fs::path& p) { ++read; return hex(slurp(p)); };
    cloud.leave = [](const fs::path&) { return true; };
    const auto c = quickScan({root}, pack, cloud);
    CHECK(c.scanned == 0 && c.skipped == 6 && read == 0);

    CHECK(!quickScan({root}, horus::intel::Pack{}, os).listLoaded);
    fs::remove_all(root);
    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
