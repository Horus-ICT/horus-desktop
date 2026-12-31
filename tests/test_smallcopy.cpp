// The small copy with real files: a second save after the files were ruined must not cost the person the good ones (1.4.1 did).
#include "horus/smallcopy.h"

#include <cstdio>
#include <fstream>
#include <random>
#include <sstream>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

namespace fs = std::filesystem;
namespace sc = horus::smallcopy;

static std::string slurp(const fs::path& p) { std::ifstream f(p, std::ios::binary); std::ostringstream s; s << f.rdbuf(); return s.str(); }
static void put(const fs::path& p, const std::string& d) { fs::create_directories(p.parent_path()); std::ofstream(p, std::ios::binary) << d; }
static std::string noise(size_t n, unsigned seed) { std::mt19937 g(seed); std::string s; while (s.size() < n) s += static_cast<char>(g() & 0xFF); return s; }

int main() {
    const fs::path root = fs::temp_directory_path() / "horus-smallcopy-test", vault = root / "vault", docs = root / "Documents", back = root / "back";
    fs::remove_all(root);
    const std::string pdf = "%PDF-1.7\n" + noise(5000, 1), text(3000, 'a');
    const fs::path deep = docs / "work" / "2026" / fs::path(u8"عقد.pdf"), note = docs / "note.txt", top = docs / "cv.pdf";
    put(deep, pdf); put(note, "my notes " + text); put(top, pdf + "cv");
    put(docs / "movie.mp4", "no"); put(docs / "big.pdf", "%PDF-" + std::string(3 * 1024 * 1024, 'x'));

    auto s = sc::save(vault, {docs}, "2026-12-31 10.00.00");
    CHECK(s.ok && s.kept == 3 && s.added == 3 && s.damaged == 0);          // folders inside are saved too; other types and big files are not
    s = sc::save(vault, {docs}, "2026-12-31 11.00.00");
    CHECK(s.ok && s.kept == 3 && s.added == 0);                            // nothing changed: nothing written again

    // ransomware: one file overwritten with noise, a text too, one renamed; then the person presses save again, and again
    put(deep, noise(5000, 2)); put(note, noise(3000, 3)); fs::rename(top, docs / "cv.pdf.locked");
    for (int i = 0; i < 5; ++i) {
        s = sc::save(vault, {docs}, "2026-12-31 12.00.0" + std::to_string(i));
        CHECK(s.ok && s.kept == 3 && s.added == 0 && s.damaged == 2);
    }
    auto b = sc::restore(vault, back, "2026-12-31 13.00.00");
    CHECK(b.files == 3 && b.older == 0 && b.failed == 0);
    CHECK(slurp(b.dir / "Documents" / "work" / "2026" / fs::path(u8"عقد.pdf")) == pdf);
    CHECK(slurp(b.dir / "Documents" / "cv.pdf") == pdf + "cv" && slurp(b.dir / "Documents" / "note.txt") == "my notes " + text);

    // ruined in a way the header does not show: the good version is still there, however often it is saved
    for (int i = 0; i < 6; ++i) {
        put(deep, "%PDF-" + noise(5000, 10 + i));
        s = sc::save(vault, {docs}, "2026-12-31 14.00.0" + std::to_string(i));
        CHECK(s.added == 1);
    }
    b = sc::restore(vault, back, "2026-12-31 15.00.00");
    CHECK(b.files == 3 && b.older == 2 && b.failed == 0);
    CHECK(slurp(b.dir / "Older copies" / "2026-12-31 10.00.00" / "Documents" / "work" / "2026" / fs::path(u8"عقد.pdf")) == pdf);
    size_t stored = 0;
    for (const auto& e : fs::directory_iterator(vault)) stored += e.path().extension() == ".hrv";
    CHECK(stored == 5);                                                    // no version left behind on the disk

    // a second restore does not write over the first
    const auto b2 = sc::restore(vault, back, "2026-12-31 15.00.00");
    CHECK(b2.dir != b.dir && b2.files == 3);

    // a copy that no longer reads as it was saved is counted, not handed over as good
    for (const auto& e : fs::directory_iterator(vault)) if (e.path().extension() == ".hrv") { put(e.path(), noise(10, 9)); break; }
    CHECK(sc::restore(vault, back, "2026-12-31 16.00.00").failed == 1);

    // a list that cannot be read is not replaced by an empty one
    put(vault / "manifest.json", "{ broken");
    s = sc::save(vault, {docs}, "2026-12-31 17.00.00");
    CHECK(!s.ok && slurp(vault / "manifest.json") == "{ broken");

    // a copy made by 1.4.1 still opens, and an entry cannot write outside the folder
    const fs::path old = root / "old";
    std::string locked = "hello from before";
    {   // the same change 1.4.1 made
        const std::string key = "horus_rollback_vault_v1_snap_1";
        for (size_t i = 0; i < locked.size(); ++i) locked[i] = static_cast<char>(locked[i] ^ key[i % key.size()] ^ static_cast<char>((i * 31u + 0x5Au) & 0xFFu));
    }
    put(old / "snap_1.hrv", locked);
    put(old / "manifest.json", R"([{"id":"snap_1","name":"../../escape.txt","origPath":"/nowhere/escape.txt"}])");
    b = sc::restore(old, back, "2026-12-31 18.00.00");
    CHECK(b.files == 1 && slurp(b.dir / "escape.txt") == "hello from before" && !fs::exists(root / "escape.txt"));
    s = sc::save(old, {docs}, "2026-12-31 19.00.00");
    CHECK(s.ok && sc::restore(old, back, "2026-12-31 20.00.00").files == s.kept);   // the old one is kept beside the new

    // limits: the number of files, and what is skipped on purpose
    put(docs / "ok.txt", "fine");
    sc::Limits few; few.maxFiles = 1;
    s = sc::save(root / "few", {docs}, "2026-12-31 21.00.00", {}, few);
    CHECK(s.kept == 1 && s.partial);
    s = sc::save(root / "skip", {docs}, "2026-12-31 21.00.00", [](const fs::path& p) { return p.filename() == "work"; });
    CHECK(s.ok && s.kept == 1);

    // writing is not noise
    std::string arabic;
    for (int i = 0; i < 80; ++i) arabic += "دي ملاحظات عادية بالعربي 12/3، مبلغ 450 جنيه. ";
    CHECK(!sc::looksDamaged("a.txt", arabic) && !sc::looksDamaged("a.txt", "short") && sc::looksDamaged("a.txt", noise(400, 5)));

    fs::remove_all(root);
    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
