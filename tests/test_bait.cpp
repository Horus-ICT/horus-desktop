// The bait file: untouched is quiet, changed or renamed is ransomware's sign, gone is a low note.
#include "horus/bait.h"
#include "lang.h"

#include <cstdio>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;

int main() {
    const bait::Record r{"C:\\Users\\a\\Documents\\Passwords - كلمات السر.txt", "abc", "2026-12-19T10:00:00Z"};
    CHECK(bait::check({}, {}).empty());                             // no bait placed: nothing to judge
    CHECK(bait::check(r, {true, "abc", {}}).empty());               // untouched
    const auto changed = bait::check(r, {true, "def", {}});
    CHECK(changed.size() == 1 && changed[0].key == "bait-changed" && changed[0].sev == Sev::Crit && changed[0].ioc && threeLanguages(changed));
    const auto renamed = bait::check(r, {false, "", {"Passwords - كلمات السر.txt.locked"}});
    CHECK(renamed.size() == 1 && renamed[0].key == "bait-changed" && renamed[0].evidence.back().find(".locked") != std::string::npos);
    const auto gone = bait::check(r, {false, "", {}});
    CHECK(gone.size() == 1 && gone[0].key == "bait-missing" && gone[0].sev == Sev::Low && !gone[0].ioc && threeLanguages(gone));
    CHECK(bait::content().find("Horus Shield bait file") != std::string::npos && bait::content().find("ملف طُعم") != std::string::npos);
    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
