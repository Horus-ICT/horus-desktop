// Horus Lockdown's rules: every door says what it costs in three languages, every value it changes belongs to a door, and time.
#include "horus/lockdown.h"

#include <cstdio>
#include <set>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)
using namespace horus;
namespace ld = horus::lockdown;

static bool three(const Text& t) { return !t.eg.empty() && !t.ar.empty() && !t.en.empty(); }

int main() {
    std::set<std::string> ids;
    for (const auto& l : ld::locks()) { CHECK(ids.insert(l.id).second && three(l.title) && three(l.cost)); CHECK(l.cost.en.find("protected") == std::string::npos); }
    for (const char* id : {"network", "remote", "names", "sites", "files", "scripts", "fetch", "macros", "usb"}) CHECK(ids.count(id) && ld::lock(id));
    CHECK(!ld::lock("") && !ld::lock("nothing"));
    std::set<std::string> where;
    for (const auto& s : ld::settings()) { CHECK(ids.count(s.lock)); CHECK(where.insert(std::string(s.user ? "u" : "m") + s.subkey + "|" + s.value).second); }
    // the browser and the person's own programs are never kept off the internet
    for (const auto& f : ld::fetchers()) for (const char* keep : {"msedge.exe", "chrome.exe", "firefox.exe", "svchost.exe", "explorer.exe", "curl.exe"}) CHECK(f != keep);

    CHECK(ld::until(24, 1000) == 1000 + 86400 && ld::until(0, 1000) == 0 && !ld::until(-1, 1000) && !ld::until(721, 1000) && ld::until(720, 1000));
    CHECK(!ld::over(0, 99999999) && !ld::over(1000, 999) && ld::over(1000, 1000));

    for (const ld::Before b : {ld::Before{}, ld::Before{true, 0}, ld::Before{true, 255}, ld::Before{true, 0xFFFFFFFFu}}) { const auto k = ld::kept(ld::keep(b)); CHECK(k && k->has == b.has && k->value == b.value); }
    for (const char* bad : {"", "-1", "4294967296", "12x", "None", " 1", "99999999999"}) CHECK(!ld::kept(bad));   // never guessed: a wrong guess would change the computer

    CHECK(ld::costsHere({}).empty());
    ld::Facts f;
    f.shares = {"Printer", "Photos", "a", "b", "c"}; f.remoteDesktop = true; f.scripts = {"old"}; f.managed = true; f.defender = false;
    const auto c = ld::costsHere(f);
    CHECK(c.size() == 5);
    for (const auto& t : c) CHECK(three(t));
    CHECK(c[0].en.find("Printer, Photos") != std::string::npos && c[0].en.find(", c") == std::string::npos);

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
