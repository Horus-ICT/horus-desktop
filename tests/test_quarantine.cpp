// The quarantine folder with real files: nothing is lost, nothing is overwritten.
#include "horus/quarantine.h"

#include <nlohmann/json.hpp>

#include <cstdio>
#include <fstream>
#include <sstream>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

namespace fs = std::filesystem;
namespace q = horus::quarantine;

static std::string slurp(const fs::path& p) { std::ifstream f(p, std::ios::binary); std::ostringstream s; s << f.rdbuf(); return s.str(); }
static void put(const fs::path& p, const std::string& d) { fs::create_directories(p.parent_path()); std::ofstream(p, std::ios::binary) << d; }

int main() {
    const fs::path root = fs::temp_directory_path() / "horus-quarantine-test", vault = root / "Quarantine", back = root / "Restored";
    fs::remove_all(root);
    std::string data = "MZ";
    for (int i = 0; i < 70000; ++i) data += static_cast<char>(i * 7);
    const fs::path file = root / "docs" / fs::path(u8"فاتورة.pdf.exe");

    // in and out, byte for byte, with an Arabic name and the internet mark
    put(file, data);
    auto r = q::put(vault, file, "[ZoneTransfer]\r\nZoneId=3\r\n", "100_1");
    CHECK(r.ok && !fs::exists(file));
    CHECK(slurp(vault / (r.id + ".hqv")).rfind("MZ", 0) != 0);   // it cannot run from there
    auto b = q::restore(vault, r.id, back);
    CHECK(b.ok && b.path == file && slurp(file) == data && b.zone.find("ZoneId=3") != std::string::npos);
    CHECK(!fs::exists(vault / (r.id + ".hqv")));
    CHECK(!q::restore(vault, r.id, back).ok);                     // only once

    // a newer file with the same name is left alone
    r = q::put(vault, file, "", "100_2");
    put(file, "the person's newer file");
    b = q::restore(vault, r.id, back);
    CHECK(b.ok && b.path != file && slurp(b.path) == data && slurp(file) == "the person's newer file");

    // its folder is gone: the file comes back in the fallback folder
    const fs::path gone = root / "gone" / "a.exe";
    put(gone, data);
    r = q::put(vault, gone, "", "100_3");
    fs::remove_all(root / "gone");
    b = q::restore(vault, r.id, back);
    CHECK(b.ok && b.path == back / "a.exe" && slurp(b.path) == data);

    // two files at the same moment do not take each other's place
    put(root / "1.exe", "MZ one"); put(root / "2.exe", "MZ two");
    const auto r1 = q::put(vault, root / "1.exe", "", "200"), r2 = q::put(vault, root / "2.exe", "", "200");
    CHECK(r1.ok && r2.ok && r1.id != r2.id);
    CHECK(q::restore(vault, r1.id, back).ok && slurp(root / "1.exe") == "MZ one");

    // a damaged copy is not handed back as if it were the file, and stays for another try
    { std::string d = slurp(vault / (r2.id + ".hqv")); d[3] ^= 1; put(vault / (r2.id + ".hqv"), d); }
    CHECK(!q::restore(vault, r2.id, back).ok && !fs::exists(root / "2.exe") && fs::exists(vault / (r2.id + ".hqv")));
    CHECK(q::erase(vault, r2.id).ok && !fs::exists(vault / (r2.id + ".hqv")));

    // when the copy or the list cannot be written, the file stays where it was
    put(root / "3.exe", "MZ three");
    put(root / "notafolder", "x");
    CHECK(!q::put(root / "notafolder", root / "3.exe", "", "300").ok && slurp(root / "3.exe") == "MZ three");
    fs::create_directories(root / "V2" / "vault.json.tmp" / "x");
    CHECK(!q::put(root / "V2", root / "3.exe", "", "300").ok && slurp(root / "3.exe") == "MZ three" && !fs::exists(root / "V2" / "300.hqv"));

    // an entry an older version wrote (no fingerprint) still comes back
    put(root / "4.exe", "MZ four");
    r = q::put(vault, root / "4.exe", "", "400");
    { auto j = nlohmann::json::parse(slurp(vault / "vault.json")); for (auto& e : j) { e.erase("sha256"); e.erase("zone"); } put(vault / "vault.json", j.dump()); }
    CHECK(q::restore(vault, "400", back).ok && slurp(root / "4.exe") == "MZ four");

    // a damaged list is kept, not thrown away
    put(vault / "vault.json", "{broken");
    CHECK(q::put(vault, root / "4.exe", "", "500").ok && slurp(vault / "vault.damaged1.json") == "{broken");

    for (const char* bad : {"..", "../x", "a\\b", "", "a.b"}) CHECK(!q::restore(vault, bad, back).ok && !q::erase(vault, bad).ok);

    fs::remove_all(root);
    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
