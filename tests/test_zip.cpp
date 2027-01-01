// Files inside ZIP files: read right, and never trusted about their own sizes.
#include "horus/filelook.h"
#include "horus/zip.h"

#include <cstdio>
#include <fstream>
#include <sstream>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

namespace fs = std::filesystem;
using namespace horus;

static std::string hex(const std::string& data) {
    std::string out;
    for (uint8_t b : intel::sha256(data)) { char t[3]; std::snprintf(t, sizeof t, "%02x", b); out += t; }
    return out;
}
static std::string slurp(const fs::path& p) { std::ifstream f(p, std::ios::binary); std::ostringstream s; s << f.rdbuf(); return s.str(); }

/** A ZIP of stored files, made here so that the antivirus test text never stands in the repository. */
static std::string stored(const std::vector<std::pair<std::string, std::string>>& files) {
    std::string out, dir;
    auto n = [](std::string& s, uint32_t v, int bytes) { for (int i = 0; i < bytes; ++i) s += static_cast<char>(v >> (8 * i)); };
    auto crc = [](const std::string& d) { uint32_t c = ~0u; for (unsigned char x : d) { c ^= x; for (int k = 0; k < 8; ++k) c = c & 1 ? 0xEDB88320u ^ (c >> 1) : c >> 1; } return ~c; };
    for (const auto& [name, data] : files) {
        const uint32_t at = static_cast<uint32_t>(out.size()), size = static_cast<uint32_t>(data.size());
        std::string same;
        n(same, 20, 2); n(same, 0, 2); n(same, 0, 2); n(same, 0, 4); n(same, crc(data), 4); n(same, size, 4); n(same, size, 4); n(same, static_cast<uint32_t>(name.size()), 2); n(same, 0, 2);
        out += "PK\3\4" + same + name + data;
        dir += "PK\1\2"; n(dir, 20, 2); dir += same; n(dir, 0, 2); n(dir, 0, 2); n(dir, 0, 2); n(dir, 0, 4); n(dir, at, 4); dir += name;
    }
    const uint32_t at = static_cast<uint32_t>(out.size());
    out += dir + "PK\5\6"; n(out, 0, 4); n(out, static_cast<uint32_t>(files.size()), 2); n(out, static_cast<uint32_t>(files.size()), 2);
    n(out, static_cast<uint32_t>(dir.size()), 4); n(out, at, 4); n(out, 0, 2);
    return out;
}

int main() {
    const fs::path data = fs::path(DATA) / "zip", root = fs::temp_directory_path() / "horus-zip-test";
    fs::remove_all(root);
    fs::create_directories(root);
    // reading
    {
        std::ifstream in(data / "mixed.zip", std::ios::binary);
        std::vector<zip::Entry> e;
        CHECK(zip::list(in, e) && e.size() == 5);   // the folder is not a file
        std::string out;
        CHECK(zip::read(in, e[0], 1 << 20, out) && hex(out) == "3f78b071e53ea03091a518cf8c45a95cfce7bcc469cd509b26deb7f8d974f988");
        CHECK(zip::read(in, e[1], 1 << 20, out) && out == "hi hi hi hi");
        CHECK(zip::read(in, e[2], 1 << 20, out) && out == "stored as it is");
        CHECK(e[3].name == "صور/photo.txt" && zip::read(in, e[3], 1 << 20, out) && out == "صورة");
        CHECK(!zip::read(in, e[0], 1000, out) && out.empty());                       // bigger than asked for
        auto lie = e[0]; lie.size = 100;
        CHECK(!zip::read(in, lie, 1 << 20, out));                                      // the file lies about its size
        lie = e[0]; lie.crc ^= 1;
        CHECK(!zip::read(in, lie, 1 << 20, out));
        lie = e[0]; lie.at = 1u << 30;
        CHECK(!zip::read(in, lie, 1 << 20, out));
    }
    // cut anywhere: an answer, never a crash
    const std::string whole = slurp(data / "mixed.zip");
    for (size_t n = 0; n < whole.size(); n += 97) { std::istringstream in(whole.substr(0, n)); std::vector<zip::Entry> e; zip::list(in, e); std::string out; zip::inflate(whole.substr(n, 400), 1 << 16, out); CHECK(out.size() <= 1 << 16); }

    intel::Pack pack;
    av::FileHooks os;
    os.hash = [](const fs::path& p) { return hex(slurp(p)); };
    os.signedOk = [](const fs::path&) { return false; };
    os.fromWeb = [](const fs::path&) { return true; };
    auto look = [&](const fs::path& p) { return av::lookAt(p, p.filename().string(), pack, os); };
    auto put = [&](const char* name, const std::string& d) { std::ofstream(root / name, std::ios::binary) << d; return root / name; };

    // an ordinary ZIP is not accused, and a listed file is found two layers down
    auto r = look(data / "mixed.zip");
    CHECK(r.read && r.zip && !r.known && r.verdict.score < 30 && r.insideChecked == 6 && r.insideMissed == 0 && !r.locked);
    pack.malwareSha256 = {"bc0e187d3cb85da2bbc5f18e97a306f741000682b8bcc4d83b1187f6c7f1d7dd"};
    r = look(data / "mixed.zip");
    CHECK(r.known && r.verdict.level == "danger" && r.inside == "inner.zip > deep/setup.exe");

    // the antivirus test file inside a ZIP: what the review found missed in 1.4.1 and 1.4.2
    const std::string eicar = std::string("X5O!P%@AP[4\\PZX54(P^)7CC)7}$") + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    r = look(put("eicar.zip", stored({{"readme.txt", "hello"}, {"eicar.com", eicar}})));
    CHECK(r.verdict.level == "danger" && r.inside == "eicar.com" && !r.known);
    CHECK(look(put("game.docx", stored({{"word/document.xml", "<w/>"}}))).verdict.level == "clean");
    // a program hidden behind a paper's name, inside a ZIP that came from the web
    r = look(put("bill.zip", stored({{"bill/invoice.pdf.exe", "MZ" + std::string(4000, '\0')}})));
    CHECK(r.verdict.level == "danger" && r.inside == "bill/invoice.pdf.exe");
    // a signed program inside is believed only when Windows says so
    const std::string tool = "MZ" + std::string(4000, '\0') + "WriteProcessMemory CreateRemoteThread";
    CHECK(look(put("tool.zip", stored({{"tool.exe", tool}}))).verdict.score >= 30);
    os.signedBytes = [&](const std::string& b) { return b == tool; };
    CHECK(look(root / "tool.zip").verdict.score < 30);

    // what cannot be looked at is said
    r = look(data / "bomb.zip");
    CHECK(r.read && r.insideMissed == 1 && r.insideChecked == 0);
    r = look(data / "locked.zip");
    CHECK(r.locked && r.verdict.level == "suspicious" && r.verdict.reasons == std::vector<std::string>{"locked-zip-with-program"});
    r = look(data / "locked-paper.zip");
    CHECK(r.locked && r.verdict.level == "clean");
    r = look(put("broken.zip", whole.substr(0, 20000)));
    CHECK(r.read && r.insideMissed == 1);
    CHECK(!look(root / "missing.zip").read);

    fs::remove_all(root);
    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
