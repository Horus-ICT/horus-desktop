// New files: looked at once, when they are whole, and told in three languages.
#include "horus/arrivals.h"

#include <cstdio>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;

int main() {
    for (const char* n : {"Setup.exe.crdownload", "movie.PART", "x.tmp", "~$report.docx", "desktop.ini"}) CHECK(arrivals::unfinished(n));
    for (const char* n : {"Setup.exe", "invoice.pdf", "partial.zip", "temp.tmp.exe"}) CHECK(!arrivals::unfinished(n));

    arrivals::Waiting w;
    std::map<std::string, int64_t> disk = {{"a.exe", 100}};
    auto size = [&](const std::string& p) { const auto it = disk.find(p); return it == disk.end() ? -1 : it->second; };
    CHECK(w.note("a.exe", 0));
    CHECK(w.ready(100, size).empty());
    disk["a.exe"] = 5000;                          // still being written
    CHECK(w.ready(1700, size).empty());
    CHECK(w.ready(2500, size).empty());
    CHECK(w.ready(3300, size) == std::vector<std::string>{"a.exe"});
    CHECK(w.count() == 0 && w.ready(9000, size).empty());   // once
    w.note("gone.exe", 0); w.ready(0, size);
    w.ready(61000, size); CHECK(w.count() == 0);   // a file that went away is forgotten
    disk["empty"] = 0; w.note("empty", 0); w.ready(0, size); CHECK(w.ready(5000, size).empty());
    w.ready(70000, size); CHECK(w.count() == 0);
    int kept = 0;
    for (int i = 0; i < 1000; ++i) kept += w.note("f" + std::to_string(i), 0);
    CHECK(kept == 200 && w.note("f1", 5));         // unpacking a big archive does not pile up

    av::FileLook look;
    look.read = true; look.sha256 = "ab"; look.verdict.score = 20;
    CHECK(!arrivals::alertFor("C:\\d\\a.exe", "a.exe", look));       // an ordinary unsigned program from the web: silence
    look.verdict.score = 40; look.verdict.level = "suspicious"; look.verdict.reasons = {"locked-zip-with-program"};
    auto a = arrivals::alertFor("C:\\d\\a.zip", "a.zip", look);
    CHECK(a && a->sev == Sev::Med && a->evidence.size() == 3);
    look.verdict.score = 90; look.verdict.level = "danger"; look.inside = "x.exe";
    a = arrivals::alertFor("C:\\d\\a.zip", "a.zip", look);
    CHECK(a && a->sev == Sev::High && a->body.en.find("matches known") == std::string::npos && a->evidence[1] == "Inside the ZIP: x.exe");
    look.known = true;
    a = arrivals::alertFor("C:\\d\\a.zip", "a.zip", look);
    CHECK(a && a->sev == Sev::Crit && a->body.en.find("matches known malware") != std::string::npos);
    for (const Text& t : {a->title, a->body}) CHECK(!t.eg.empty() && !t.ar.empty() && !t.en.empty() && t.eg != t.ar && t.ar != t.en);
    look.read = false;
    CHECK(!arrivals::alertFor("x", "x", look));

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
