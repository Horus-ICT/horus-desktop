// Runs the link check on benchmark rows (tools/link_eval.py eval-in.tsv: id, label, group, online, url) with a threat
// pack read from a JSON file, and prints eval-out.tsv rows as the Android app's LinkEval writes them: id, verdict,
// reach (always "skipped": nothing is opened), domain, in-phishing-list 0/1, bad, warn, note counts, page read (0),
// age (empty), ms, first signal in English. Test tool only: the pack is read without its signature (the shipped
// scanner verifies it).
//   link_dump <horus-intel.json | -> <eval-in.tsv>
#include "horus/url.h"

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 3) { std::fprintf(stderr, "usage: link_dump <pack.json|-> <rows.tsv>\n"); return 2; }
    horus::intel::Pack pack;
    if (std::string(argv[1]) != "-") {
        std::ifstream f(argv[1], std::ios::binary);
        std::stringstream s;
        s << f.rdbuf();
        pack = horus::intel::parse(s.str());
    }
    std::ifstream in(argv[2], std::ios::binary);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::vector<std::string> c;
        std::stringstream ss(line);
        std::string x;
        while (std::getline(ss, x, '\t')) c.push_back(x);
        if (c.size() < 5) continue;
        const auto r = horus::url::check(c[4], pack);
        int bad = 0, warn = 0, note = 0;
        for (const auto& s : r.signals) bad += s.level == "bad", warn += s.level == "warn", note += s.level == "note";
        std::string top = r.signals.empty() ? "" : r.signals[0].text.en.substr(0, 160);
        for (auto& ch : top) if (ch == '\t' || ch == '\n' || ch == '\r') ch = ' ';
        const bool inList = !r.domain.empty() && pack.phishing.has(r.domain);
        std::printf("%s\t%s\tskipped\t%s\t%d\t%d\t%d\t%d\t0\t\t0\t%s\n", c[0].c_str(), r.ok ? r.verdict.c_str() : "", r.domain.c_str(), inList ? 1 : 0, bad, warn, note,
                    top.c_str());
    }
    return 0;
}
