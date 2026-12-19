// Prints the message check's verdict for every row of the labelled sets, one line each: id, verdict, kinds, link.
// tools/msg_parity.py compares it with the Android app's own MsgCheck on the same rows (CI job "parity").
#include "horus/msg.h"

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    for (int a = 1; a < argc; ++a) {
        const std::string f = argv[a];
        const bool aslc = f.find("aslc") != std::string::npos;
        std::ifstream in(f, std::ios::binary);
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty() || line[0] == '#') continue;
            std::vector<std::string> c;
            std::stringstream ss(line);
            std::string x;
            while (std::getline(ss, x, '\t')) c.push_back(x);
            const auto r = horus::msg::check(c[aslc ? 4 : 2]);
            std::string kinds;
            for (const auto& k : r.kinds) kinds += (kinds.empty() ? "" : ",") + k;
            std::printf("%s\t%s\t%s\t%s\n", c[0].c_str(), r.verdict.c_str(), kinds.c_str(), r.link.c_str());
        }
    }
    return 0;
}
