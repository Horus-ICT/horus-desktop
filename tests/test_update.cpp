// Self-update checks: only a newer version, only HTTPS from GitHub's own hosts, only the exact SHA-256, and never without a
// pinned signer. Each check fails here if it is weakened.
#include "horus/update.h"
#include "horus/intel.h"

#include <cstdio>
#include <string>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;

static std::string latest(const std::string& v, const std::string& url, const std::string& sha) {
    return "{\"version\":\"" + v + "\",\"setup\":\"" + url + "\",\"sha256\":\"" + sha + "\"}";
}

int main() {
    CHECK(update::compareVersions("0.10.0", "0.9.3") == 1);
    CHECK(update::compareVersions("0.8.0", "0.8") == 0);
    CHECK(update::compareVersions("0.8.0", "0.8.1") == -1);
    CHECK(update::compareVersions("1.0.0-beta", "1.0.0") == 0);   // a suffix is not a newer version

    const std::string sha(64, 'a');
    const std::string gh = "https://github.com/Horus-ICT/horus-desktop-releases/releases/download/v0.9.0/HorusShield-setup.exe";
    {
        const auto o = update::choose(latest("0.9.0", gh, sha), "0.8.0");
        CHECK(o.available && o.version == "0.9.0" && o.url == gh && o.sha256 == sha);
        CHECK(update::choose(latest("0.9.0", gh, std::string(64, 'A')), "0.8.0").sha256 == sha);   // upper-case hex accepted, kept lower
    }
    CHECK(!update::choose(latest("0.8.0", gh, sha), "0.8.0").available);   // same version
    CHECK(!update::choose(latest("0.7.9", gh, sha), "0.8.0").available);   // older
    CHECK(update::choose(latest("0.9.0", "http://github.com/x.exe", sha), "0.8.0").why == "setup is not HTTPS");
    CHECK(update::choose(latest("0.9.0", "https://github.com.evil.example/x.exe", sha), "0.8.0").why == "setup is not on GitHub");
    CHECK(update::choose(latest("0.9.0", "https://evil.example/github.com/x.exe", sha), "0.8.0").why == "setup is not on GitHub");
    CHECK(update::choose(latest("0.9.0", "https://github.com@evil.example/x.exe", sha), "0.8.0").why == "setup is not on GitHub");
    CHECK(update::choose(latest("0.9.0", "https://github.com:8443/x.exe", sha), "0.8.0").why == "setup is not on GitHub");
    CHECK(update::choose(latest("0.9.0", gh, "abc"), "0.8.0").why == "no valid SHA-256");
    CHECK(update::choose(latest("0.9.0", gh, std::string(64, 'g')), "0.8.0").why == "no valid SHA-256");
    CHECK(!update::choose("not json", "0.8.0").available && !update::choose("[]", "0.8.0").available);

    // the downloaded bytes must have exactly the stated SHA-256 (of "abc")
    const std::string abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    CHECK(update::shaMatches("abc", abc));
    CHECK(update::shaMatches("abc", std::string("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD")));
    CHECK(!update::shaMatches("abd", abc));
    CHECK(!update::shaMatches("abc", ""));

    // no pinned signer yet: nothing matches, not even an empty signer
    CHECK(std::string(update::kSigner).empty());
    CHECK(!update::signerMatches("3F67B5BF649625FC2DF684BDCDB349DEE07F332AF814C7CC1E4FDFE2DC44B042"));
    CHECK(!update::signerMatches(""));
    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
