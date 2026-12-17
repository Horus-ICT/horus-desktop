// Windows only: the RSA-SHA256 check (BCrypt). Must fail if the check is weakened: tampered data, another key,
// a SHA-1 signature, a cut signature and garbage must all be refused.
#include "../core/win/intel_win.h"

#include <cstdio>
#include <fstream>
#include <sstream>
#include <nlohmann/json.hpp>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

static std::string slurp(const std::string& p) { std::ifstream f(p, std::ios::binary); std::ostringstream s; s << f.rdbuf(); return s.str(); }

int main() {
    namespace wi = horus::win::intel;
    const std::string dir = FIXTURES;
    const auto key = nlohmann::json::parse(slurp(dir + "/intel-test-key.json"));
    const std::string mod = key["modulus"], exp = key["exponent"];
    const std::string data = slurp(dir + "/intel-test.json"), sig = slurp(dir + "/intel-test.sig"), sha1 = slurp(dir + "/intel-test-sha1.sig");

    CHECK(wi::verify(mod, exp, data, sig));                                     // the real signature
    std::string t = data; t[t.size() / 2] ^= 1;
    CHECK(!wi::verify(mod, exp, t, sig));                                       // one bit of the data changed
    CHECK(!wi::verify(mod, exp, data + " ", sig));                              // a byte added
    CHECK(!wi::verify(horus::intel::kModulus, horus::intel::kExponent, data, sig));   // the Horus key did not sign the fixture
    CHECK(!wi::verify(mod, exp, data, sha1));                                   // SHA-1 is not accepted
    CHECK(!wi::verify(mod, exp, data, sig.substr(0, sig.size() - 8)));          // cut signature
    CHECK(!wi::verify(mod, exp, data, ""));
    CHECK(!wi::verify(mod, exp, data, "not base64 !!"));
    std::string s2 = sig; s2[10] = s2[10] == 'A' ? 'B' : 'A';
    CHECK(!wi::verify(mod, exp, data, s2));                                     // signature changed

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
