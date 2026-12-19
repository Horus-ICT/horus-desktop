// Verdict, score and the allow list (which cannot hide strong indicators).
#include "horus/report.h"

#include <cstdio>
#include <nlohmann/json.hpp>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;
using namespace horus::report;

static Finding F(const std::string& key, Sev s, bool ioc, const std::string& sha = "") {
    Finding f;
    f.key = key; f.sev = s; f.ioc = ioc; f.title = {key, key, key};
    if (!sha.empty()) f.evidence = {"Path: x", "SHA256: " + sha};
    return f;
}

int main() {
    // clean machine
    auto c = build({}, {});
    CHECK(c.status == "clean" && c.score == 100 && c.grade.eg == "ممتاز" && c.headline.eg == "ملقيناش علامات اختراق" &&
          c.headline.ar == "لم نجد علامات اختراق" && c.headline.en == "No signs of a break-in found");
    // weaknesses only: 8 + 3 + 3 + min(9,6) = 20 -> 80
    std::vector<Finding> weak = {F("firewall-off:Public", Sev::High, false), F("eol-apps", Sev::Med, false), F("risky-extensions", Sev::Med, false)};
    for (int i = 0; i < 9; ++i) weak.push_back(F("low" + std::to_string(i), Sev::Low, false));
    auto w = build(weak, {});
    CHECK(w.status == "clean" && w.score == 80 && w.grade.en == "Good" && w.findings[0].sev == Sev::High && w.low == 9);
    // an indicator at high: suspicious
    auto s = build({F("script-host:task:\\X", Sev::High, true), F("eol-apps", Sev::Med, false)}, {});
    CHECK(s.status == "suspicious" && s.score == 89);
    // a critical weakness that is not one of the strong indicators (Defender off) stays suspicious, not compromised
    auto d = build({F("defender-off", Sev::Crit, true)}, {});
    CHECK(d.status == "suspicious" && d.score == 75);
    // strong indicator: compromised, score capped at 20
    auto k = build({F("c2-contact", Sev::Crit, true)}, {});
    CHECK(k.status == "compromised" && k.score == 20 && k.grade.ar == "ضعيف");

    // allow list: by key and by hash; strong indicators refused and still reported
    std::string err;
    auto al = parseAllowList(R"({"keys":["service-unsigned:Apache","c2-contact"],"hashes":["ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789","0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]})", &err);
    CHECK(err.empty() && al.keys.size() == 2 && al.hashes.size() == 2 && al.hashes[0][0] == 'a');
    auto r = build({F("service-unsigned:Apache", Sev::Med, false),
                    F("task-unsigned:\\Tool", Sev::High, true, "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"),
                    F("c2-contact", Sev::Crit, true),
                    F("known-malware:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Sev::Crit, true, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
                    F("eol-apps", Sev::Med, false)}, al);
    CHECK(r.allowed.size() == 2 && r.refusedAllow.size() == 2 && r.findings.size() == 3);
    CHECK(r.status == "compromised" && r.findings[0].key == "c2-contact");
    CHECK(parseAllowList("not json", &err).keys.empty() && !err.empty());

    // JSON keeps "findings" in the old shape and adds verdict and score
    auto j = nlohmann::json::parse(toJson(r, "2026-12-18T00:00:00Z"));
    CHECK(j["verdict"]["status"] == "compromised" && j["score"]["value"] == 20 && j["score"]["previous"].is_null());
    CHECK(j["findings"].size() == 3 && j["findings"][0]["sev"] == "crit" && j["allowed"].size() == 2 && j["refusedAllow"].size() == 2);
    CHECK(nlohmann::json::parse(toJson(build({}, {}, 64), "x"))["score"]["previous"] == 64);
    // every text a person reads is in the three languages
    CHECK(j["findings"][0]["title"]["en"] == "c2-contact" && j["allowed"][0].contains("ar") && j["verdict"]["headline"]["en"].get<std::string>().find("break-in") != std::string::npos);
    CHECK(j["score"]["grade"]["eg"] == "ضعيف" && j["score"]["grade"]["en"] == "Weak");

    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
