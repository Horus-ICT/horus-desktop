// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/report.h"

#include <algorithm>
#include <nlohmann/json.hpp>

namespace horus::report {

AllowList parseAllowList(const std::string& json, std::string* error) {
    AllowList a;
    try {
        const auto j = nlohmann::json::parse(json);
        for (const char* k : {"keys", "hashes"})
            if (j.contains(k) && j[k].is_array())
                for (const auto& v : j[k])
                    if (v.is_string()) (std::string(k) == "keys" ? a.keys : a.hashes).push_back(std::string(k) == "hashes" ? lower(v.get<std::string>()) : v.get<std::string>());
    } catch (const std::exception& e) {
        if (error) *error = e.what();
        return {};
    }
    return a;
}

bool unallowable(const Finding& f) {
    if (f.sev != Sev::Crit || !f.ioc) return false;
    return f.key == "logs-cleared" || f.key == "defender-threats" || f.key == "c2-contact" || f.key.rfind("known-malware:", 0) == 0;
}

static std::string hashOf(const Finding& f) {
    for (const auto& e : f.evidence)
        if (e.rfind("SHA256: ", 0) == 0) return lower(e.substr(8, 64));
    return {};
}

static int rank(Sev s) { return s == Sev::Crit ? 3 : s == Sev::High ? 2 : s == Sev::Med ? 1 : 0; }

Report build(std::vector<Finding> fs, const AllowList& allow, int previousScore) {
    Report r;
    r.previousScore = previousScore;
    for (auto& f : fs) {
        const std::string h = hashOf(f);
        const bool byKey = std::find(allow.keys.begin(), allow.keys.end(), f.key) != allow.keys.end();
        const bool byHash = !h.empty() && std::find(allow.hashes.begin(), allow.hashes.end(), h) != allow.hashes.end();
        if (byKey || byHash) {
            if (unallowable(f)) { r.refusedAllow.push_back(f.title); r.findings.push_back(f); }
            else r.allowed.push_back(f.title);
            continue;
        }
        r.findings.push_back(f);
    }
    std::stable_sort(r.findings.begin(), r.findings.end(), [](const Finding& a, const Finding& b) { return rank(a.sev) > rank(b.sev); });
    int strongIoc = 0, anyIoc = 0;
    for (const auto& f : r.findings) {
        (f.sev == Sev::Crit ? r.crit : f.sev == Sev::High ? r.high : f.sev == Sev::Med ? r.med : r.low)++;
        if (unallowable(f)) ++strongIoc;
        if (f.ioc && rank(f.sev) >= 2) ++anyIoc;
    }
    if (strongIoc) {
        r.status = "compromised";
        r.headline = {"فيه علامات اختراق قوية على الجهاز", "توجد علامات اختراق قوية على الجهاز", "There are strong signs of a break-in on this computer"};
        r.summary = {"Horus لقى أدلة زي مسح السجلات أو تهديدات اشتغلت فعلًا أو اتصال بسيرفر تحكم. افصل الجهاز عن النت، ومتدخلش على حساباتك المهمة منه، واطلب محقق رقمي.",
                     "وجد Horus أدلة مثل مسح السجلات أو تهديدات عملت فعلًا أو اتصال بخادم تحكم. افصل الجهاز عن الإنترنت، ولا تدخل إلى حساباتك المهمة منه، واطلب محققًا رقميًا.",
                     "Horus found evidence such as cleared logs, threats that actually ran, or contact with a control server. Disconnect the computer from the internet, "
                     "don't sign in to important accounts on it, and get a digital forensics expert."};
    } else if (anyIoc) {
        r.status = "suspicious";
        const std::string n = std::to_string(anyIoc);
        r.headline = anyIoc == 1 ? Text{"فيه نتيجة واحدة محتاجة تتأكد منها قبل ما نحكم", "توجد نتيجة واحدة تحتاج إلى التحقق منها قبل الحكم",
                                        "One finding needs checking before a verdict"}
                                 : Text{"فيه نتائج محتاجة تتأكد منها قبل ما نحكم (" + n + ")", "توجد نتائج تحتاج إلى التحقق منها قبل الحكم (" + n + ")",
                                        "Some findings need checking before a verdict (" + n + ")"};
        r.summary = {"مفيش دليل قاطع على اختراق، لكن فيه حاجات شكلها زي أساليب المهاجمين، زي ملفات مش موقّعة شغالة بصلاحيات عالية أو برامج تحكم عن بُعد. راجع كل نتيجة.",
                     "لا يوجد دليل قاطع على اختراق، لكن توجد أشياء تشبه أساليب المهاجمين، مثل ملفات غير موقّعة تعمل بصلاحيات عالية أو برامج تحكم عن بُعد. راجع كل نتيجة.",
                     "There is no proof of a break-in, but some things look like attackers' methods, such as unsigned files running with high rights or remote-control "
                     "programs. Review each finding."};
    } else {
        r.status = "clean";
        const int weak = r.high + r.med;
        const std::string n = std::to_string(weak);
        r.headline = weak ? Text{"ملقيناش علامات اختراق، بس فيه نقاط ضعف تستاهل تتقفل (" + n + ")", "لم نجد علامات اختراق، لكن توجد نقاط ضعف تستحق المعالجة (" + n + ")",
                                 "No signs of a break-in found, but some weak spots are worth closing (" + n + ")"}
                          : Text{"ملقيناش علامات اختراق", "لم نجد علامات اختراق", "No signs of a break-in found"};
        r.summary = {"Horus ملقاش علامات اختراق في اللي فحصه. النتائج اللي تحت نقاط ضعف تقلل فرصة الاختراق في المستقبل.",
                     "لم يجد Horus علامات اختراق فيما فحصه. والنتائج أدناه نقاط ضعف تقلل معالجتها فرص الاختراق مستقبلًا.",
                     "Horus found no signs of a break-in in what it checked. The findings below are weak spots; closing them makes a break-in less likely."};
    }
    int p = 25 * r.crit + 8 * r.high + 3 * r.med + std::min(r.low, 6);
    r.score = std::max(0, 100 - p);
    if (r.status == "compromised") r.score = std::min(r.score, 20);
    r.grade = r.score >= 85   ? Text{"ممتاز", "ممتاز", "Excellent"}
              : r.score >= 70 ? Text{"كويس", "جيد", "Good"}
              : r.score >= 50 ? Text{"محتاج شغل", "يحتاج إلى تحسين", "Needs work"}
                              : Text{"ضعيف", "ضعيف", "Weak"};
    return r;
}

static nlohmann::ordered_json text(const Text& t) { return {{"eg", t.eg}, {"ar", t.ar}, {"en", t.en}}; }

std::string toJson(const Report& r, const std::string& scannedAt) {
    static const char* sev[] = {"low", "med", "high", "crit"};
    nlohmann::ordered_json j;
    j["scannedAt"] = scannedAt;
    j["verdict"] = {{"status", r.status}, {"headline", text(r.headline)}, {"summary", text(r.summary)}};
    j["score"] = {{"value", r.score}, {"grade", text(r.grade)}, {"previous", r.previousScore < 0 ? nlohmann::ordered_json() : nlohmann::ordered_json(r.previousScore)}};
    j["counts"] = {{"crit", r.crit}, {"high", r.high}, {"med", r.med}, {"low", r.low}};
    j["allowed"] = nlohmann::ordered_json::array();
    for (const auto& t : r.allowed) j["allowed"].push_back(text(t));
    j["refusedAllow"] = nlohmann::ordered_json::array();
    for (const auto& t : r.refusedAllow) j["refusedAllow"].push_back(text(t));
    auto& arr = j["findings"] = nlohmann::ordered_json::array();
    for (const auto& f : r.findings)
        arr.push_back({{"key", f.key}, {"sev", sev[rank(f.sev)]}, {"ioc", f.ioc}, {"title", text(f.title)}, {"why", text(f.why)}, {"todo", text(f.todo)},
                       {"evidence", f.evidence}, {"attack", f.attack}});
    return j.dump(-1, ' ', false, nlohmann::ordered_json::error_handler_t::replace);
}

}  // namespace horus::report
