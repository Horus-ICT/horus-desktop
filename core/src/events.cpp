// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/events.h"

#include <regex>
#include <set>

namespace horus::events {

static std::string unescape(std::string s) {
    static const std::pair<const char*, const char*> m[] = {{"&lt;", "<"}, {"&gt;", ">"}, {"&quot;", "\""}, {"&apos;", "'"}, {"&#xD;", "\r"}, {"&#xA;", "\n"}, {"&amp;", "&"}};
    for (const auto& [a, b] : m)
        for (size_t p = 0; (p = s.find(a, p)) != std::string::npos; p += std::char_traits<char>::length(b)) s.replace(p, std::char_traits<char>::length(a), b);
    return s;
}

Event fromXml(const std::string& xml, const std::string& log) {
    Event e;
    e.log = log;
    std::smatch m;
    static const std::regex id(R"(<EventID[^>]*>(\d+)</EventID>)"), t(R"(<TimeCreated SystemTime=['"]([^'"]+)['"])");
    if (std::regex_search(xml, m, id)) e.id = std::stoi(m[1].str());
    if (std::regex_search(xml, m, t)) e.time = m[1].str();
    static const std::regex data(R"(<Data Name=['"]([^'"]+)['"]\s*>([\s\S]*?)</Data>)");
    for (std::sregex_iterator i(xml.begin(), xml.end(), data), end; i != end; ++i) e.data[(*i)[1].str()] = unescape((*i)[2].str());
    const auto u = xml.find("<UserData>");
    if (u != std::string::npos) {
        const std::string ud = xml.substr(u);
        static const std::regex leaf(R"(<([A-Za-z][\w]*)>([^<]*)</\1>)");
        for (std::sregex_iterator i(ud.begin(), ud.end(), leaf), end; i != end; ++i) e.data.emplace((*i)[1].str(), unescape((*i)[2].str()));
    }
    return e;
}

static std::string get(const Event& e, const char* k) {
    const auto it = e.data.find(k);
    return it == e.data.end() ? std::string() : it->second;
}
static std::string when(const Event& e) { return e.time.substr(0, 16).replace(10, 1, " "); }

std::vector<Finding> check(const Logs& l) {
    std::vector<Finding> out;
    if (!l.cleared.empty()) {
        Finding f;
        f.key = "logs-cleared";
        f.sev = Sev::Crit;
        f.ioc = true;
        f.title = "حد مسح سجلات Windows";
        f.why = "مسح السجلات من أقوى علامات الاختراق: المهاجم بيمسح آثاره.";
        f.todo = "لو إنت مش اللي مسحتها، افصل الجهاز عن النت واطلب محقق رقمي.";
        for (size_t i = 0; i < l.cleared.size() && i < 8; ++i) {
            const auto& e = l.cleared[i];
            f.evidence.push_back("Event " + std::to_string(e.id) + " (" + e.log + ") at " + when(e) + (get(e, "Channel").empty() ? "" : "  log: " + get(e, "Channel")) +
                                 (get(e, "SubjectUserName").empty() ? "" : "  by: " + get(e, "SubjectUserName")));
        }
        f.attack = {"T1070.001"};
        out.push_back(f);
    }
    if (l.failedLogons >= 20) {
        std::set<std::string> ips;
        for (const auto& e : l.failedSample) {
            const std::string ip = get(e, "IpAddress");
            if (!ip.empty() && ip != "-" && ip != "::1" && ip != "127.0.0.1") ips.insert(ip);
        }
        Finding f;
        f.key = "failed-logons";
        f.sev = l.failedLogons >= 100 ? Sev::High : Sev::Med;
        f.title = std::to_string(l.failedLogons) + " محاولة دخول فاشلة في آخر " + std::to_string(l.days) + " يوم";
        f.why = "عدد كبير من المحاولات الفاشلة غالبًا معناه تخمين باسورد.";
        f.todo = "غيّر باسورد حسابك، واقفل Remote Desktop لو مش بتستخدمه.";
        f.evidence = {"Event 4625 x " + std::to_string(l.failedLogons)};
        int n = 0;
        for (const auto& ip : ips) if (n++ < 5) f.evidence.push_back("Source IP: " + ip);
        if (!l.failedSample.empty()) f.evidence.push_back("Account tried: " + get(l.failedSample.front(), "TargetUserName"));
        f.attack = {"T1110"};
        out.push_back(f);
    }
    std::vector<std::string> rdp;
    for (const auto& e : l.rdp) {
        const std::string a = get(e, "Address");
        if (a.empty() || a == "LOCAL") continue;
        rdp.push_back(when(e) + "  " + get(e, "User") + "  from " + a);
    }
    if (!rdp.empty()) {
        Finding f;
        f.key = "rdp-remote-logons";
        f.sev = Sev::High;
        f.ioc = true;
        f.title = std::to_string(rdp.size()) + " دخول على الجهاز عن طريق Remote Desktop من جهاز تاني";
        f.why = "دخول Remote Desktop من عنوان تاني معناه إن حد اشتغل على الجهاز عن بُعد.";
        f.todo = "اتأكد إنك عارف كل دخول. لو لأ، غيّر الباسورد واقفل Remote Desktop من الإعدادات.";
        for (size_t i = 0; i < rdp.size() && i < 6; ++i) f.evidence.push_back(rdp[i]);
        f.attack = {"T1021.001"};
        out.push_back(f);
    }
    // the content decides; no exclusions by keyword (v0.7 skipped blocks containing "Horus", which an attacker could add)
    static const std::regex strong(
        R"(-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|FromBase64String|DownloadString|DownloadFile|Net\.WebClient|IEX\s*\(|Invoke-Expression|AmsiUtils|mimikatz|Add-MpPreference\s+-Exclusion|Invoke-WebRequest.+\|\s*iex)",
        std::regex::icase);
    std::vector<std::string> ps;
    for (const auto& e : l.scriptBlocks) {
        std::string text = get(e, "ScriptBlockText");
        if (text.empty() || !std::regex_search(text, strong)) continue;
        text = std::regex_replace(text, std::regex(R"(\s+)"), " ");
        ps.push_back(when(e) + "  " + (text.size() > 180 ? text.substr(0, 180) + "…" : text));
    }
    if (!ps.empty()) {
        Finding f;
        f.key = "suspicious-powershell";
        f.sev = Sev::High;
        f.ioc = true;
        f.title = std::to_string(ps.size()) + " أمر PowerShell مشبوه اتنفذ على الجهاز";
        f.why = "أوامر بتنزّل حاجات من النت أو بتفك تشفير كود هي أشهر طريقة لتشغيل البرامج الضارة.";
        f.todo = "لو مش إنت اللي شغّلتها، دي علامة خطيرة. اعمل فحص كامل واطلب مراجعة متخصص.";
        for (size_t i = 0; i < ps.size() && i < 3; ++i) f.evidence.push_back(ps[i]);
        f.attack = {"T1059.001"};
        out.push_back(f);
    }
    std::vector<std::string> svc;
    for (const auto& e : l.newServices) {
        const std::string img = get(e, "ImagePath");
        if (userWritable(img)) svc.push_back(when(e) + "  " + get(e, "ServiceName") + "  " + img);
    }
    if (!svc.empty()) {
        Finding f;
        f.key = "new-services-writable";
        f.sev = Sev::Low;
        f.title = "خدمات أو درايفرات اتسطبت مؤخرًا من فولدر مؤقت أو فولدر المستخدم (" + std::to_string(svc.size()) + ")";
        f.why = "برامج زي HWiNFO بتعمل كده بشكل طبيعي، لكن ده نفس أسلوب البرامج الضارة.";
        f.todo = "اتأكد إنك عارف كل اسم في القايمة.";
        for (size_t i = 0; i < svc.size() && i < 5; ++i) f.evidence.push_back(svc[i]);
        f.attack = {"T1543.003"};
        out.push_back(f);
    }
    // new local accounts, and accounts added to Administrators (SID S-1-5-32-544, whatever the group is called in this language)
    std::vector<std::string> created, admins;
    for (const auto& e : l.accounts) {
        if (e.id == 4720) created.push_back(when(e) + "  " + get(e, "TargetUserName") + "  by " + get(e, "SubjectUserName"));
        if (e.id == 4732 && get(e, "TargetSid") == "S-1-5-32-544")
            admins.push_back(when(e) + "  " + (get(e, "MemberName") == "-" || get(e, "MemberName").empty() ? get(e, "MemberSid") : get(e, "MemberName")) + "  by " +
                             get(e, "SubjectUserName"));
    }
    if (!created.empty() || !admins.empty()) {
        Finding f;
        f.key = admins.empty() ? "new-accounts" : "new-admins";
        f.sev = admins.empty() ? Sev::Med : Sev::High;
        f.title = admins.empty() ? "حسابات جديدة اتعملت على الجهاز في آخر " + std::to_string(l.days) + " يوم (" + std::to_string(created.size()) + ")"
                                 : "حد اتضاف لمجموعة الـ Administrators في آخر " + std::to_string(l.days) + " يوم (" + std::to_string(admins.size()) + ")";
        f.why = "المهاجمين بيعملوا حساب جديد أو بيدّوا حساب صلاحيات Administrator علشان يرجعوا للجهاز بعدين.";
        f.todo = "اتأكد إنك عارف كل حساب. لو لأ، امسحه من الإعدادات > الحسابات، وغيّر باسورد حسابك.";
        for (const auto& a : admins) f.evidence.push_back("Added to Administrators: " + a);
        for (const auto& c : created) f.evidence.push_back("Created: " + c);
        f.attack = {"T1136.001", "T1098"};
        out.push_back(f);
    }
    return out;
}

}  // namespace horus::events
