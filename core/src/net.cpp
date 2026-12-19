// Copyright (c) 2026 Horus ICT (horusict.com). All rights reserved. Proprietary and confidential.
#include "horus/net.h"

#include <regex>
#include <set>

namespace horus::net {

std::vector<Finding> checkRedirect(const State& s) {
    static const std::regex localhost(R"(^\s*(127\.0\.0\.1|::1)\s+localhost\s*$)", std::regex::icase);
    std::vector<std::string> bad;
    int n = 0;
    for (const auto& h : s.hosts)
        if (!std::regex_match(h, localhost) && n++ < 6) bad.push_back("hosts: " + h);
    if (s.proxyEnable && !s.proxyServer.empty()) bad.push_back("Proxy: " + s.proxyServer);
    if (!s.autoConfigUrl.empty()) bad.push_back("PAC: " + s.autoConfigUrl);
    std::vector<Finding> out;
    if (bad.empty()) return out;
    Finding f;
    f.key = "network-redirect";
    f.sev = Sev::Med;
    f.title = {"فيه إعدادات بتغيّر طريق الإنترنت (hosts أو Proxy)", "توجد إعدادات تغيّر مسار الإنترنت (hosts أو Proxy)",
               "Settings change where internet traffic goes (hosts or proxy)"};
    f.why = {"البرامج الضارة بتغيّر الإعدادات دي علشان تحوّلك لمواقع مزيفة أو تتجسس على اتصالك.",
             "تغيّر البرامج الضارة هذه الإعدادات لتحويلك إلى مواقع مزيفة أو للتجسس على اتصالك.",
             "Malware changes these settings to send you to fake sites or to spy on your connection."};
    f.todo = {"لو مش إنت اللي عاملها، امسحها: الـ Proxy من الإعدادات > الشبكة > Proxy، وملف hosts من C:\\Windows\\System32\\drivers\\etc.",
              "إذا لم تكن أنت من ضبطها، فاحذفها: الـ Proxy من الإعدادات > الشبكة والإنترنت > الوكيل، وملف hosts من C:\\Windows\\System32\\drivers\\etc.",
              "If you did not set them, remove them: the proxy in Settings > Network & internet > Proxy, and the hosts file in C:\\Windows\\System32\\drivers\\etc."};
    f.evidence = bad;
    f.attack = {"T1565.001", "T1557"};
    out.push_back(f);
    return out;
}

std::vector<Finding> checkC2(const State& s, const horus::intel::Pack& pack) {
    std::vector<Finding> out;
    if (!pack.loaded) return out;
    std::vector<std::string> hits;
    for (const auto& c : s.connections) {
        const auto it = pack.c2Ips.find(c.remote);
        if (it != pack.c2Ips.end()) hits.push_back("Connection: " + c.process + " -> " + c.remote + ":" + std::to_string(c.port) + "  (" + it->second + ")");
    }
    std::set<std::string> seen;
    for (const auto& nameIn : s.dnsCache) {
        std::string name = lower(nameIn);
        while (!name.empty() && name.back() == '.') name.pop_back();
        if (!seen.insert(name).second) continue;
        // the name and each parent domain with at least two labels
        for (size_t p = 0; p != std::string::npos; p = name.find('.', p + 1)) {
            const std::string cand = p == 0 ? name : name.substr(p + 1);
            if (cand.find('.') == std::string::npos) break;
            const auto it = pack.c2Domains.find(cand);
            if (it != pack.c2Domains.end()) { hits.push_back("DNS: " + name + "  (matches " + cand + ", " + it->second + ")"); break; }
            if (p == 0 && name.find('.') == std::string::npos) break;
        }
    }
    if (hits.empty()) return out;
    Finding f;
    f.key = "c2-contact";
    f.sev = Sev::Crit;
    f.ioc = true;
    f.title = Text{"الجهاز اتصل بسيرفر تحكم معروف لبرامج ضارة (", "اتصل الجهاز بخادم تحكم معروف لبرامج ضارة (",
                   "The computer contacted a known malware control server ("} + std::to_string(hits.size()) + ")";
    f.why = {"الدومينات والعناوين دي متسجلة في قواعد التهديدات كسيرفرات بتتحكم في برامج ضارة أو برامج تجسس. الجهاز السليم مش بيكلّمها.",
             "هذه النطاقات والعناوين مسجّلة في قواعد التهديدات بوصفها خوادم تتحكم في برامج ضارة أو برامج تجسس. والجهاز السليم لا يتصل بها.",
             "These domains and addresses are listed in threat databases as servers that control malware or spyware. A healthy computer does not talk to them."};
    f.todo = {"افصل الجهاز عن النت، ومتدخلش على حساباتك منه. اعمل فحص كامل، واطلب محقق رقمي لو الاتصال لسه شغال.",
              "افصل الجهاز عن الإنترنت، ولا تدخل إلى حساباتك منه. أجرِ فحصًا كاملًا، واطلب محققًا رقميًا إذا استمر الاتصال.",
              "Disconnect the computer from the internet and don't sign in to your accounts on it. Run a full scan, and get a digital forensics expert if the connection continues."};
    for (size_t i = 0; i < hits.size() && i < 12; ++i) f.evidence.push_back(hits[i]);
    f.attack = {"T1071", "T1071.004"};
    out.push_back(f);
    return out;
}

std::vector<Finding> checkWifi(const State& s) {
    static const std::regex weakAuth(R"(^(open|shared)|wep|^wpa-personal$|^wpa-enterprise$|^wpapsk$|^wpa$)", std::regex::icase);
    static const std::regex weakCipher(R"(wep|tkip)", std::regex::icase);
    std::vector<std::string> ev;
    for (const auto& w : s.wifi) {
        if (lower(w.mode).find("auto") == std::string::npos) continue;
        if (std::regex_search(w.auth, weakAuth) || std::regex_search(w.cipher, weakCipher)) ev.push_back(w.name + ": " + w.auth + " / " + w.cipher + ", " + w.mode);
    }
    std::vector<Finding> out;
    if (ev.empty()) return out;
    Finding f;
    f.key = "wifi-weak";
    f.sev = Sev::Med;
    f.title = Text{"الجهاز بيتوصل لوحده بشبكات واي فاي مش آمنة (", "يتصل الجهاز تلقائيًا بشبكات Wi-Fi غير آمنة (",
                   "The computer joins unsafe Wi-Fi networks by itself ("} + std::to_string(ev.size()) + ")";
    f.why = {"أي حد يقدر يعمل شبكة بنفس الاسم، والجهاز هيتوصل بيها لوحده، ويشوف أو يغيّر الترافيك اللي مش مشفّر.",
             "يستطيع أي أحد إنشاء شبكة بالاسم نفسه، فيتصل بها الجهاز تلقائيًا، ويمكنه رؤية حركة البيانات غير المشفّرة أو تغييرها.",
             "Anyone can set up a network with the same name; the computer will join it by itself, and they can see or change traffic that is not encrypted."};
    f.todo = {"خلّي الشبكات دي تتوصل يدوي بس، أو امسحها لو مش محتاجها.", "اجعل الاتصال بهذه الشبكات يدويًا فقط، أو احذفها إذا لم تكن تحتاجها.",
              "Set these networks to connect manually, or forget them if you don't need them."};
    f.evidence = ev;
    f.attack = {"T1557"};
    out.push_back(f);
    return out;
}

static std::string cn(const std::string& subject) {
    std::smatch m;
    static const std::regex r(R"(CN=([^,]+))");
    if (std::regex_search(subject, m, r)) return m[1].str();
    return subject.substr(0, 60);
}

/** The subject without personal parts that e-signature certificates carry (national ID, long numbers, e-mail). */
static std::string safeSubject(const std::string& s) {
    static const std::regex nid(R"(OU=National ID[^,]*,?\s*)"), num(R"(OU=\d{10,},?\s*)"), mail(R"(E=[^,]+,?\s*)");
    return std::regex_replace(std::regex_replace(std::regex_replace(s, nid, ""), num, ""), mail, "");
}

std::vector<Finding> checkRoots(const State& s) {
    // v0.7's names, used only when Windows' own list of program roots is missing
    static const std::regex knownCa(
        R"(Microsoft|DigiCert|GlobalSign|Sectigo|COMODO|USERTrust|UTN-USERFirst|AddTrust|Entrust|Go ?Daddy|Starfield|ISRG|IdenTrust|QuoVadis|SSL\.com|Certum|Unizeto|VeriSign|thawte|Thawte|Equifax|Baltimore|Amazon|Google Trust|GTS Root|GeoTrust|Symantec|Actalis|Buypass|SwissSign|T-TeleSec|D-TRUST|HARICA|Hellenic|Microsec|NetLock|emSign|TWCA|SECOM|Security Communication|Certigna|AffirmTrust|Trustwave|SecureTrust|XRamp|Network Solutions|TeliaSonera|Telia|Atos|OISTE|WISeKey|Autoridad|ACCV|Izenpe|Chunghwa|e-Szigno|Hongkong Post|CFCA|GDCA|vTrus|UCA|SZAFIR|NAVER|Certainly|E-Tugra|Sonera|Cybertrust|Starfield)");
    static const std::regex egypt(R"(Egypt Trust|MCDR|Misr for Central Clearing|ITIDA|Egypt Post|EG-Trust)", std::regex::icase);
    std::vector<Finding> out;
    std::set<std::string> seen;
    for (const auto& c : s.roots) {
        if (!seen.insert(c.thumbprint).second || c.builtIn) continue;
        const bool self = c.subject == c.issuer;
        const std::string name = cn(c.subject), subj = safeSubject(c.subject);
        const bool known = c.inProgram.has_value() ? *c.inProgram : std::regex_search(c.subject, knownCa);
        if (known) continue;
        Finding f;
        f.key = "cert:" + c.thumbprint;
        f.attack = {"T1553.004"};
        f.evidence = {"Store: " + c.store, "Subject: " + subj, "Thumbprint: " + c.thumbprint};
        if (c.subject.find("CN=localhost") != std::string::npos) {
            f.sev = Sev::Low;
            f.title = Text{"شهادة Root لـ localhost متضافة للشهادات الموثوقة (", "شهادة Root لـ localhost مضافة إلى الشهادات الموثوقة (",
                           "A root certificate for localhost was added to the trusted ones ("} + name + ")";
            f.why = {"برامج زي التوقيع الإلكتروني بتضيفها علشان تشتغل على الجهاز. مقبولة طول ما إنت عارف البرنامج.",
                     "تضيفها برامج مثل التوقيع الإلكتروني لتعمل على الجهاز. وهي مقبولة ما دمت تعرف البرنامج.",
                     "Programs such as e-signature tools add these to work on the computer. Fine as long as you know the program."};
            f.todo = {"سيبها لو إنت عارف البرنامج اللي ضافها.", "اتركها إذا كنت تعرف البرنامج الذي أضافها.", "Leave it if you know the program that added it."};
        } else if (std::regex_search(c.subject, egypt)) {
            f.sev = Sev::Low;
            f.title = Text{"شهادة Root بتاعة توقيع إلكتروني مصري: ", "شهادة Root لتوقيع إلكتروني مصري: ", "Root certificate of an Egyptian e-signature provider: "} + name;
            f.why = {"توكن التوقيع الإلكتروني (للضرايب أو البورصة) بيضيف الشهادة دي. مقبولة طول ما إنت بتستخدم التوقيع ده.",
                     "يضيف توكن التوقيع الإلكتروني (للضرائب أو البورصة) هذه الشهادة. وهي مقبولة ما دمت تستخدم هذا التوقيع.",
                     "An e-signature token (for the tax authority or the stock exchange) adds this certificate. Fine as long as you use that signature."};
            f.todo = {"سيبها لو عندك توكن توقيع إلكتروني.", "اتركها إذا كان لديك توكن توقيع إلكتروني.", "Leave it if you have an e-signature token."};
        } else if (self) {
            f.sev = Sev::Med;
            f.title = Text{"شهادة Root مش معروفة متضافة للشهادات الموثوقة: ", "شهادة Root غير معروفة مضافة إلى الشهادات الموثوقة: ",
                           "An unknown root certificate was added to the trusted ones: "} + name;
            f.why = {"أي شهادة Root بتقدر تخلي المتصفح يثق في مواقع مزيفة أو تتجسس على HTTPS لو مفتاحها اتسرق.",
                     "تستطيع أي شهادة Root أن تجعل المتصفح يثق في مواقع مزيفة، أو أن تتيح التجسس على HTTPS إذا سُرق مفتاحها.",
                     "Any root certificate can make the browser trust fake sites, or open HTTPS to spying if its key is stolen."};
            f.todo = {"لو مش عارف البرنامج اللي ضافها، امسحها من certmgr.msc > Trusted Root Certification Authorities.",
                      "إذا لم تعرف البرنامج الذي أضافها، فاحذفها من certmgr.msc > Trusted Root Certification Authorities.",
                      "If you don't know the program that added it, remove it in certmgr.msc > Trusted Root Certification Authorities."};
            f.evidence.push_back("Valid from: " + c.notBefore);
        } else {
            f.sev = Sev::Low;
            f.title = Text{"شهادة عادية متحطة بالغلط في مخزن Root: ", "شهادة عادية موضوعة خطأً في مخزن Root: ", "An ordinary certificate sits in the root store by mistake: "} + name;
            f.why = {"مخزن Root مخصص لجهات الإصدار بس.", "مخزن Root مخصص لجهات الإصدار فقط.", "The root store is only for certificate authorities."};
            f.todo = {"امسحها من certmgr.msc > Trusted Root Certification Authorities.", "احذفها من certmgr.msc > Trusted Root Certification Authorities.",
                      "Remove it in certmgr.msc > Trusted Root Certification Authorities."};
            f.evidence.push_back("Issuer: " + safeSubject(c.issuer));
            f.evidence.push_back("NotAfter: " + c.notAfter);
        }
        if (!c.inProgram.has_value()) f.evidence.push_back("Judged by name: Windows' list of trusted roots was not found");
        out.push_back(f);
    }
    return out;
}

}  // namespace horus::net
