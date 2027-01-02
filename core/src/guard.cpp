// Horus guard: the portable comparison and wording (see horus/guard.h).
#include "horus/guard.h"

namespace horus::guard {

std::string appName(const std::string& k) {
    const auto hash = k.find_last_of('#');
    if (hash != std::string::npos) return k.substr(hash + 1);
    const auto us = k.find('_');
    return us == std::string::npos ? k : k.substr(0, us);
}

std::optional<Alert> copiesGone(CopyWatch& w, const std::optional<std::set<std::string>>& now, uint64_t nowSec, uint64_t oldSec) {
    if (!now) return std::nullopt;
    std::vector<std::string> old;
    for (const auto& [name, since] : w.seen) if (nowSec >= since + oldSec) old.push_back(name);
    const bool lost = now->empty() && !old.empty();
    std::erase_if(w.seen, [&](const auto& c) { return !now->count(c.first); });
    for (const auto& c : *now) w.seen.emplace(c, nowSec);
    if (!lost) return std::nullopt;
    Alert a;
    a.key = "copies-gone";
    a.sev = Sev::High;
    a.title = {"نسخ استرجاع ويندوز كلها اتمسحت", "حُذفت كل نسخ الاسترجاع في ويندوز", "All of Windows' restore copies were deleted"};
    a.body = {"لو إنت اللي قفلت System Protection أو نضّفت الهارد فده طبيعي. لو لأ، افصل النت دلوقتي وافحص الجهاز: فيروسات الفدية بتمسحها قبل ما تقفل الملفات.",
              "إن كنت أوقفت System Protection أو نظّفت القرص فهذا طبيعي. وإلا فافصل الإنترنت الآن وافحص الجهاز: فيروسات الفدية تحذفها قبل أن تقفل الملفات.",
              "If you turned off System Protection or cleaned the disk, this is expected. If not, disconnect from the internet now and scan this PC: ransomware deletes them before it locks files."};
    a.evidence = {"Copies gone: " + std::to_string(old.size())};
    return a;
}

std::vector<Alert> compare(const Snapshot& before, const Snapshot& now) {
    std::vector<Alert> out;
    auto device = [&](const std::set<std::string>& b, const std::set<std::string>& n, bool camera) {
        for (const auto& app : n) {
            if (b.count(app)) continue;
            Alert a;
            a.key = std::string(camera ? "camera:" : "mic:") + app;
            a.sev = Sev::Med;
            const std::string name = appName(app);
            a.title = (camera ? Text{"الكاميرا اشتغلت", "بدأ استخدام الكاميرا", "The camera is in use"}
                              : Text{"المايك اشتغل", "بدأ استخدام الميكروفون", "The microphone is in use"}) + ": " + name;
            a.body = camera ? Text{"لو إنت مش فاتح البرنامج ده دلوقتي، اقفله وافحص الجهاز.", "إن لم تكن تستخدم هذا البرنامج الآن، فأغلقه وافحص الجهاز.",
                                   "If you are not using this program right now, close it and scan this PC."}
                            : Text{"لو إنت مش في مكالمة أو بتسجّل، اقفل البرنامج ده وافحص الجهاز.", "إن لم تكن في مكالمة أو تسجيل، فأغلق هذا البرنامج وافحص الجهاز.",
                                   "If you are not on a call or recording, close this program and scan this PC."};
            a.evidence = {"App: " + app};
            out.push_back(a);
        }
    };
    device(before.camera, now.camera, true);
    device(before.mic, now.mic, false);
    for (const auto& [k, cmd] : now.autostarts) {
        const auto it = before.autostarts.find(k);
        if (it != before.autostarts.end() && it->second == cmd) continue;
        Alert a;
        a.key = "autostart:" + k;
        a.sev = Sev::High;
        const auto bar = k.find(" | ");
        const std::string name = bar == std::string::npos ? k : k.substr(bar + 3);
        a.title = (it == before.autostarts.end() ? Text{"برنامج جديد هيشتغل مع الدخول", "برنامج جديد سيعمل عند تسجيل الدخول", "A new program will start at sign-in"}
                                                  : Text{"برنامج بيشتغل مع الدخول اتغيّر", "تغيّر برنامج يعمل عند تسجيل الدخول", "A program that starts at sign-in was changed"}) +
                  ": " + quoted(name);
        a.body = {"لو إنت اللي سطّبت حاجة دلوقتي فده طبيعي. لو لأ، افتح Horus واعمل فحص: البرامج الضارة بتحط نفسها هنا عشان تفضل على الجهاز.",
                  "إن كنت ثبّت شيئًا للتو فهذا طبيعي. وإلا فافتح Horus وأجرِ فحصًا: البرامج الضارة تضع نفسها هنا لتبقى على الجهاز.",
                  "If you just installed something, this is expected. If not, open Horus and scan: malware puts itself here to stay on a computer."};
        a.evidence = {"Where: " + (bar == std::string::npos ? std::string() : k.substr(0, bar)), "Name: " + name, "Command: " + cmd};
        if (it != before.autostarts.end()) a.evidence.push_back("Before: " + it->second);
        out.push_back(a);
    }
    for (const auto& s : now.remote) {
        if (before.remote.count(s)) continue;
        Alert a;
        a.key = "remote:" + s;
        a.sev = Sev::High;
        a.title = {"في حد دخل على الجهاز ده من بعيد", "اتصل أحدهم بهذا الجهاز عن بُعد", "Someone connected to this PC remotely"};
        a.body = {"لو مش إنت ولا حد إنت عارفه، افصل النت فورًا وافتح «حاسس إني اتهكرت» في Horus.",
                  "إن لم تكن أنت أو شخصًا تعرفه، فافصل الإنترنت فورًا وافتح «أظن أنني اختُرقت» في Horus.",
                  "If it is not you or someone you know, go offline now and open \"I think I was hacked\" in Horus."};
        a.evidence = {"Session: " + s};
        out.push_back(a);
    }
    std::vector<std::string> fresh;
    for (const auto& c : now.c2)
        if (!before.c2.count(c)) fresh.push_back(c);
    if (!fresh.empty()) {
        Alert a;
        a.key = "c2";
        a.sev = Sev::Crit;
        a.title = {"الجهاز كلّم سيرفر معروف إنه بتاع مخترقين", "اتصل الجهاز بخادم معروف أنه للمخترقين", "This PC contacted a known attacker server"};
        a.body = {"افصل النت، ومتكتبش باسوردات على الجهاز ده، وافتح «حاسس إني اتهكرت» في Horus.",
                  "افصل الإنترنت، ولا تكتب كلمات مرور على هذا الجهاز، وافتح «أظن أنني اختُرقت» في Horus.",
                  "Go offline, do not type passwords on this PC, and open \"I think I was hacked\" in Horus."};
        a.evidence = fresh;
        out.push_back(a);
    }
    if (!before.gatewayIp.empty() && before.gatewayIp == now.gatewayIp &&
        !before.gatewayMac.empty() && !now.gatewayMac.empty() && before.gatewayMac != now.gatewayMac) {
        Alert a;
        a.key = "arp-spoof";
        a.sev = Sev::Crit;
        a.title = {"عنوان الراوتر اتغيّر فجأة (احتمال تنصت على الشبكة)", "تغيّر عنوان الراوتر فجأة (احتمال تنصت على الشبكة)",
                   "Router MAC changed suddenly (possible Wi-Fi MITM)"};
        a.body = {"ده ممكن يكون هجوم ARP Spoofing على الواي فاي. افصل الواي فاي فورًا ومتدخلش على حسابات بنكية على الشبكة دي.",
                  "قد يكون هذا هجوم ARP Spoofing على الشبكة. افصل الواي فاي فورًا ولا تدخل إلى حسابات بنكية عبر هذه الشبكة.",
                  "This can be an ARP spoofing attack on Wi-Fi. Disconnect from Wi-Fi now and avoid banking on this network."};
        a.evidence = {"Gateway: " + now.gatewayIp, "Before MAC: " + before.gatewayMac, "Now MAC: " + now.gatewayMac};
        out.push_back(a);
    }
    if (!before.lanDevices.empty()) {
        for (const auto& [mac, ip] : now.lanDevices) {
            if (before.lanDevices.count(mac)) continue;
            Alert a;
            a.key = "lan-new:" + mac;
            a.sev = Sev::Low;
            a.title = Text{"جهاز جديد دخل على شبكة البيت", "انضم جهاز جديد إلى شبكة المنزل", "New device joined the home network"} + " (" + ip + ")";
            a.body = {"افتح تبويب «شبكة البيت» في Horus عشان تشوف الجهاز ده بتاع مين.",
                      "افتح تبويب «شبكة المنزل» في Horus للتحقق من هوية هذا الجهاز.",
                      "Open the \"Home network\" tab in Horus to see who owns this device."};
            a.evidence = {"IP: " + ip, "MAC: " + mac};
            out.push_back(a);
        }
    }
    return out;
}

}  // namespace horus::guard
