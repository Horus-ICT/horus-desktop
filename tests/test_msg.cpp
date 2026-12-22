// The message check against labelled messages it was not written from line by line, the same sets and bars as the
// Android app's MsgCheckTest: ASLC-448 (outside, CC BY 4.0, Egyptian + MSA rows) and real-format Egyptian SMS.
// A legitimate message must never be flagged; scams must be caught at 90% or more.
#include "horus/msg.h"
#include "lang.h"

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

static int failed = 0, passed = 0;
#define CHECK(cond) do { if (cond) ++passed; else { ++failed; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

using namespace horus;

static std::vector<std::vector<std::string>> rows(const std::string& name) {
    std::ifstream in(std::string(DATA) + "/msgcheck/" + name, std::ios::binary);
    std::vector<std::vector<std::string>> out;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        std::vector<std::string> cols;
        std::stringstream ss(line);
        std::string c;
        while (std::getline(ss, c, '\t')) cols.push_back(c);
        out.push_back(cols);
    }
    return out;
}

static std::string kinds(const msg::Result& r) {
    std::string s;
    for (const auto& k : r.kinds) s += k + " ";
    return s;
}

static bool signalsInThreeLanguages(const msg::Result& r) {
    bool ok = true;
    for (const auto& s : r.signals) ok = threeLanguages(s.text, "signal " + s.level) && ok && s.text.eg != s.text.ar;
    return ok;
}

int main() {
    // outside set: ASLC-448, Egyptian and MSA rows
    {
        const auto r = rows("aslc_eg_msa.tsv");
        int scam = 0, legit = 0, missed = 0, falseAlarms = 0;
        bool langs = true;
        for (const auto& row : r) {
            if (row.size() < 5) continue;
            const auto res = msg::check(row[4]);
            langs = signalsInThreeLanguages(res) && langs;
            if (row[1] == "1") {
                ++scam;
                if (res.verdict == "none") { ++missed; std::printf("  missed %s %s\n", row[0].c_str(), row[2].c_str()); }
            } else {
                ++legit;
                if (res.verdict != "none") { ++falseAlarms; std::printf("  FALSE ALARM %s %s %s\n", row[0].c_str(), row[2].c_str(), kinds(res).c_str()); }
            }
        }
        const double caught = scam ? 100.0 * (scam - missed) / scam : 0;
        std::printf("ASLC-448 Egyptian+MSA: %d scam, %d legitimate; caught %.1f%%, false alarms %d\n", scam, legit, caught, falseAlarms);
        CHECK(scam >= 100 && legit >= 50);   // the set is all there
        CHECK(falseAlarms == 0);
        CHECK(caught >= 90.0);
        CHECK(langs);
    }
    // real SMS formats: bank codes, wallet receipts must stay quiet; the scams among them must not
    {
        int n = 0;
        for (const auto& row : rows("sms_formats.tsv")) {
            if (row.size() < 3) continue;
            ++n;
            const auto res = msg::check(row[2]);
            if (row[0] == "1") { if (res.verdict == "none") std::printf("  missed: %s\n", row[1].c_str()); CHECK(res.verdict != "none"); }
            else { if (res.verdict != "none") std::printf("  flagged a real %s SMS: %s\n", row[1].c_str(), kinds(res).c_str()); CHECK(res.verdict == "none"); }
        }
        CHECK(n >= 25);
    }
    // a number other users reported, in any spelling
    {
        const auto r = msg::check("كلمني على 0100 123 4567 ضروري", {"+201001234567"});
        CHECK(r.kinds.size() == 1 && r.kinds[0] == "reported" && r.verdict == "danger" && signalsInThreeLanguages(r));
        CHECK(msg::check("كلمني على 01001234567 ضروري", {"01009999999"}).verdict == "none");
        CHECK(msg::samePhone("00201001234567", "01001234567") && !msg::samePhone("123", "123"));
    }
    // the link is passed on to the link check
    {
        CHECK(msg::check("عرض خاص http://nbe-eg.verify-account.top/login").link == "http://nbe-eg.verify-account.top/login");
        CHECK(links::extract("ادخل على nbe-eg.top/login.") == "nbe-eg.top/login");
        CHECK(links::extract("ابعت على me@gmail.com") == "gmail.com" || links::extract("ابعت على me@gmail.com").empty());
        CHECK(links::extract("«https://bit.ly/x»") == "https://bit.ly/x");
        CHECK(links::hostOf("https://User@NBE.com.eg:443/x") == "nbe.com.eg" && links::isOfficial("www.nbe.com.eg") && links::isOfficial("online.nbe.com.eg"));
        CHECK(!links::isOfficial("nbe.com.eg.verify.top") && !links::isOfficial("fakenbe.com.eg"));
    }
    // the rules one by one, in the words people get
    {
        auto v = [](const char* t) { return msg::check(t).verdict; };
        CHECK(v("ابعتلي الكود اللي جالك في رسالة ضروري") == "danger");
        CHECK(v("كود التحقق الخاص بك هو 551902 لا تشاركه مع أحد") == "none");
        CHECK(v("نزل برنامج AnyDesk وابعتلي الرقم اللي هيظهر") == "danger");
        CHECK(v("مبروك كسبت جايزة 50 ألف جنيه، حول 300 جنيه رسوم على فودافون كاش") == "danger");
        CHECK(v("حولتلك 500 جنيه بالغلط، رجعهم لو سمحت") == "danger");
        CHECK(v("حسابك في البنك هيتقفل خلال 24 ساعة") == "suspicious");
        CHECK(v("شحنتك متوقفة في الجمارك ادفع الرسوم هنا bosta-eg.top/pay") != "none");
        CHECK(v("مبروك كسبت جايزة ادخل على nbe.com.eg") == "none");   // official site: no lure-link signal, and no money asked
        CHECK(v("تعالى نتغدى بكرة الساعة 3") == "none");
        // each kind on its own, so weakening one rule fails here even when another rule would still flag the message
        auto k = [](const char* t, const char* kind) { const auto r = msg::check(t); return r.kinds.size() == 1 && r.kinds[0] == kind; };
        CHECK(k("قولي الرقم السري بتاع الكارت", "secret"));
        CHECK(k("Please send me the verification code you just received", "secret"));
        CHECK(k("نزل تيم فيور علشان نصلحلك الجهاز", "remote"));
        CHECK(k("عليك قضية ولازم تدفع كفالة 5000 جنيه على الرقم ده", "money"));
        CHECK(k("محتاج 2000 جنيه ضروري عشان عملية في المستشفى", "money"));
        CHECK(k("I sent you 300 by mistake, please send it back", "mistake"));
        CHECK(k("البنك الأهلي: اتصل بنا على 01012345678 لتحديث الحساب", "bankmobile"));
        CHECK(k("استثمار مضمون في البيتكوين بعائد 30% في الأسبوع", "invest"));
        CHECK(k("عميل واتساب: حسابك سيتم ايقاف استخدامه", "pressure"));
        CHECK(k("تحديث بياناتك مطلوب من هنا secure-update.xyz", "lurelink"));
        // GhostPairing: linking a device / typing a code into WhatsApp, and "I found your photo" lure
        auto hasKind = [](const char* t, const char* kind) { const auto r = msg::check(t); for (const auto& x : r.kinds) if (x == kind) return true; return false; };
        CHECK(hasKind("اكتب الكود ده جوه واتساب علشان تربط جهاز", "pairing") && v("اكتب الكود ده جوه واتساب علشان تربط جهاز") == "danger");
        CHECK(k("Open WhatsApp Linked devices and enter the code 1234", "pairing"));
        CHECK(k("لقيت صورتك هنا http://unknown-site.example/pic", "photolure"));
        CHECK(k("Is this you? Check here http://unknown-site.example/pic", "photolure"));
        // what must stay quiet (for delivered-code examples, secret may still fire as in MsgCheck.kt, but never pairing)
        CHECK(!hasKind("Enter the code you received in WhatsApp", "pairing"));
        CHECK(!hasKind("اكتب الكود اللي جالك في واتساب", "pairing"));
        CHECK(v("لقيت صورتك هنا https://facebook.com/photo") == "none");
        CHECK(v("لا تعطِ رمز التحقق لأي شخص حتى لو قال إنه من البنك") == "none");
        CHECK(v("استخدم كود الخصم EID25 واحصل على 20% خصم") == "none");
        CHECK(v("شهادة البنك الأهلي بعائد 27% استثمار آمن") == "none");
    }
    std::printf("%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
