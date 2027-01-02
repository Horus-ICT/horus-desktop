// The bait file's rules. Copyright (c) 2026 Horus ICT. All rights reserved.
#include "horus/bait.h"

namespace horus::bait {

std::string fileName() { return "Passwords - كلمات السر.txt"; }

std::string content() {
    return "Horus Shield bait file\r\n"
           "This file is a bait placed by Horus Shield at your request. It holds no passwords. Nobody should ever change it:\r\n"
           "if ransomware encrypts or renames your documents, it does the same to this one, and Horus tells you. You can delete it any time.\r\n\r\n"
           "ملف طُعم من Horus Shield\r\n"
           "هذا الملف طُعم وضعه Horus Shield بطلبك، ولا يحتوي على أي كلمات سر. لا ينبغي أن يغيّره أحد: إذا شفّر برنامج فدية مستنداتك أو غيّر أسماءها فسيفعل ذلك بهذا الملف أيضًا، وسيخبرك Horus. يمكنك حذفه في أي وقت.\r\n\r\n"
           "ده ملف طُعم حطّه Horus Shield بطلبك، ومفيهوش أي باسوردات. محدش المفروض يغيّره: لو برنامج فدية شفّر ملفاتك أو غيّر أساميها هيعمل كده في الملف ده كمان، وHorus هيقولك. تقدر تمسحه في أي وقت.\r\n";
}

std::vector<Finding> check(const Record& r, const Seen& s) {
    std::vector<Finding> out;
    if (r.path.empty()) return out;
    const bool changed = s.exists && !s.sha256.empty() && s.sha256 != r.sha256;
    const bool renamed = !s.exists && !s.lookalikes.empty();
    if (changed || renamed) {
        Finding f;
        f.key = "bait-changed";
        f.sev = Sev::Crit;
        f.ioc = true;
        f.title = changed ? Text{"ملف الطُعم اتغيّر، وده شكل برنامج فدية", "تغيّر ملف الطُعم، وهذه علامة برنامج فدية", "The bait file was changed, a sign of ransomware"}
                          : Text{"ملف الطُعم اتغيّر اسمه، وده شكل برنامج فدية", "تغيّر اسم ملف الطُعم، وهذه علامة برنامج فدية", "The bait file was renamed, a sign of ransomware"};
        f.why = {"محدش المفروض يلمس الملف ده. لما يتشفّر أو يتغيّر اسمه بامتداد غريب، ده غالبًا برنامج فدية بيشفّر ملفاتك دلوقتي.",
                 "لا ينبغي أن يلمس أحد هذا الملف. وعندما يُشفَّر أو يتغيّر اسمه بامتداد غريب، فهذا غالبًا برنامج فدية يشفّر ملفاتك الآن.",
                 "Nobody should touch this file. When it is encrypted or renamed with a strange ending, it is usually ransomware encrypting your files right now."};
        f.todo = {"افصل الجهاز عن النت حالًا، وافصل أي هارد خارجي أو فلاشة. ماتعملش ريستارت، واطلب محقق رقمي.",
                  "افصل الجهاز عن الإنترنت فورًا، وافصل أي قرص خارجي أو وحدة USB. لا تُعد تشغيل الجهاز، واطلب محققًا رقميًا.",
                  "Disconnect the computer from the internet now, and unplug any external disk or USB drive. Do not restart it; get a digital forensics expert."};
        f.evidence = {r.path, "placed " + r.placedAt + "  sha256=" + r.sha256};
        if (changed) f.evidence.push_back("now  sha256=" + s.sha256);
        for (const auto& l : s.lookalikes) f.evidence.push_back("in its place: " + l);
        f.attack = {"T1486"};
        out.push_back(f);
    } else if (!s.exists) {
        Finding f;
        f.key = "bait-missing";
        f.sev = Sev::Low;
        f.title = {"ملف الطُعم مش موجود مكانه", "ملف الطُعم غير موجود في مكانه", "The bait file is gone from its place"};
        f.evidence = {r.path};
        f.why = {"حد مسحه أو نقله. لو مش إنت، ممكن يكون حد بيدوّر في ملفاتك.", "حذفه أحد أو نقله. وإن لم تكن أنت، فقد يكون أحد يبحث في ملفاتك.",
                 "Someone deleted or moved it. If it was not you, someone may be going through your files."};
        f.todo = {"حطه تاني من Horus (فحص الجهاز > ملف الطُعم).", "ضعه مرة أخرى من Horus (فحص الجهاز > ملف الطُعم).", "Place it again from Horus (This PC > Bait file)."};
        out.push_back(f);
    }
    return out;
}

}  // namespace horus::bait
