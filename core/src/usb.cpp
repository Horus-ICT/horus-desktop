// USB worm signs at the root of removable drives. Copyright (c) 2026 Horus ICT. All rights reserved.
#include "horus/usb.h"

#include <algorithm>
#include <map>
#include <set>

namespace horus::usb {

namespace {
std::string lower(std::string s) {
    for (auto& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return s;
}
std::string ext(const std::string& name) {
    const auto d = name.rfind('.');
    return d == std::string::npos ? "" : lower(name.substr(d + 1));
}
std::string stem(const std::string& name) {
    const auto d = name.rfind('.');
    return d == std::string::npos ? name : name.substr(0, d);
}
const std::set<std::string> programs = {"exe", "scr", "com", "pif", "cpl", "msi", "dll"};
const std::set<std::string> scripts = {"vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "bat", "cmd", "ps1"};
const std::set<std::string> documents = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "mp4", "mp3", "txt", "zip", "rar"};
const std::vector<std::string> interpreters = {"cmd.exe", "powershell", "pwsh", "wscript", "cscript", "rundll32", "mshta", "regsvr32", "msiexec", "explorer.exe /c", "conhost"};
bool runnable(const std::string& n) { return programs.count(ext(n)) || scripts.count(ext(n)); }
}  // namespace

std::vector<Finding> check(const std::vector<Entry>& entries, const horus::intel::Pack& pack) {
    std::vector<Finding> out;
    std::map<std::string, std::vector<std::string>> unsignedByDrive;
    std::set<std::string> hiddenDirs;   // drive + lower(name)
    for (const auto& e : entries)
        if (e.dir && (e.hidden || e.system)) hiddenDirs.insert(e.drive + "|" + lower(e.name));
    for (const auto& e : entries) {
        const std::string where = e.drive + "\\" + e.name;
        if (!e.file.sha256.empty() && pack.malwareSha256.count(e.file.sha256)) {
            Finding f;
            f.key = "known-malware:usb:" + e.name;
            f.sev = Sev::Crit;
            f.ioc = true;
            f.title = Text{"ملف معروف إنه برنامج ضار على فلاشة: ", "ملف معروف بأنه برنامج ضار على وحدة USB: ", "Known malware on a USB drive: "} + where;
            f.why = {"البصمة (SHA-256) بتاعة الملف ده موجودة في قوايم البرامج الضارة اللي حورس بيجمعها.", "بصمة هذا الملف (SHA-256) موجودة في قوائم البرامج الضارة التي يجمعها حورس.",
                     "This file's fingerprint (SHA-256) is on the malware lists Horus collects."};
            f.todo = {"ماتفتحش أي حاجة من الفلاشة دي. افحصها بأمن Windows (كليك يمين > الفحص باستخدام Microsoft Defender)، وماتحطهاش في أجهزة تانية.",
                      "لا تفتح أي شيء من هذه الوحدة. افحصها بأمن Windows (انقر بزر الماوس الأيمن > الفحص باستخدام Microsoft Defender)، ولا تضعها في أجهزة أخرى.",
                      "Open nothing from this drive. Scan it with Windows Security (right-click > Scan with Microsoft Defender), and do not plug it into other computers."};
            f.evidence = {where + "  sha256=" + e.file.sha256};
            f.attack = {"T1091"};
            out.push_back(f);
            continue;
        }
        const std::string ln = lower(e.name);
        if (ln == "autorun.inf" && !e.autorunCommand.empty()) {
            Finding f;
            f.key = "usb-autorun:" + e.drive;
            f.sev = Sev::High;
            f.title = Text{"فلاشة فيها ملف autorun.inf بيشغّل برنامج: ", "وحدة USB فيها ملف autorun.inf يشغّل برنامجًا: ", "A USB drive has an autorun.inf that starts a program: "} + e.drive;
            f.why = {"Windows الحديث مش بيشغّل autorun من الفلاشات، بس وجوده بأمر تشغيل علامة إن فيروس فلاشات كان عليها.",
                     "لا يشغّل Windows الحديث autorun من وحدات USB، لكن وجوده بأمر تشغيل علامة على أن فيروس وحدات USB أصابها.",
                     "Modern Windows does not run autorun from USB drives, but one with a command is a sign a USB worm has been on the drive."};
            f.todo = {"ماتفتحش الملف اللي بيشاور عليه. افحص الفلاشة بأمن Windows.", "لا تفتح الملف الذي يشير إليه. افحص الوحدة بأمن Windows.",
                      "Do not open the file it points to. Scan the drive with Windows Security."};
            f.evidence = {where + "  " + e.autorunCommand};
            f.attack = {"T1091"};
            out.push_back(f);
            continue;
        }
        if (ext(e.name) == "lnk") {
            const std::string target = lower(e.lnkTarget + " " + e.lnkArgs);
            const bool interp = std::any_of(interpreters.begin(), interpreters.end(), [&](const std::string& i) { return target.find(i) != std::string::npos; });
            const bool sameAsHidden = hiddenDirs.count(e.drive + "|" + lower(stem(e.name))) > 0;
            const bool onDrive = !e.lnkTarget.empty() && lower(e.lnkTarget).compare(0, 2, lower(e.drive)) == 0 && runnable(e.lnkTarget);
            if (interp || sameAsHidden || onDrive) {
                Finding f;
                f.key = "usb-shortcut:" + e.drive + ":" + e.name;
                f.sev = Sev::High;
                f.ioc = true;
                f.title = Text{"اختصار على فلاشة بيشغّل أمر بدل ما يفتح ملف: ", "اختصار على وحدة USB يشغّل أمرًا بدلًا من فتح ملف: ", "A shortcut on a USB drive runs a command instead of opening a file: "} + where;
                f.why = sameAsHidden ? Text{"فيروسات الفلاشات بتخبّي ملفاتك في فولدر مخفي وتحط مكانه اختصار بنفس الاسم؛ لما تدوس عليه بيشغّل الفيروس وبعدين يفتحلك الملفات علشان ماتاخدش بالك.",
                                            "تخفي فيروسات وحدات USB ملفاتك في مجلد مخفي وتضع مكانه اختصارًا بالاسم نفسه؛ عند فتحه يشغّل الفيروس ثم يفتح لك الملفات حتى لا تنتبه.",
                                            "USB worms hide your files in a hidden folder and put a shortcut with the same name in its place; opening it runs the worm, then opens your files so you do not notice."}
                                     : Text{"الاختصار بيشغّل برنامج أوامر أو ملف مخفي على الفلاشة. ده أسلوب فيروسات الفلاشات زي Raspberry Robin.",
                                            "يشغّل الاختصار برنامج أوامر أو ملفًا مخفيًا على الوحدة. وهذا أسلوب فيروسات وحدات USB مثل Raspberry Robin.",
                                            "The shortcut runs a command interpreter or a hidden file on the drive. This is how USB worms such as Raspberry Robin spread."};
                f.todo = {"ماتدوسش على الاختصار. ملفاتك غالبًا لسه موجودة في الفولدر المخفي. افحص الفلاشة بأمن Windows، واطلب حد يرجّعلك الملفات من غير ما يفتح الاختصار.",
                          "لا تفتح الاختصار. ملفاتك غالبًا ما زالت في المجلد المخفي. افحص الوحدة بأمن Windows، واطلب من مختص استعادة الملفات دون فتح الاختصار.",
                          "Do not open the shortcut. Your files are probably still in the hidden folder. Scan the drive with Windows Security and have someone recover the files without opening the shortcut."};
                f.evidence = {where + "  ->  " + e.lnkTarget + (e.lnkArgs.empty() ? "" : " " + e.lnkArgs)};
                f.attack = {"T1091", "T1547.009"};
                out.push_back(f);
            }
            continue;
        }
        if (e.dir || !runnable(e.name)) continue;
        // invoice.pdf.exe: a program wearing a document's name
        const std::string inner = ext(stem(e.name));
        if ((programs.count(ext(e.name)) || scripts.count(ext(e.name))) && documents.count(inner)) {
            Finding f;
            f.key = "usb-double-ext:" + e.drive + ":" + e.name;
            f.sev = Sev::High;
            f.ioc = true;
            f.title = Text{"برنامج على فلاشة متسمّي باسم ملف عادي: ", "برنامج على وحدة USB يحمل اسم ملف عادي: ", "A program on a USB drive named like a document: "} + where;
            f.why = {"الامتداد الحقيقي ." + ext(e.name) + " مستخبي ورا ." + inner + " علشان تفتكره ملف وتفتحه.", "الامتداد الحقيقي ." + ext(e.name) + " مخفي خلف ." + inner + " لتظنه ملفًا وتفتحه.",
                     "The real ending ." + ext(e.name) + " hides behind ." + inner + " so you take it for a document and open it."};
            f.todo = {"ماتفتحوش. امسحه بعد ما تفحص الفلاشة بأمن Windows.", "لا تفتحه. احذفه بعد فحص الوحدة بأمن Windows.", "Do not open it. Delete it after scanning the drive with Windows Security."};
            f.evidence = {where + (e.file.sha256.empty() ? "" : "  sha256=" + e.file.sha256)};
            f.attack = {"T1036.007", "T1091"};
            out.push_back(f);
            continue;
        }
        if (e.hidden || e.system) {
            Finding f;
            f.key = "usb-hidden-program:" + e.drive + ":" + e.name;
            f.sev = Sev::High;
            f.ioc = true;
            f.title = Text{"برنامج أو سكريبت مخفي على فلاشة: ", "برنامج أو سكريبت مخفي على وحدة USB: ", "A hidden program or script on a USB drive: "} + where;
            f.why = {"البرامج اللي بتستخبى في جذر الفلاشة غالبًا فيروس فلاشات مستني حد يشغّله.", "البرامج المخفية في جذر وحدة USB غالبًا فيروس ينتظر من يشغّله.",
                     "A program hidden at the root of a USB drive is usually a USB worm waiting to be run."};
            f.todo = {"ماتفتحش أي حاجة من الفلاشة. افحصها بأمن Windows.", "لا تفتح أي شيء من الوحدة. افحصها بأمن Windows.", "Open nothing from the drive. Scan it with Windows Security."};
            f.evidence = {where + (e.file.sha256.empty() ? "" : "  sha256=" + e.file.sha256)};
            f.attack = {"T1564.001", "T1091"};
            out.push_back(f);
            continue;
        }
        if (scripts.count(ext(e.name)) || (programs.count(ext(e.name)) && e.file.signature != "Valid"))
            unsignedByDrive[e.drive].push_back(e.name + (e.file.sha256.empty() ? "" : "  sha256=" + e.file.sha256));
    }
    for (const auto& [drive, list] : unsignedByDrive) {
        Finding f;
        f.key = "usb-unsigned:" + drive;
        f.sev = Sev::Med;
        f.title = Text{"برامج أو سكريبتات مش موقّعة على فلاشة " + drive + " (", "برامج أو سكريبتات غير موقّعة على وحدة USB " + drive + " (",
                       "Unsigned programs or scripts on USB drive " + drive + " ("} + std::to_string(list.size()) + ")";
        f.why = {"ممكن تكون برامج عادية، لكن الفلاشات أشهر طريقة لنقل البرامج الضارة بين الأجهزة.", "قد تكون برامج عادية، لكن وحدات USB أشهر طريقة لنقل البرامج الضارة بين الأجهزة.",
                 "They may be ordinary, but USB drives are a common way malware moves between computers."};
        f.todo = {"ماتشغّلش حاجة منها غير لو عارف مصدرها. افحص الفلاشة بأمن Windows.", "لا تشغّل شيئًا منها إلا إذا كنت تعرف مصدره. افحص الوحدة بأمن Windows.",
                  "Run none of them unless you know where they came from. Scan the drive with Windows Security."};
        for (const auto& l : list) f.evidence.push_back(drive + "\\" + l);
        out.push_back(f);
    }
    return out;
}

}  // namespace horus::usb
