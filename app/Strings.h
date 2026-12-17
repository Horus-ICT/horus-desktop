// The screens' words in Egyptian Arabic, Modern Standard Arabic and English (rule 5). The findings' own text comes from the
// scanner in Egyptian Arabic for now; their MSA and English versions are the next step of the UI phase.
// Never "you are protected": the clean verdict says no signs were found.
#pragma once

namespace horus::ui {

enum Lang { EG = 0, AR = 1, EN = 2 };

enum S {
    S_Title, S_Scan, S_FullScan, S_FullScanTip, S_Scanning, S_NoScanYet, S_NoScanYetText, S_ScoreOf, S_Previous, S_Findings,
    S_NoFindings, S_Allowed, S_Crit, S_High, S_Med, S_Low, S_Why, S_Todo, S_Evidence, S_Failed, S_Cancelled, S_LastScan,
    S_CleanHead, S_CleanText, S_SuspHead, S_SuspText, S_CompHead, S_CompText, S_GradeTop, S_GradeGood, S_GradeWork, S_GradeWeak,
    S_FindingsLangNote, S_Count
};

inline const wchar_t* const kStrings[S_Count][3] = {
    /* S_Title */ {L"حورس شيلد", L"حورس شيلد", L"Horus Shield"},
    /* S_Scan */ {L"افحص الجهاز", L"افحص الجهاز", L"Scan this PC"},
    /* S_FullScan */ {L"فحص كامل (بصلاحيات Administrator)", L"فحص كامل (بصلاحيات المسؤول)", L"Full scan (as administrator)"},
    /* S_FullScanTip */ {L"بيقرا كمان سجل الأمان واستثناءات Defender. Windows هيسألك الأول.", L"يقرأ أيضًا سجل الأمان واستثناءات Defender. سيطلب Windows إذنك أولًا.", L"Also reads the Security log and Defender exclusions. Windows asks you first."},
    /* S_Scanning */ {L"بنفحص الجهاز... ممكن ياخد دقيقة أو اتنين.", L"جارٍ فحص الجهاز... قد يستغرق دقيقة أو دقيقتين.", L"Scanning... this can take a minute or two."},
    /* S_NoScanYet */ {L"لسه ما اتعملش فحص", L"لم يُجرَ فحص بعد", L"No scan yet"},
    /* S_NoScanYetText */ {L"دوس «افحص الجهاز». الفحص بيقرا بس ومش بيغيّر أي حاجة على الجهاز.", L"اضغط «افحص الجهاز». الفحص يقرأ فقط ولا يغيّر شيئًا على الجهاز.", L"Press \x201CScan this PC\x201D. The scan only reads; it changes nothing on this PC."},
    /* S_ScoreOf */ {L"من 100", L"من 100", L"out of 100"},
    /* S_Previous */ {L"الفحص اللي قبله: ", L"الفحص السابق: ", L"Previous scan: "},
    /* S_Findings */ {L"النتائج", L"النتائج", L"Findings"},
    /* S_NoFindings */ {L"ملقيناش أي ملاحظات في اللي اتفحص.", L"لم نجد أي ملاحظات فيما فُحص.", L"No findings in what was scanned."},
    /* S_Allowed */ {L"اتسمحت لأنك علّمتها سليمة: ", L"استُثنيت لأنك وصفتها بأنها سليمة: ", L"Set aside because you marked them as fine: "},
    /* S_Crit */ {L"خطير جدًا", L"خطير جدًا", L"Critical"},
    /* S_High */ {L"خطير", L"خطير", L"High"},
    /* S_Med */ {L"متوسط", L"متوسط", L"Medium"},
    /* S_Low */ {L"بسيط", L"منخفض", L"Low"},
    /* S_Why */ {L"ليه مهم: ", L"لماذا يهم: ", L"Why it matters: "},
    /* S_Todo */ {L"تعمل إيه: ", L"ماذا تفعل: ", L"What to do: "},
    /* S_Evidence */ {L"التفاصيل", L"التفاصيل", L"Details"},
    /* S_Failed */ {L"الفحص ماكملش. جرّب تاني.", L"لم يكتمل الفحص. حاول مرة أخرى.", L"The scan did not finish. Try again."},
    /* S_Cancelled */ {L"الفحص الكامل اتلغى من شباك Windows.", L"أُلغي الفحص الكامل من نافذة Windows.", L"The full scan was cancelled in the Windows prompt."},
    /* S_LastScan */ {L"آخر فحص: ", L"آخر فحص: ", L"Last scan: "},
    /* S_CleanHead */ {L"ملقيناش علامات اختراق", L"لم نجد علامات اختراق", L"No signs of compromise found"},
    /* S_CleanText */ {L"حورس ملقاش علامات اختراق في اللي فحصه. النتائج اللي تحت نقاط ضعف تقلل فرصة الاختراق لو اتقفلت.", L"لم يجد حورس علامات اختراق فيما فحصه. النتائج أدناه نقاط ضعف يقل خطر الاختراق بإغلاقها.", L"Horus found no signs of compromise in what it scanned. The findings below are weaknesses; closing them lowers the risk."},
    /* S_SuspHead */ {L"فيه حاجات محتاجة تتأكد منها", L"توجد نتائج تحتاج إلى مراجعة", L"Some findings need a closer look"},
    /* S_SuspText */ {L"مفيش دليل قاطع على اختراق، لكن فيه حاجات شكلها زي أساليب المهاجمين. راجع كل نتيجة.", L"لا يوجد دليل قاطع على اختراق، لكن توجد أمور تشبه أساليب المهاجمين. راجع كل نتيجة.", L"There is no clear proof of compromise, but some things look like attackers' methods. Review each finding."},
    /* S_CompHead */ {L"فيه علامات اختراق قوية على الجهاز", L"توجد علامات اختراق قوية على الجهاز", L"Strong signs of compromise found"},
    /* S_CompText */ {L"افصل الجهاز عن النت، ومتدخلش على حساباتك المهمة منه، واطلب محقق رقمي.", L"افصل الجهاز عن الإنترنت، ولا تدخل إلى حساباتك المهمة منه، واطلب مختصًا في التحقيق الرقمي.", L"Disconnect this PC from the internet, do not sign in to important accounts from it, and ask a digital forensics expert."},
    /* S_GradeTop */ {L"ممتاز", L"ممتاز", L"Excellent"},
    /* S_GradeGood */ {L"كويس", L"جيد", L"Good"},
    /* S_GradeWork */ {L"محتاج شغل", L"يحتاج إلى تحسين", L"Needs work"},
    /* S_GradeWeak */ {L"ضعيف", L"ضعيف", L"Weak"},
    /* S_FindingsLangNote */ {L"", L"نص النتائج باللهجة المصرية في هذه النسخة.", L"Finding details are in Egyptian Arabic in this version."},
};

inline const wchar_t* T(Lang l, S s) { return kStrings[s][l]; }

}  // namespace horus::ui
