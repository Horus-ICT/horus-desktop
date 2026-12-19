// The screens' words in Egyptian Arabic, Modern Standard Arabic and English (rule 5). The findings' own text comes from the
// scanner's report, which carries all three.
// Never "you are protected": the clean verdict says no signs were found.
#pragma once

namespace horus::ui {

enum Lang { EG = 0, AR = 1, EN = 2 };

enum S {
    S_Title, S_Scan, S_FullScan, S_FullScanTip, S_Scanning, S_NoScanYet, S_NoScanYetText, S_ScoreOf, S_Previous, S_Findings,
    S_NoFindings, S_Allowed, S_Crit, S_High, S_Med, S_Low, S_Why, S_Todo, S_Evidence, S_Failed, S_Cancelled, S_LastScan,
    S_CleanHead, S_CleanText, S_SuspHead, S_SuspText, S_CompHead, S_CompText, S_GradeTop, S_GradeGood, S_GradeWork, S_GradeWeak,
    S_TabPc, S_TabMsg, S_MsgIntro, S_MsgPlaceholder, S_MsgCheck, S_MsgClear, S_MsgDanger, S_MsgSusp, S_MsgNone, S_MsgNoneText,
    S_MsgDangerTodo, S_MsgLink, S_MsgEmpty,
    S_TabLink, S_LinkIntro, S_LinkPlaceholder, S_LinkCheck, S_LinkPaste, S_LinkDanger, S_LinkSusp, S_LinkTrusted, S_LinkUnknown,
    S_LinkTrustedText, S_LinkUnknownText, S_LinkOffline, S_LinkBad, S_LinkLoading,
    S_Count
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
    /* S_TabPc */ {L"فحص الجهاز", L"فحص الجهاز", L"This PC"},
    /* S_TabMsg */ {L"فحص رسالة", L"فحص رسالة", L"Check a message"},
    /* S_MsgIntro */ {L"جالك SMS أو رسالة واتساب أو إيميل شاكك فيه؟ انسخ كلامه والزقه هنا. حورس بيقراه على جهازك بس، ومش بيبعته لأي حد.",
                      L"وصلتك رسالة SMS أو واتساب أو بريد إلكتروني تشك فيها؟ انسخ نصها والصقه هنا. يقرؤها حورس على جهازك فقط، ولا يرسلها إلى أحد.",
                      L"Got an SMS, WhatsApp message or e-mail you are unsure about? Copy its text and paste it here. Horus reads it on this PC only and sends it nowhere."},
    /* S_MsgPlaceholder */ {L"الزق الرسالة هنا", L"الصق الرسالة هنا", L"Paste the message here"},
    /* S_MsgCheck */ {L"افحص الرسالة", L"افحص الرسالة", L"Check the message"},
    /* S_MsgClear */ {L"امسح", L"مسح", L"Clear"},
    /* S_MsgDanger */ {L"خطر: دي غالبًا رسالة نصب", L"خطر: هذه رسالة نصب على الأرجح", L"Danger: this is most likely a scam message"},
    /* S_MsgSusp */ {L"مشبوهة: متعملش اللي بتطلبه", L"مشبوهة: لا تنفّذ ما تطلبه", L"Suspicious: do not do what it asks"},
    /* S_MsgNone */ {L"ملقيناش علامات نصب في كلام الرسالة", L"لم نجد علامات نصب في نص الرسالة", L"No scam signs found in the message text"},
    /* S_MsgNoneText */ {L"حورس قرا كلام الرسالة على جهازك بس، وملقاش فيها طلب كود أو باسورد، ولا طلب فلوس علشان جايزة أو رسوم. ده مش معناه إن اللي باعتها هو اللي بيقول عليه: لو الرسالة طالبة حاجة تخص فلوسك أو حسابك اتأكد من الجهة من تطبيقها أو رقمها الرسمي.",
                         L"قرأ حورس كلمات الرسالة على جهازك فقط، ولم يجد فيها طلب رمز أو كلمة مرور، ولا طلب مال مقابل جائزة أو رسوم. هذا لا يثبت أن المرسل هو من يدّعي: إن طلبت الرسالة شيئًا يخص مالك أو حسابك فتأكد من الجهة عبر تطبيقها أو رقمها الرسمي.",
                         L"Horus read the words of the message, on this PC only, and found no request for a code or password and no money asked for a prize or a fee. That does not prove the sender is who they claim: if it asks for anything about your money or account, check with the organisation through its official app or number."},
    /* S_MsgDangerTodo */ {L"متردش عليها، ومتكلمش أي رقم فيها، ومتفتحش اللينكات اللي فيها.", L"لا ترد عليها، ولا تتصل بأي رقم فيها، ولا تفتح روابطها.", L"Do not reply, do not call any number in it, and do not open its links."},
    /* S_MsgLink */ {L"اللينك اللي في الرسالة: ", L"الرابط الموجود في الرسالة: ", L"Link in the message: "},
    /* S_MsgEmpty */ {L"الزق كلام الرسالة الأول.", L"الصق نص الرسالة أولًا.", L"Paste the message text first."},
    /* S_TabLink */ {L"فحص لينك", L"فحص رابط", L"Check a link"},
    /* S_LinkIntro */ {L"شاكك في لينك جالك؟ الزقه هنا قبل ما تفتحه. حورس بيفحص العنوان على جهازك بس، ومش بيفتح الموقع.",
                       L"تشك في رابط وصلك؟ الصقه هنا قبل أن تفتحه. يفحص حورس العنوان على جهازك فقط، ولا يفتح الموقع.",
                       L"Unsure about a link you got? Paste it here before you open it. Horus checks the address on this PC only and does not open the site."},
    /* S_LinkPlaceholder */ {L"https://...", L"https://...", L"https://..."},
    /* S_LinkCheck */ {L"افحص اللينك", L"افحص الرابط", L"Check the link"},
    /* S_LinkPaste */ {L"الزق من الحافظة", L"لصق من الحافظة", L"Paste from clipboard"},
    /* S_LinkDanger */ {L"خطر: متفتحش اللينك ده", L"خطر: لا تفتح هذا الرابط", L"Danger: do not open this link"},
    /* S_LinkSusp */ {L"مشبوه: متكتبش فيه أي بيانات", L"مشبوه: لا تُدخل فيه أي بيانات", L"Suspicious: type nothing into it"},
    /* S_LinkTrusted */ {L"موقع معروف", L"موقع معروف", L"A well-known site"},
    /* S_LinkUnknown */ {L"موقع مش معروف: مش هنقدر نضمنه", L"موقع غير معروف: لا نستطيع ضمانه", L"Unknown site: we cannot vouch for it"},
    /* S_LinkTrustedText */ {L"موقع رسمي أو من أشهر المواقع، ومفيش عليه علامات خطر. برضه اتأكد إن العنوان هو اللي إنت قاصده.",
                             L"موقع رسمي أو من أشهر المواقع، ولا توجد عليه علامات خطر. ومع ذلك تأكد من أن العنوان هو الذي تقصده.",
                             L"An official site or one of the best-known sites, with no warning signs. Still make sure the address is the one you mean."},
    /* S_LinkUnknownText */ {L"ملقيناش عليه علامات نصب، بس مش موقع معروف لينا، وصفحات النصب الجديدة مش بتبقى في أي قايمة في أيامها الأولى. متكتبش فيه باسورد ولا كود ولا بيانات كارت غير لو متأكد إنه موقع الجهة نفسها، والأحسن تدخل عليها من تطبيقها الرسمي.",
                             L"لم نجد عليه علامات احتيال، لكنه ليس موقعًا معروفًا لنا، وصفحات الاحتيال الجديدة لا تظهر في أي قائمة في أيامها الأولى. لا تكتب فيه كلمة مرور ولا رمز تحقق ولا بيانات بطاقة إلا إن كنت متأكدًا أنه موقع الجهة نفسها، والأفضل أن تدخل إليها من تطبيقها الرسمي.",
                             L"No scam signs found, but it is not a site we know, and new scam pages are on no list in their first days. Do not type a password, a code or card details into it unless you are sure it is the organisation's own site; better, go through its official app."},
    /* S_LinkOffline */ {L"اتفحص العنوان بس: الموقع ماتفتحش، فالتحويلات وعمر الموقع والصفحة نفسها ماتفحصوش.",
                         L"فُحص العنوان فقط: لم يُفتح الموقع، فلم تُفحص التحويلات ولا عمر الموقع ولا الصفحة نفسها.",
                         L"Only the address was checked: the site was not opened, so redirects, the site's age and the page itself were not checked."},
    /* S_LinkBad */ {L"ده مش لينك نقدر نفحصه. الزق عنوان بيبدأ بـ http أو https.", L"هذا ليس رابطًا يمكن فحصه. الصق عنوانًا يبدأ بـ http أو https.",
                     L"That is not a link we can check. Paste an address that starts with http or https."},
    /* S_LinkLoading */ {L"بنجهّز قوايم التهديدات...", L"جارٍ تجهيز قوائم التهديدات...", L"Loading the threat lists..."},
};

inline const wchar_t* T(Lang l, S s) { return kStrings[s][l]; }

}  // namespace horus::ui
