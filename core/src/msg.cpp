// Message check, ported rule by rule from horus-mobile MsgCheck.kt so both apps judge a message the same way.
// It looks for what the sender ASKS you to do, not for words alone, so a real bank SMS that gives you a code and says
// "do not share it" is not flagged. Text is handled as code points (UTF-32) after the same normalisation as the phone.
#include "horus/msg.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <nlohmann/json.hpp>
#include <regex>
#include <utility>

namespace {

using U = std::u32string;

U dec(const std::string& s) {
    U out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        char32_t cp;
        size_t n;
        if (c < 0x80) { cp = c; n = 1; }
        else if ((c >> 5) == 0x6) { cp = c & 0x1F; n = 2; }
        else if ((c >> 4) == 0xE) { cp = c & 0x0F; n = 3; }
        else if ((c >> 3) == 0x1E) { cp = c & 0x07; n = 4; }
        else { ++i; out.push_back(0xFFFD); continue; }
        if (i + n > s.size()) { out.push_back(0xFFFD); break; }
        bool ok = true;
        for (size_t k = 1; k < n; ++k) {
            const unsigned char d = static_cast<unsigned char>(s[i + k]);
            if ((d >> 6) != 0x2) { ok = false; break; }
            cp = (cp << 6) | (d & 0x3F);
        }
        if (!ok) { out.push_back(0xFFFD); ++i; continue; }
        out.push_back(cp);
        i += n;
    }
    return out;
}

std::string enc(const U& u) {
    std::string out;
    for (char32_t c : u) {
        if (c < 0x80) out += static_cast<char>(c);
        else if (c < 0x800) { out += static_cast<char>(0xC0 | (c >> 6)); out += static_cast<char>(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) { out += static_cast<char>(0xE0 | (c >> 12)); out += static_cast<char>(0x80 | ((c >> 6) & 0x3F)); out += static_cast<char>(0x80 | (c & 0x3F)); }
        else { out += static_cast<char>(0xF0 | (c >> 18)); out += static_cast<char>(0x80 | ((c >> 12) & 0x3F)); out += static_cast<char>(0x80 | ((c >> 6) & 0x3F)); out += static_cast<char>(0x80 | (c & 0x3F)); }
    }
    return out;
}

// Java's \s and \d (ASCII), as the phone's regexes use them
bool ws(char32_t c) { return c == ' ' || c == '\t' || c == '\n' || c == 0x0B || c == '\f' || c == '\r'; }
bool digit(char32_t c) { return c >= '0' && c <= '9'; }
// Kotlin's trim() (Unicode white space)
bool uws(char32_t c) { return ws(c) || c == 0x1C || c == 0x1D || c == 0x1E || c == 0x1F || c == 0x85 || c == 0xA0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200A) || c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F || c == 0x3000; }
// Char.isLetter for the scripts messages use
bool letter(char32_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= 0xC0 && c <= 0x24F && c != 0xD7 && c != 0xF7) || (c >= 0x370 && c <= 0x52F) ||
           (c >= 0x620 && c <= 0x64A) || (c >= 0x66E && c <= 0x6D3) || c == 0x6D5 || (c >= 0x6FA && c <= 0x6FC) || (c >= 0x750 && c <= 0x77F);
}
char32_t lower(char32_t c) {
    if (c >= 'A' && c <= 'Z') return c + 32;
    if (c >= 0xC0 && c <= 0xDE && c != 0xD7) return c + 32;
    if (c >= 0x410 && c <= 0x42F) return c + 32;
    return c;
}

U norm(const U& s) {
    static const U arDigits = U"٠١٢٣٤٥٦٧٨٩";
    U out;
    out.reserve(s.size());
    for (char32_t c0 : s) {
        const char32_t c = lower(c0);
        if ((c >= 0x064B && c <= 0x0652) || c == 0x0670 || c == 0x0640) continue;   // tashkeel and tatweel
        switch (c) {
            case U'أ': case U'إ': case U'آ': case U'ٱ': out += U'ا'; break;
            case U'ى': out += U'ي'; break;
            case U'ة': out += U'ه'; break;
            case U'ؤ': out += U'و'; break;
            case U'ئ': out += U'ي'; break;
            case U'’': out += U'\''; break;
            default: {
                const auto d = arDigits.find(c);
                out += d != U::npos ? static_cast<char32_t>(U'0' + d) : c;
            }
        }
    }
    return out;
}
U n(const char* w) { return norm(dec(w)); }

std::vector<U> list(std::initializer_list<const char*> ws) {
    std::vector<U> v;
    for (auto w : ws) v.push_back(n(w));
    return v;
}

bool has(const U& t, const U& w) { return t.find(w) != U::npos; }
bool any(const U& t, const std::vector<U>& ws) { return std::any_of(ws.begin(), ws.end(), [&](const U& w) { return has(t, w); }); }
bool starts(const U& s, const U& p) { return s.size() >= p.size() && s.compare(0, p.size(), p) == 0; }
bool ends(const U& s, const U& p) { return s.size() >= p.size() && s.compare(s.size() - p.size(), p.size(), p) == 0; }
bool in(const U& w, const std::vector<U>& ws) { return std::find(ws.begin(), ws.end(), w) != ws.end(); }

std::vector<U> sentences(const U& t) {
    std::vector<U> out;
    U cur;
    auto flush = [&] {
        size_t a = 0, b = cur.size();
        while (a < b && uws(cur[a])) ++a;
        while (b > a && uws(cur[b - 1])) --b;
        if (b > a) out.push_back(cur.substr(a, b - a));
        cur.clear();
    };
    for (char32_t c : t) {
        if (c == '.' || c == '!' || c == '?' || c == U'؟' || c == '\n' || c == U'؛') flush();
        else cur += c;
    }
    flush();
    return out;
}

std::vector<U> tokens(const U& s) {
    std::vector<U> out;
    U cur;
    for (char32_t c : s) {
        if (ws(c) || c == ',' || c == U'،' || c == ':' || c == '(' || c == ')' || c == '"' || c == U'«' || c == U'»' || c == '-') {
            if (!cur.empty()) out.push_back(cur), cur.clear();
        } else cur += c;
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

/** the word without a leading و / ف (and) */
U bare(const U& w) { return w.size() > 3 && (w[0] == U'و' || w[0] == U'ف') ? w.substr(1) : w; }
std::vector<U> bares(const std::vector<U>& t) {
    std::vector<U> b;
    for (const auto& w : t) b.push_back(bare(w));
    return b;
}

// ---------------------------------------------------------------- word lists (normalised once, like the message)
/** asking you to hand something over */
const std::vector<U> askVerbs = list({"ابعت", "تبعت", "ارسل", "ترسل", "اعط", "تعط", "ادين", "اديني", "ديني", "تديني", "قولي", "قوللي", "قولنا",
    "اخبرن", "تخبرن", "اقرا", "تقرا", "محتاج", "نحتاج", "احتاج", "تحتاج", "عايزين", "عاوزين", "مطلوب", "تزودن", "زودن",
    "give", "send", "share", "tell", "forward", "read", "provide", "need", "require", "reply", "confirm"});
/** typing it into a page ("write the PIN", "enter your card number"): whole words only, so "دخلت" (I entered) is not one */
const std::vector<U> typeVerbs = list({"اكتب", "اكتبي", "اكتبه", "تكتب", "تكتبي", "ادخل", "ادخلي", "تدخل", "سجل", "enter", "type", "verify"});
/** a code that is a shop's discount, not a secret ("use promo code EID25") */
const std::vector<U> promo = list({"خصم", "الخصم", "كوبون", "بروموكود", "برومو", "discount", "promo", "coupon", "voucher"});
/** things nobody should ask you for */
const std::vector<U> secrets = list({"كود", "رمز", "otp", "الرقم السري", "رقم سري", "باسورد", "باسوورد", "كلمه المرور", "كلمه السر",
    "رقم البطاقه", "رقم بطاقت", "رقم الكارت", "رقم الفيزا", "سته عشر رقم", "16 رقم", "اسم المستخدم", "apple id",
    "cvv", "password", "passcode", "pin", "code", "verification code", "security code", "card number"});
const std::vector<U> negations = list({"لا", "لن", "مش", "ماتبعتش", "متبعتش", "متديش", "ابدا", "don't", "dont", "never", "not"});

const std::vector<U> payVerbs = list({"حول", "تحول", "حطهم", "حط", "تحط", "ادفع", "تدفع", "ابعت", "تبعت", "ارسل", "اشحن", "استثمر",
    "transfer", "pay", "deposit", "send", "invest"});
/** words that start like a payment verb but are not one ("around it", "around you", "sentence") */
const std::vector<U> notPay = list({"حوله", "حولك", "حولها", "حولهم", "حولنا", "sentence"});
const std::vector<U> needVerbs = list({"محتاج", "نحتاج", "احتاج", "تحتاج", "need"});
const std::vector<U> money = list({"جنيه", "ريال", "دولار", "درهم", "يورو", "دينار", "الف", "الاف", "تلاف", "مليون", "المبلغ", "مبلغ", "egp", "usd", "$", "pounds"});
const std::vector<U> currency = list({"جنيه", "ريال", "دولار", "درهم", "يورو", "دينار", "الف", "الاف", "تلاف", "egp", "usd"});
const std::vector<U> channels = list({"فودافون كاش", "اورانج كاش", "اتصالات كاش", "وي باي", "فوري", "انستاباي", "instapay", "محفظه", "الحساب ده", "هذا الحساب",
    "الرقم ده", "هذا الرقم", "حساب شخصي", "الحساب الشخصي", "كروت شحن", "حواله", "المبلغ", "vodafone cash", "wallet"});
/** the reason the money is asked for: the bait of each scam type, in the phone's order */
const std::vector<std::pair<std::string, std::vector<U>>> bait = {
    {"prize", list({"مبروك", "تهانينا", "كسبت", "ربحت", "فزت", "فايز", "فائز", "جايزه", "جائزه", "السحب", "قرعه", "مسابقه", "you won", "winner", "prize", "congratulations"})},
    {"job", list({"وظيفه", "راتب", "فيزا عمل", "تاشيره", "عقد العمل", "التوظيف", "job", "salary", "visa"})},
    {"parcel", list({"شحنه", "طرد", "جمارك", "جمركيه", "parcel", "customs", "shipment"})},
    {"police", list({"قضيه", "كفاله", "غرامه", "امر قبض", "القبض", "مباحث", "النيابه", "الشرطه", "court", "arrest", "fine"})},
    {"emergency", list({"مستشفي", "عمليه", "حاله حرجه", "حرج", "تبرع", "خيريه", "اغاثه", "hospital", "surgery", "donation"})},
    {"rental", list({"عربون", "شقه", "deposit", "apartment"})},
    {"invest", list({"ارباح", "ربح", "عائد", "مضاعف", "تضاعف", "مليونير", "بيتكوين", "كريبتو", "عملات رقميه", "العملات الرقميه", "تداول", "استثمار", "profit", "crypto", "bitcoin", "returns"})},
    // not "I'll pay you back" alone: a relative asking for a loan says that too
    {"romance", list({"مساعده ماليه", "مجمد", "حسابي البنكي", "حسابي فيه مشكله", "account is frozen"})},
    {"fees", list({"رسوم", "fees", "fee"})},
    // "Mum, my phone broke, this is my new number, send me 3000"
    {"newnumber", list({"رقمي الجديد", "ده رقمي", "رقم جديد ليا", "تليفوني اتكسر", "تليفوني ضاع", "تليفوني اتسرق", "موبايلي اتكسر", "موبايلي ضاع", "موبايلي اتسرق", "هاتفي ضاع", "هاتفي تعطل", "new number", "lost my phone", "phone is broken", "broke my phone"})},
};
const std::vector<U> won = list({"ربحت", "كسبت", "فزت", "فايز", "فائز", "you won", "you have won", "winner"});
const std::vector<U> callWords = list({"اتصل", "كلمنا", "كلم ", "تواصل", "واتساب", "call", "contact", "whatsapp"});
/** easy daily income: two of these three, with an amount and a word for earning */
const std::vector<U> fromHome = list({"من البيت", "من المنزل", "من بيتك", "من منزلك", "اونلاين", "اون لاين", "from home", "online"});
const std::vector<U> earning = list({"دخل", "اجر", "راتب", "مرتب", "تكسب", "اكسب", "شغل", "للعمل", "عمل من", "وظيفه", "earn", "income", "salary", "work", "job"});
const std::vector<U> everyDay = list({"دخل يومي", "يوميا", "في اليوم", "يومي", "باليوم", "daily", "per day", "a day"});
const std::vector<U> noExperience = list({"من غير خبره", "بدون خبره", "لا يشترط خبره", "مش محتاج خبره", "no experience"});
/** "money was taken, if it was not you go here" */
const std::vector<U> notYou = list({"لو مش انت", "لو مش حضرتك", "اذا لم تكن انت", "ان لم تكن انت", "لو معملتش", "اذا لم تقم", "if this was not you", "if this wasn't you", "if it wasn't you", "if not you"});
const std::vector<U> taken = list({"سحب", "خصم", "تحويل", "شراء", "withdrawn", "withdrawal", "charged", "transferred", "purchase"});
const std::vector<U> unpaidFine = list({"لديك مخالف", "عليك مخالف", "مخالفه مروريه", "مخالفات مروريه", "مخالفه غير مدفوعه", "غرامه غير مدفوعه", "عليك غرامه", "لديك غرامه", "unpaid fine", "traffic fine", "unpaid toll", "traffic ticket", "parking fine"});
const std::vector<U> settle = list({"سدد", "سداد", "ادفع", "دفع", "pay"});
const std::vector<U> guaranteed = list({"مضمون", "بدون مخاطره", "من غير مخاطره", "guaranteed", "risk free", "risk-free"});
const std::vector<U> urgency = list({"هيتقفل", "هيتوقف", "هيتلغي", "سيتم ايقاف", "سيتم تجميد", "سيتم اغلاق", "ستتوقف", "سيوقف", "ستغلق", "تجميده", "خلال ساعه",
    "خلال ساعتين", "خلال نص ساعه", "خلال نصف ساعه", "خلال ربع ساعه", "خلال عشر دقايق", "خلال 24 ساعه", "قبل فوات", "امر قبض", "امر بالقبض",
    "هتخسر", "ستخسر", "هتروح", "نهاييا", "نهائيا", "will be suspended", "will be blocked", "will be closed", "within 24 hours", "last warning"});
const std::vector<U> claims = list({"البنك", "بنك ", "المصرف", "واتساب", "whatsapp", "فودافون", "اورانج", "اتصالات", "شركه الاتصالات", "مباحث", "الشرطه",
    "النيابه", "وزاره", "مايكروسوفت", "ابل", "جوجل", "غوغل", "انستاباي", "instapay", "البريد", "bank", "microsoft", "apple", "google"});
const std::vector<U> remoteApps = list({"anydesk", "any desk", "teamviewer", "team viewer", "rustdesk", "quicksupport", "انى ديسك", "اني ديسك", "تيم فيور"});
const std::vector<U> linkWords = list({"الاجهزه المرتبطه", "الاجهزه المربوطه", "ربط جهاز", "اربط جهاز", "ربط الجهاز", "linked devices", "link a device", "link device", "link with phone number"});
const std::vector<U> inWhatsapp = list({"في واتساب", "في الواتساب", "في الواتس", "جوه واتساب", "جوه الواتس", "داخل واتساب", "داخل الواتساب", "in whatsapp", "into whatsapp", "in your whatsapp", "into your whatsapp"});
/** "enter the code you received on WhatsApp" goes into another app: an ordinary login, not pairing */
const std::vector<U> delivered = list({"وصل", "جالك", "جالي", "جاتلك", "استلمت", "بعتنا", "بعتناه", "ارسلنا", "المرسل", "received", "sent", "you got"});
const std::vector<U> enterVerbs = list({"اكتب", "اكتبي", "اكتبه", "تكتب", "ادخل", "ادخلي", "دخل", "دخلي", "تدخل", "حط", "حطي", "تحط", "امسح", "امسحي", "صور", "اختار", "اختر", "وافق", "enter", "type", "scan", "put", "confirm", "tap", "select"});
const std::vector<U> photoLure = list({"لقيت صورتك", "لقيت صوره ليك", "لقيت صورك", "وجدت صورتك", "شوف صورتك", "دي صورتك", "مش دي صورتك", "found your photo", "is this you", "your photo is"});
const std::vector<std::string> knownHosts = {"facebook.com", "fb.watch", "instagram.com", "whatsapp.com", "youtube.com", "youtu.be", "tiktok.com", "photos.google.com", "drive.google.com", "photos.app.goo.gl", "icloud.com", "onedrive.com", "1drv.ms", "dropbox.com", "wetransfer.com", "we.tl", "x.com", "twitter.com"};
bool isKnownHost(const std::string& host) {
    std::string h;
    for (char c : host) h += (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
    for (const auto& d : knownHosts)
        if (h == d || (h.size() > d.size() + 1 && h.compare(h.size() - d.size() - 1, d.size() + 1, "." + d) == 0)) return true;
    return false;
}

bool negated(const std::vector<U>& t, size_t i) {
    for (size_t j = i >= 2 ? i - 2 : 0; j < i; ++j)
        if (in(t[j], negations) || in(bare(t[j]), negations)) return true;
    static const U mt = n("مت"), sh = n("ش");
    return starts(t[i], mt) && ends(t[i], sh);
}

bool allAsciiLower(const U& w) { return std::all_of(w.begin(), w.end(), [](char32_t c) { return c >= 'a' && c <= 'z'; }); }

bool codeLike(const U& w) { return w.size() >= 4 && w.size() <= 8 && std::all_of(w.begin(), w.end(), digit); }

/** A request for a secret in one sentence: an asking verb near a secret, not negated, and not a code being delivered. */
bool asksSecret(const U& s) {
    const auto t = tokens(s);
    const auto bt = bares(t);
    std::vector<size_t> verbAt;
    for (size_t i = 0; i < bt.size(); ++i) {
        const bool verb = std::any_of(askVerbs.begin(), askVerbs.end(), [&](const U& v) { return starts(bt[i], v); }) || in(bt[i], typeVerbs);
        if (verb && !negated(t, i)) verbAt.push_back(i);
    }
    if (verbAt.empty()) return false;
    for (const auto& sec : secrets) {
        size_t from = 0;
        while (true) {
            const size_t at = s.find(sec, from);
            if (at == U::npos) break;
            from = at + 1;
            if (allAsciiLower(sec) && ((at > 0 && letter(s[at - 1])) || (at + sec.size() < s.size() && letter(s[at + sec.size()])))) continue;
            const size_t ti = tokens(s.substr(0, at)).size();
            // "your code is 482913": a code being given to you, not asked for
            bool delivered = false;
            for (size_t k = ti; k < t.size() && k < ti + 5; ++k) delivered = delivered || codeLike(t[k]);
            if (delivered) continue;
            // "promo code EID25": a discount code, not a secret
            bool isPromo = false;
            const long lo = std::max<long>(0, static_cast<long>(ti) - 2), hi = std::min<long>(static_cast<long>(t.size()) - 1, static_cast<long>(ti) + 2);
            for (long k = lo; k <= hi; ++k) isPromo = isPromo || any(t[static_cast<size_t>(k)], promo);
            if (isPromo) continue;
            for (size_t v : verbAt)
                if (std::labs(static_cast<long>(v) - static_cast<long>(ti)) <= 10) return true;
        }
    }
    return false;
}

/** Asks for a code to go INTO WhatsApp, or for a device to be linked. A code WhatsApp or a shop sends you is neither. */
bool asksPairing(const U& s) {
    static const std::vector<U> codeWords = list({"كود", "الرمز", "رمز", "code", "qr"});
    const auto t = tokens(s);
    bool hasEnter = false;
    for (size_t i = 0; i < t.size(); ++i) {
        if (in(bare(t[i]), enterVerbs) && !negated(t, i)) { hasEnter = true; break; }
    }
    if (!hasEnter) return false;
    const bool code = any(s, codeWords);
    return (any(s, linkWords) && code) || (any(s, inWhatsapp) && code && !any(s, delivered));
}

bool asksMoney(const U& s) {
    const auto t = tokens(s);
    const auto bt = bares(t);
    bool pay = false, need = false;
    for (size_t i = 0; i < bt.size(); ++i) {
        if (!pay && std::any_of(payVerbs.begin(), payVerbs.end(), [&](const U& v) { return starts(bt[i], v); }) && !in(bt[i], notPay) && !negated(t, i)) pay = true;
        if (!need && std::any_of(needVerbs.begin(), needVerbs.end(), [&](const U& v) { return starts(bt[i], v); })) need = true;
    }
    const bool amount = any(s, money);
    return (pay && (amount || any(s, channels))) || (need && amount && any(s, currency));
}

/** Egyptian mobile numbers, as the phone's (?<!\d)(?:\+?20|0020)?0?1[0125]\d{8}(?!\d) finds them. */
std::vector<std::string> phones(const U& text) {
    // digits split by a space or a dash are one number ("0100 123 4567")
    U t;
    for (size_t i = 0; i < text.size(); ++i) {
        if ((ws(text[i]) || text[i] == '-') && i > 0 && digit(text[i - 1]) && i + 1 < text.size() && digit(text[i + 1])) continue;
        t += text[i];
    }
    std::vector<std::string> out;
    static const char32_t* prefixes[] = {U"+20", U"20", U"0020", U""};
    size_t i = 0;
    while (i < t.size()) {
        size_t matched = 0;
        if (i == 0 || !digit(t[i - 1])) {
            for (const char32_t* pre : prefixes) {
                const U p = pre;
                if (t.compare(i, p.size(), p) != 0) continue;
                for (int zero = 1; zero >= 0 && !matched; --zero) {
                    size_t k = i + p.size();
                    if (zero) { if (k < t.size() && t[k] == '0') ++k; else continue; }
                    if (!(k < t.size() && t[k] == '1')) continue;
                    ++k;
                    if (!(k < t.size() && (t[k] == '0' || t[k] == '1' || t[k] == '2' || t[k] == '5'))) continue;
                    ++k;
                    size_t d = 0;
                    while (d < 8 && k + d < t.size() && digit(t[k + d])) ++d;
                    if (d < 8) continue;
                    k += 8;
                    if (k < t.size() && digit(t[k])) continue;
                    matched = k - i;
                }
                if (matched) break;
            }
        }
        if (matched) { out.push_back(enc(t.substr(i, matched))); i += matched; }
        else ++i;
    }
    return out;
}

void add(std::vector<std::string>& kinds, const std::string& k) {
    if (std::find(kinds.begin(), kinds.end(), k) == kinds.end()) kinds.push_back(k);
}
bool hasKind(const std::vector<std::string>& kinds, const std::string& k) { return std::find(kinds.begin(), kinds.end(), k) != kinds.end(); }

}  // namespace

namespace horus::msg {

bool samePhone(const std::string& a, const std::string& b) {
    auto core = [](const std::string& x) {
        std::string d;
        for (char c : x) if (c >= '0' && c <= '9') d += c;
        for (const char* p : {"0020", "20", "0"}) {   // removePrefix, one after the other, as the phone does
            const std::string s = p;
            if (d.compare(0, s.size(), s) == 0) d = d.substr(s.size());
        }
        return d;
    };
    const auto ca = core(a), cb = core(b);
    return ca.size() >= 9 && ca == cb;
}

Result check(const std::string& raw, const std::vector<std::string>& reportedPhones) {
    U r = dec(raw);
    if (r.size() > 4000) r.resize(4000);
    const U text = norm(r);
    Result res;
    auto& kinds = res.kinds;
    auto& sigs = res.signals;
    const auto ss = sentences(text);

    // 1. asks for a code, PIN, password or card number (and is not "do not share it")
    if (std::any_of(ss.begin(), ss.end(), asksSecret)) {
        add(kinds, "secret");
        sigs.push_back({"bad", {"الرسالة بتطلب منك كود أو رقم سري أو باسورد أو بيانات كارت. مفيش بنك ولا محفظة ولا واتساب ولا شركة اتصالات بيطلب كده أبدًا، لا في رسالة ولا في مكالمة. متبعتهوش لحد.",
                                "الرسالة تطلب منك رمز تحقق أو رقمًا سريًا أو كلمة مرور أو بيانات بطاقة. لا يطلب أي بنك أو محفظة أو واتساب أو شركة اتصالات هذا أبدًا، لا في رسالة ولا في مكالمة. لا ترسله لأحد.",
                                "The message asks you for a code, a PIN, a password or card details. No bank, wallet, WhatsApp or phone company ever asks for these, by message or by call. Do not send it to anyone."}});
    }
    // 1b. linking someone else's device to your WhatsApp (GhostPairing): you type their pairing code, or scan their QR
    if (std::any_of(ss.begin(), ss.end(), asksPairing)) {
        add(kinds, "pairing");
        sigs.push_back({"bad", {"الرسالة بتطلب تكتب كود جوه واتساب أو تربط جهاز. كده بتضيف جهاز النصاب على حسابك فيقرا كل رسايلك، وواتساب عندك هيفضل شغال عادي. متكتبوش. ولو كتبته، افتح واتساب › الإعدادات › الأجهزة المرتبطة وخرّج اللي متعرفوش.",
                                "الرسالة تطلب أن تكتب كودًا داخل واتساب أو تربط جهازًا. بهذا تضيف جهاز المحتال إلى حسابك فيقرأ كل رسائلك، ويظل واتساب عندك يعمل عاديًا. لا تكتبه. وإن كتبته، فافتح واتساب › الإعدادات › الأجهزة المرتبطة وأخرج ما لا تعرفه.",
                                "The message asks you to type a code into WhatsApp or link a device. That adds the scammer's device to your account: it reads all your messages while your WhatsApp keeps working normally. Do not type it. If you did, open WhatsApp › Settings › Linked devices and log out what you do not know."}});
    }
    // 2. remote-control app
    static const U nzl = n("نزل"), hml = n("حمل"), install = n("install"), download = n("download");
    static const std::vector<U> appWords = list({"برنامج", "تطبيق", "app"}), remoteWords = list({"عن بعد", "remote", "رقم", "كود", "code"});
    const bool installAsk = std::any_of(ss.begin(), ss.end(), [&](const U& s) {
        const auto t = bares(tokens(s));
        return std::any_of(t.begin(), t.end(), [&](const U& w) { return starts(w, nzl) || starts(w, hml) || w == install || w == download; }) && any(s, appWords);
    });
    if (any(text, remoteApps) || (installAsk && any(text, remoteWords))) {
        add(kinds, "remote");
        sigs.push_back({"bad", {"الرسالة بتطلب تنزّل برنامج أو تدّي رقم علشان حد يتحكم في جهازك من بعيد. كده النصاب هيشوف كل اللي على شاشتك، ومنها تطبيق البنك. متنزّلش حاجة.",
                                "الرسالة تطلب تنزيل برنامج أو إعطاء رقم ليتحكم أحد في جهازك عن بُعد. بهذا يرى المحتال كل ما على شاشتك، ومنها تطبيق البنك. لا تنزّل شيئًا.",
                                "The message asks you to install an app or give a number so someone can control your device remotely. The scammer then sees everything on your screen, including your bank app. Install nothing."}});
    }
    // 3. money asked for, with a scam's bait (prize, job, parcel, case, emergency, rent, profits, "help me")
    std::vector<std::string> baits;
    for (const auto& [k, w] : bait) if (any(text, w)) baits.push_back(k);
    auto baited = [&](const std::string& k) { return std::find(baits.begin(), baits.end(), k) != baits.end(); };
    // the amount is often in the sentence before the order ("3000 pounds. Transfer now")
    bool moneyAsk = false;
    for (size_t i = 0; i < ss.size() && !moneyAsk; ++i) moneyAsk = asksMoney(i > 0 ? ss[i - 1] + U" " + ss[i] : ss[i]);
    if (moneyAsk && !baits.empty()) {
        add(kinds, "money");
        const Text why = baited("prize")       ? Text{"جايزة إنت مدخلتش فيها", "جائزة لم تشترك فيها", "a prize you never entered"}
                         : baited("police")    ? Text{"قضية أو غرامة", "قضية أو غرامة", "a court case or a fine"}
                         : baited("parcel")    ? Text{"شحنة عليها جمارك", "شحنة عليها جمارك", "a parcel with customs fees"}
                         : baited("job")       ? Text{"وظيفة", "وظيفة", "a job"}
                         : baited("emergency") ? Text{"حد عيان أو حالة طارئة", "مريض أو حالة طارئة", "a sick person or an emergency"}
                         : baited("rental")    ? Text{"حجز شقة", "حجز شقة", "holding a flat"}
                         : baited("newnumber") ? Text{"قريب أو صاحب غيّر رقمه", "قريب أو صديق غيّر رقمه", "a relative or friend with a new number"}
                         : baited("invest")    ? Text{"أرباح مضمونة", "أرباح مضمونة", "guaranteed profits"}
                                               : Text{"مساعدة مؤقتة أو رسوم", "مساعدة مؤقتة أو رسوم", "temporary help or fees"};
        sigs.push_back({"bad", Text{"الرسالة بتطلب تحوّل فلوس علشان ", "الرسالة تطلب تحويل مال مقابل ", "The message asks you to send money for "} + why +
                                   Text{". ده شكل أشهر عمليات النصب: الجهات الحقيقية مش بتطلب رسوم مقدمًا على محفظة أو رقم شخصي. متحوّلش حاجة قبل ما تتأكد بنفسك من الجهة نفسها.",
                                        ". هذا هو شكل أشهر عمليات النصب: الجهات الحقيقية لا تطلب رسومًا مقدمًا على محفظة أو رقم شخصي. لا تحوّل شيئًا قبل أن تتأكد بنفسك من الجهة نفسها.",
                                        ". This is the shape of the most common scams: real organisations do not ask for fees up front to a wallet or a personal number. Send nothing until you have checked with the organisation yourself."}});
    }
    // 4. "I sent you money by mistake, send it back"
    static const std::vector<U> mistake = list({"بالغلط", "بالخطا", "غلط", "by mistake"}), sent = list({"حولت", "حولتلك", "اتحول", "اتحولك", "بعتلك", "تحويل", "sent you", "transferred"}),
                                back = list({"رجع", "ترجع", "ارجاع", "send it back", "return"});
    if (any(text, mistake) && any(text, sent) && any(text, back)) {
        add(kinds, "mistake");
        sigs.push_back({"bad", {"«حوّلتلك فلوس بالغلط، رجّعها» دي حيلة معروفة: غالبًا مفيش حاجة وصلتك، أو اللي وصلك فلوس مسروقة. افتح تطبيق البنك أو المحفظة بنفسك وشوف رصيدك، ومترجّعش حاجة غير عن طريق البنك.",
                                "«حوّلت لك مالًا بالخطأ، أعده» حيلة معروفة: غالبًا لم يصلك شيء، أو وصلك مال مسروق. افتح تطبيق البنك أو المحفظة بنفسك وتأكد من رصيدك، ولا تُعِد شيئًا إلا عن طريق البنك.",
                                "\"I sent you money by mistake, send it back\" is a known trick: usually nothing arrived, or what arrived is stolen money. Open your bank or wallet app yourself to check, and return nothing except through the bank."}});
    }
    // 5. a number other users reported
    const auto ph = phones(text);
    std::string reported;
    for (const auto& p : ph) {
        for (const auto& rp : reportedPhones) if (samePhone(rp, p)) { reported = p; break; }
        if (!reported.empty()) break;
    }
    if (!reported.empty()) {
        add(kinds, "reported");
        sigs.push_back({"bad", {"الرقم " + reported + " متبلّغ عنه من مستخدمين تانيين إنه نصب.", "الرقم " + reported + " أبلغ عنه مستخدمون آخرون على أنه نصب.",
                                "The number " + reported + " was reported by other users as a scam."}});
    }
    // 6. a bank that asks you to call a mobile number
    static const std::vector<U> bankWords = list({"البنك", "بنك ", "المصرف", "bank"});
    if (!ph.empty() && any(text, bankWords) && any(text, callWords)) {
        add(kinds, "bankmobile");
        sigs.push_back({"warn", {"رسالة باسم بنك بتقولك كلّم رقم موبايل. البنوك في مصر ليها أرقام قصيرة (زي 19623) مكتوبة على ضهر الكارت؛ كلّم الرقم اللي على الكارت مش الرقم اللي في الرسالة.",
                                 "رسالة باسم بنك تطلب منك الاتصال برقم محمول. البنوك في مصر لها أرقام قصيرة (مثل 19623) مكتوبة على ظهر بطاقتك؛ اتصل بالرقم المكتوب على البطاقة لا بالرقم المرسل.",
                                 "A message in a bank's name asks you to call a mobile number. Banks in Egypt use short numbers (such as 19623) printed on the back of your card; call that number, not the one in the message."}});
    }
    // 6b. "you won, call this mobile to collect"
    if (!hasKind(kinds, "money") && !ph.empty() && any(text, won) && any(text, callWords)) {
        add(kinds, "callprize");
        sigs.push_back({"warn", {"الرسالة بتقولك كسبت وعايزاك تكلّم رقم موبايل علشان تستلم. الجوايز الحقيقية مش بتتسلم كده: بعد المكالمة بيطلبوا رسوم أو بيانات الكارت. متكلمهمش.",
                                 "الرسالة تقول إنك ربحت، وتطلب الاتصال برقم محمول لتستلم. الجوائز الحقيقية لا تُستلم هكذا: بعد المكالمة يطلبون رسومًا أو بيانات بطاقتك. لا تتصل.",
                                 "The message says you won and asks you to call a mobile number to collect. Real prizes do not work like this: on the call they ask for fees or your card details. Do not call."}});
    }
    // 6c. easy daily income, from home or without experience
    if (!hasKind(kinds, "money") && any(text, currency) && any(text, earning) && any(text, fromHome) + any(text, everyDay) + any(text, noExperience) >= 2) {
        add(kinds, "easyjob");
        sigs.push_back({"warn", {"الرسالة بتعرض دخل سهل كل يوم من البيت أو من غير خبرة. كتير من النصب بيبدأ كده: يدفعولك مبلغ صغير الأول وبعدين يطلبوا منك تحط فلوس. متدفعش حاجة علشان تشتغل.",
                                 "الرسالة تعرض دخلًا سهلًا كل يوم من المنزل أو بلا خبرة. يبدأ كثير من عمليات النصب هكذا: يدفعون لك مبلغًا صغيرًا أولًا ثم يطلبون منك إيداع مال. لا تدفع شيئًا لتعمل.",
                                 "The message offers easy daily income from home or without experience. Many scams start this way: they pay you a little first, then ask you to deposit money. Never pay to work."}});
    }
    // 7. guaranteed profits; a bank certificate ("شهادة بعائد 27%") is a real fixed return, not this
    static const std::vector<U> certificate = list({"شهاده", "شهادات", "وديعه", "certificate"}), big = list({"بالميه", "بالمايه", "بالمئه", "%", "مرات", "مضاعف", "تضاعف", "مليونير"}),
                                investing = list({"استثمار", "استثمر", "تداول", "بيتكوين", "كريبتو", "عملات رقميه", "ذكاء اصطناعي", "خوارزم", "بوت", "invest", "crypto", "trading"});
    if (!hasKind(kinds, "money") && (baited("invest") || any(text, guaranteed)) && !any(text, certificate) && any(text, big) && any(text, investing)) {
        add(kinds, "invest");
        sigs.push_back({"warn", {"الرسالة بتوعدك بأرباح كبيرة ومضمونة من الاستثمار أو العملات الرقمية. مفيش ربح مضمون بالشكل ده؛ ده أسلوب مشهور لسرقة الفلوس.",
                                 "تعد الرسالة بأرباح كبيرة ومضمونة من الاستثمار أو العملات الرقمية. لا يوجد ربح مضمون بهذا الحجم؛ وهذا أسلوب شائع لسرقة المدخرات.",
                                 "The message promises large, guaranteed profits from investing or crypto. No such profit is guaranteed; this is a common way to steal savings."}});
    }
    // 8. pressure in a company's or authority's name
    const bool pressure = any(text, urgency);
    if (pressure && any(text, claims)) {
        add(kinds, "pressure");
        sigs.push_back({"warn", {"الرسالة بتتكلم باسم جهة (بنك أو شركة أو جهة رسمية) وبتهدد بإيقاف أو خسارة في وقت قصير. الاستعجال ده أهم سلاح للنصاب: متعملش حاجة من اللي في الرسالة، وكلّم الجهة من رقمها أو تطبيقها الرسمي.",
                                 "الرسالة تتكلم باسم جهة (بنك أو شركة أو جهة رسمية) وتهدد بإيقاف أو خسارة خلال وقت قصير. الاستعجال هو أهم أداة للمحتال: لا تنفّذ شيئًا من الرسالة، وتواصل مع الجهة من رقمها أو تطبيقها الرسمي.",
                                 "The message speaks in the name of a company or authority and threatens a block or a loss within a short time. Haste is the scammer's main tool: do nothing the message says, and contact the organisation through its official number or app."}});
    }
    // 9. a lure with a link to a site that is not the official one: the commonest scam SMS in Egypt
    res.link = horus::links::extract(raw);
    const std::string host = res.link.empty() ? "" : horus::links::hostOf(res.link);
    static const std::vector<U> lureWords = list({"حدث بياناتك", "تحديث بياناتك", "تحديث البيانات", "تفعيل حسابك", "استلام الجائزه", "استلام جائزتك", "update your details", "verify your account", "claim your"});
    const bool lure = baited("prize") || baited("parcel") || baited("fees") || pressure || any(text, lureWords) || (any(text, notYou) && any(text, taken)) ||
                      (any(text, unpaidFine) && any(text, settle));
    if (!host.empty() && lure && !horus::links::isOfficial(host)) {
        add(kinds, "lurelink");
        sigs.push_back({"warn", Text{"الرسالة بتوعدك بجايزة أو شحنة أو بتهددك بإيقاف خدمة، وبعدين بتوديك على موقع مش الموقع الرسمي (", "الرسالة تعدك بجائزة أو شحنة أو تهددك بإيقاف خدمة، ثم ترسلك إلى موقع ليس الموقع الرسمي (",
                                     "The message promises a prize or a parcel, or threatens to stop a service, then sends you to a site that is not the official one ("} + host +
                                    Text{"). ده شكل أشهر رسايل النصب: متفتحش اللينك ومتكتبش فيه حاجة. لو الموضوع حقيقي هتلاقيه في التطبيق الرسمي.",
                                         "). هذا شكل أشهر رسائل النصب: لا تفتح الرابط ولا تكتب فيه شيئًا. إن كان الأمر حقيقيًا ستجده في التطبيق الرسمي.",
                                         "). This is the shape of the most common scam messages: do not open the link or type anything into it. If it is real, you will find it in the official app."}});
    }
    // 10. "I found your photo" with a link: how GhostPairing starts, often from a friend's stolen account
    if (!host.empty() && !horus::links::isOfficial(host) && !isKnownHost(host) && any(text, photoLure)) {
        add(kinds, "photolure");
        sigs.push_back({"warn", {"«لقيت صورتك» ومعاها لينك دي حيلة معروفة لسرقة واتساب، وممكن تيجي من حساب صاحبك بعد ما اتسرق. متفتحش اللينك، واسأل صاحبك بمكالمة.",
                                 "«وجدت صورتك» مع رابط حيلة معروفة لسرقة واتساب، وقد تأتي من حساب صديق سُرق. لا تفتح الرابط، واسأل صديقك بمكالمة.",
                                 "\"I found your photo\" with a link is a known way to steal WhatsApp accounts, and it can come from a friend's stolen account. Do not open the link; ask your friend by phone."}});
    }
    const bool danger = hasKind(kinds, "secret") || hasKind(kinds, "pairing") || hasKind(kinds, "remote") || hasKind(kinds, "money") || hasKind(kinds, "mistake") || hasKind(kinds, "reported");
    res.verdict = danger ? "danger" : !kinds.empty() ? "suspicious" : "none";
    return res;
}

std::string toJson(const Result& r) {
    nlohmann::ordered_json j;
    j["verdict"] = r.verdict;
    j["kinds"] = r.kinds;
    j["link"] = r.link;
    j["signals"] = nlohmann::ordered_json::array();
    for (const auto& s : r.signals) j["signals"].push_back({{"level", s.level}, {"text", {{"eg", s.text.eg}, {"ar", s.text.ar}, {"en", s.text.en}}}});
    return j.dump(2);
}

}  // namespace horus::msg

// ---------------------------------------------------------------- links (the part of the phone's UrlCheck the message check needs)
namespace horus::links {

namespace {
/** Official domains of the brands the phone knows (UrlCheck.brands[].ok), and sites people in Egypt use every day. */
const std::vector<std::string> official = {
    "nbe.com.eg", "alahlynet.com.eg", "banquemisr.com", "cibeg.com", "qnb.com.eg", "qnbalahli.com", "qnb.com", "aaib.com", "bdc.com.eg", "banqueducaire.com",
    "bdconline.com.eg", "alexbank.com", "instapay.eg", "instapay.com.eg", "vodafone.com.eg", "vodafone.eg", "vodafone.com", "orange.eg", "orange.com",
    "etisalat.eg", "eand.com.eg", "eand.com", "etisalat.com.eg", "te.eg", "telecomegypt.com", "tedata.net.eg", "tedata.net", "fawry.com", "myfawry.com",
    "fawrypay.com", "valu.com.eg", "egyptpost.gov.eg", "egyptpost.org", "egyptpost.com.eg", "meezadigital.com.eg", "ebc.com.eg", "meeza.eg",
    "paypal.com", "paypal.me", "facebook.com", "fb.com", "meta.com", "fb.me", "fb.watch", "whatsapp.com", "whatsapp.net", "wa.me",
    "microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com", "office365.com", "sharepoint.com", "windows.net", "azure.com", "msn.com",
    "microsoft", "office365.us", "office.net", "apple.com", "icloud.com", "icloud-content.com", "apple-dns.net", "netflix.com",
    "dhl.com", "dhl.de", "aramex.com", "bosta.co"};
const std::vector<std::string> wellKnown = {
    "google.com", "google.com.eg", "youtube.com", "facebook.com", "instagram.com", "whatsapp.com", "wikipedia.org",
    "microsoft.com", "live.com", "office.com", "apple.com", "amazon.com", "amazon.eg", "x.com", "twitter.com", "linkedin.com", "tiktok.com",
    "telegram.org", "netflix.com", "github.com", "gov.eg", "edu.eg", "youm7.com", "masrawy.com", "ahram.org.eg", "almasryalyoum.com",
    "jumia.com.eg", "noon.com", "talabat.com", "uber.com", "careem.com", "shahid.mbc.net", "anghami.com", "olx.com.eg", "dubizzle.com.eg"};

bool under(const std::string& h, const std::vector<std::string>& l) {
    for (const auto& d : l)
        if (h == d || (h.size() > d.size() + 1 && h.compare(h.size() - d.size() - 1, d.size() + 1, "." + d) == 0)) return true;
    return false;
}
std::string lowerAscii(std::string s) {
    for (auto& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return s;
}
bool word(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; }

/** Strips the trailing characters the phone strips, some of them two-byte Arabic punctuation. */
std::string trimEnd(std::string s, const std::vector<std::string>& tails) {
    for (bool again = true; again && !s.empty();) {
        again = false;
        for (const auto& t : tails)
            if (s.size() >= t.size() && s.compare(s.size() - t.size(), t.size(), t) == 0) { s.resize(s.size() - t.size()); again = true; break; }
    }
    return s;
}
}  // namespace

std::string extract(const std::string& text) {
    // 1. an http(s) address, up to white space or a quote; « and » end it too
    static const std::regex web(R"(https?://[^\s<>"']+)", std::regex::icase);
    std::smatch m;
    if (std::regex_search(text, m, web)) {
        std::string s = m.str();
        for (const char* q : {"«", "»"}) { const auto p = s.find(q); if (p != std::string::npos) s.resize(p); }
        return trimEnd(s, {".", ",", ")", "!", "?", "؟", "،"});
    }
    // 2. a bare domain (not part of an e-mail address or a longer word)
    static const std::regex bareDomain(R"((?:www\.)?[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*\.[a-z]{2,}(?:/[^\s]*)?)", std::regex::icase);
    for (size_t i = 0; i < text.size(); ++i) {
        if (i > 0 && (word(text[i - 1]) || text[i - 1] == '@')) continue;
        if (!word(text[i]) || text[i] == '_') continue;
        if (std::regex_search(text.cbegin() + static_cast<long>(i), text.cend(), m, bareDomain, std::regex_constants::match_continuous))
            return trimEnd(m.str(), {".", ",", ")"});
    }
    return "";
}

std::string hostOf(const std::string& link) {
    std::string s = link;
    const auto scheme = s.find("://");
    s = scheme == std::string::npos ? s : s.substr(scheme + 3);
    s = s.substr(0, s.find_first_of("/?#"));
    if (const auto at = s.rfind('@'); at != std::string::npos) s = s.substr(at + 1);
    if (const auto colon = s.find(':'); colon != std::string::npos) s = s.substr(0, colon);
    if (s.empty()) return "";
    for (char c : s)
        if (!(word(c) || c == '.' || c == '-') || c == '_') return "";   // the phone's URI gives no host for anything else
    return lowerAscii(s);
}

bool isOfficial(const std::string& host) {
    std::string h = lowerAscii(host);
    if (h.compare(0, 4, "www.") == 0) h = h.substr(4);
    return under(h, official) || under(h, wellKnown);
}

}  // namespace horus::links
