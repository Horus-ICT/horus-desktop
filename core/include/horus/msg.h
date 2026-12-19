// Message check: the words of a message the person pastes (SMS, WhatsApp, e-mail), read on the computer.
// A port of the Android app's MsgCheck (horus-mobile MsgCheck.kt): same rules, same labelled sets, same verdicts.
// Nothing is sent anywhere.
#pragma once
#include "horus/core.h"

#include <string>
#include <vector>

namespace horus::links {
/** The first link in a text: an http(s) address, else a bare domain such as nbe-eg.top/login. Empty when there is none. */
std::string extract(const std::string& text);
/** The host of a link ("https://" assumed when it has no scheme), lower case; empty when it is not a plain host name. */
std::string hostOf(const std::string& link);
/** True for an official Egyptian bank, wallet or telecom domain, or a site people in Egypt use every day, or a subdomain of one. */
bool isOfficial(const std::string& host);
}  // namespace horus::links

namespace horus::msg {

struct Signal {
    std::string level;   // "bad" or "warn"
    Text text;
};

struct Result {
    std::string verdict;               // "danger", "suspicious" or "none"
    std::vector<Signal> signals;
    std::vector<std::string> kinds;    // secret, remote, money, mistake, reported, bankmobile, invest, pressure, lurelink
    std::string link;                  // the first link in the message, for the link check
};

/** Reads a message (UTF-8). reportedPhones: numbers other people reported as scams. */
Result check(const std::string& text, const std::vector<std::string>& reportedPhones = {});

/** The same number in any Egyptian spelling (+20, 0020, 0). */
bool samePhone(const std::string& a, const std::string& b);

/** The result as JSON (UTF-8); each signal's text is {"eg","ar","en"}. */
std::string toJson(const Result& r);

}  // namespace horus::msg
