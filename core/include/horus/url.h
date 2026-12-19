// Link check: a port of the Android app's UrlCheck (horus-mobile UrlCheck.kt), the part that needs no network.
// It judges the address itself against the phone's lists (brands, look-alike spellings, free hosting, short links...)
// and the signed threat pack (phishing, malware links, command servers, user reports). It opens nothing and sends
// nothing. Following redirects, the domain's age and reading the page come later, behind the person's consent.
#pragma once
#include "horus/core.h"
#include "horus/intel.h"

#include <string>
#include <vector>

namespace horus::url {

struct Signal {
    std::string level;   // "bad", "warn" or "note"
    Text text;
};

struct Result {
    bool ok = false;
    std::string error;            // "badurl" when there is no usable http(s) address
    std::string url;              // the address as checked (scheme, ASCII host, port, path)
    std::string domain;           // the registrable domain (nbe-eg.top, x.pages.dev)
    std::string verdict;          // "danger", "suspicious", "trusted" (official, or well known) or "unknown"
    std::vector<Signal> signals;  // bad first, then warn, then note
};

/** Judges a link (or a text with a link in it) without connecting to anything. */
Result check(const std::string& input, const intel::Pack& pack);

/** A host spelled like an Egyptian bank or wallet site that is not one of its official domains, or an empty brand. */
struct LookAlike {
    std::string host, brand, official;
};
LookAlike lookAlike(const std::string& host);

/** Punycode host names (RFC 3492 / IDNA), as Java's IDN does it for the phone: xn-- labels to Unicode and back. */
std::string toAscii(const std::string& host);
std::string toUnicode(const std::string& host);

/** The result as JSON (UTF-8); each signal's text is {"eg","ar","en"}. */
std::string toJson(const Result& r);

}  // namespace horus::url
