// Link check: a port of the Android app's UrlCheck (horus-mobile UrlCheck.kt).
// Offline it judges the address itself against the phone's lists (brands, look-alike spellings, free hosting, short
// links...) and the signed threat pack (phishing, malware links, command servers, user reports); it opens nothing and
// sends nothing. Online, only when the person turns it on, it also follows redirects with header-only requests, asks
// rdap.org the domain's age and reads the page as text (no scripts, no cookies, at most 300 KB). It never connects to
// this PC, the local network or another private address (the local-target guard).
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

/** The network, for the online check: the Windows build uses WinHTTP and getaddrinfo, tests use a stand-in. */
struct Net {
    struct Response {
        bool ok = false;           // a response arrived
        int code = 0;
        bool hasLocation = false;
        std::string location, contentType, body;
    };
    virtual ~Net() = default;
    /** The host's addresses as text ("192.168.1.1", "::1"); empty when the name does not resolve now. */
    virtual std::vector<std::string> resolve(const std::string& host) const = 0;
    /**
     * One request, no cookies; HEAD reads no body, GET at most [maxBytes]. Redirects are not followed unless [follow]
     * (only the RDAP lookup: rdap.org sends the question on to the registry's own server, as the phone's default GET does).
     */
    virtual Response request(const std::string& method, const std::string& url, const std::string& accept, size_t maxBytes, bool follow = false) const = 0;
};

/** "local", "public" or "unresolved", as the phone's targetKind: a name that does not resolve now is never public. */
std::string targetKind(const std::string& host, const Net& net);
/** True for loopback, private, link-local, any-local, multicast, carrier-NAT (100.64/10), 0/8 and fc00::/7 addresses. */
bool privateAddress(const std::string& ip);
/** Days since the RDAP "registration" event, or -1. */
int ageFromRdap(const std::string& json);

/** What a page asks for, and the brand it names (the phone's readPage). */
struct PageAsk {
    bool password = false, card = false, code = false;
    std::string brand;
    std::vector<std::string> brandOk;
};
PageAsk readPage(const std::string& html);

struct Result {
    bool ok = false;
    std::string error;            // "badurl" when there is no usable http(s) address
    std::string url;              // the address as checked (scheme, ASCII host, port, path)
    std::string finalUrl;         // where the redirects ended (online), else the address
    std::vector<std::string> chain;
    std::string reach = "skipped";  // "skipped" (offline), "ok", "local" (not connected: a private address), "unreachable"
    int ageDays = -1;             // the domain's age from RDAP (online), -1 unknown
    bool pageRead = false;
    std::string domain;           // the registrable domain (nbe-eg.top, x.pages.dev)
    std::string verdict;          // "danger", "suspicious", "trusted" (official, or well known) or "unknown"
    std::vector<Signal> signals;  // bad first, then warn, then note
};

/** Judges a link (or a text with a link in it); with no [net] it connects to nothing. */
Result check(const std::string& input, const intel::Pack& pack, const Net* net = nullptr);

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
