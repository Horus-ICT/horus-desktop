// QR check: reads a QR code from a picture the person chose, on the PC, and says what is inside before anything is
// opened (horus-mobile QrCheck.kt). A web link goes to the link check, words to the message check; Wi-Fi, phone, SMS,
// e-mail and other app links are shown, never opened. Decoding uses quirc (ISC, third_party/quirc).
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace horus::qr {

/** Reads a QR code from 8-bit grey pixels (row by row); tries the picture as it is, then inverted. Empty if none. */
std::string decode(const std::vector<uint8_t>& grey, int width, int height);

enum class Kind { Link, Wifi, Phone, Sms, Email, App, Text };

struct Payload {
    Kind kind = Kind::Text;
    std::string text;       // what the code holds (trimmed, at most 4000 characters)
    std::string link;       // Link only: the web address to check
    std::string wifiName;   // Wifi only
    bool wifiOpen = false;  // Wifi without a password
    std::string scheme;     // App only (intent, market, upi, javascript...)
};

/** Sorts what a code holds. Only http(s) and plain web addresses count as links; any other scheme is never opened. */
Payload classify(const std::string& raw);

const char* kindName(Kind k);   // "link", "wifi", "phone", "sms", "email", "app", "text"

}  // namespace horus::qr
