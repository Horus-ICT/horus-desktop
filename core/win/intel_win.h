// Horus intel on Windows: download, RSA-SHA256 verification, verified cache. Copyright (c) 2026 Horus ICT. All rights reserved.
#pragma once
#include "horus/intel.h"

#include <string>

namespace horus::win::intel {

/** RSA PKCS#1 v1.5 with SHA-256 against one public key (base64 modulus and exponent). False on any error. */
bool verify(const std::string& modulusB64, const std::string& exponentB64, const std::string& data, const std::string& signature);

/** HTTPS GET with manual redirects: at most 5, each HTTPS and to an allowed GitHub host; at most [max] bytes. Throws on failure. */
std::string download(const std::string& url, size_t max);

/** %LOCALAPPDATA%\HorusShield\intel */
std::wstring cacheDir();

/** The cached pack, verified again on every load (any program running as the user could have changed the file). */
horus::intel::Pack loadCached(std::string* why = nullptr);

/** Downloads the pack and its signature, keeps it only if the signature matches and it is not older than the cache. */
horus::intel::Pack update(std::string* why = nullptr);

}  // namespace horus::win::intel
