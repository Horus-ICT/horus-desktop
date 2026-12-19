// The online link check's network on Windows (WinHTTP, getaddrinfo). See net_win.cpp.
#pragma once
#include "horus/url.h"

namespace horus::win {

struct WinNet : horus::url::Net {
    std::vector<std::string> resolve(const std::string& host) const override;
    Response request(const std::string& method, const std::string& url, const std::string& accept, size_t maxBytes, bool follow = false) const override;
};

}  // namespace horus::win
