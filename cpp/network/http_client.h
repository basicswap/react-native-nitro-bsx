/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "network/transport.h"

#include <cstddef>
#include <functional>
#include <map>
#include <string>

namespace bsx {

struct HttpResponse {
    int status{0};
    // Names are lower-cased
    std::map<std::string, std::string> headers;
    std::string body;
    bool keep_alive{false};
};

// The reply must arrive within timeout_millis, its body sized or chunked. cancelled is
// polled while waiting, so a stopping caller is not held to the timeout. extra_headers are
// whole lines, each ending in \r\n.
int httpRequest(HttpResponse &response, Transport &transport, const std::string &method,
                const std::string &host, const std::string &path, const std::string &body,
                int timeout_millis, size_t max_body, std::string &str_error,
                const std::function<bool()> &cancelled = nullptr,
                const std::string &extra_headers = "");

} // namespace bsx
