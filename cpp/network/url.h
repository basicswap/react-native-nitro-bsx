/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstdint>
#include <string>

namespace bsx {

struct Url {
    std::string protocol;
    // An ipv6 literal arrives here without its brackets, which is the form
    // getaddrinfo takes.
    std::string host;
    uint16_t port{0};
    std::string path{"/"};
};

// Returns 0 on success, filling str_error otherwise. The port is required:
// the electrum protocols have no port a server can be assumed to be on.
int parseUrl(const std::string &url, Url &out, std::string &str_error);

// For a log: without the user:password@ it may start with, whether or not it parses
std::string urlWithoutLogin(const std::string &url);

} // namespace bsx
