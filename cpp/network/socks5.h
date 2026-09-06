/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstdint>
#include <functional>
#include <string>

namespace bsx {

class Transport;

// Bytes moved, or <= 0 to fail the handshake. A recv may return short.
using Socks5Send = std::function<int(const unsigned char *data, size_t len)>;
using Socks5Recv = std::function<int(unsigned char *out, size_t len, int timeout_millis)>;

// Never resolves the host: an .onion has no address, and a lookup leaks it.
bool socks5Connect(const Socks5Send &send_fn, const Socks5Recv &recv_fn, const std::string &host,
                   uint16_t port, int greeting_millis, int connect_millis, std::string &str_error);

bool socks5Connect(Transport &transport, const std::string &host, uint16_t port,
                   int greeting_millis, int connect_millis, std::string &str_error);

} // namespace bsx
