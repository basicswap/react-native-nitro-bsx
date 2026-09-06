/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "network/socks5.h"

#include "network/transport.h"
#include "util/log.h"

#include <vector>

namespace bsx {

namespace {

const unsigned char SOCKS5_VERSION = 0x05;
const unsigned char METHOD_NO_AUTH = 0x00;
const unsigned char METHOD_NONE_ACCEPTABLE = 0xFF;
const unsigned char CMD_CONNECT = 0x01;
const unsigned char ATYP_IPV4 = 0x01;
const unsigned char ATYP_DOMAINNAME = 0x03;
const unsigned char ATYP_IPV6 = 0x04;
const size_t MAX_HOST_LEN = 255;

const char *replyText(unsigned char reply)
{
    switch (reply) {
        case 0x00:
            return "succeeded";
        case 0x01:
            return "general server failure";
        case 0x02:
            return "connection not allowed";
        case 0x03:
            return "network unreachable";
        case 0x04:
            return "host unreachable";
        case 0x05:
            return "connection refused";
        case 0x06:
            return "ttl expired";
        case 0x07:
            return "command not supported";
        case 0x08:
            return "address type not supported";
    }
    return "unknown reply";
}

bool sendAll(const Socks5Send &send_fn, const std::vector<unsigned char> &data)
{
    size_t sent = 0;
    while (sent < data.size()) {
        const int rv = send_fn(data.data() + sent, data.size() - sent);
        if (rv <= 0) {
            return false;
        }
        sent += (size_t)rv;
    }
    return true;
}

// A short read is ordinary, and a timeout mid-handshake is a failed connection.
bool recvExact(const Socks5Recv &recv_fn, unsigned char *out, size_t len, int timeout_millis)
{
    size_t have = 0;
    while (have < len) {
        const int rv = recv_fn(out + have, len - have, timeout_millis);
        if (rv <= 0) {
            return false;
        }
        have += (size_t)rv;
    }
    return true;
}

} // namespace

bool socks5Connect(const Socks5Send &send_fn, const Socks5Recv &recv_fn, const std::string &host,
                   uint16_t port, int greeting_millis, int connect_millis, std::string &str_error)
{
    str_error.clear();
    if (host.empty() || host.size() > MAX_HOST_LEN) {
        str_error = "Invalid host length";
        return false;
    }

    const std::vector<unsigned char> greeting{SOCKS5_VERSION, 0x01, METHOD_NO_AUTH};
    if (!sendAll(send_fn, greeting)) {
        str_error = "Failed to send greeting";
        return false;
    }

    unsigned char method[2];
    if (!recvExact(recv_fn, method, sizeof(method), greeting_millis)) {
        str_error = "No method reply";
        return false;
    }
    if (SOCKS5_VERSION != method[0]) {
        str_error = "Not a socks5 proxy";
        return false;
    }
    if (METHOD_NO_AUTH != method[1]) {
        str_error = METHOD_NONE_ACCEPTABLE == method[1] ? "Proxy accepted no method"
                                                        : "Proxy wants authentication";
        return false;
    }

    std::vector<unsigned char> request{SOCKS5_VERSION, CMD_CONNECT, 0x00, ATYP_DOMAINNAME,
                                       static_cast<unsigned char>(host.size())};
    request.insert(request.end(), host.begin(), host.end());
    request.push_back(static_cast<unsigned char>(port >> 8));
    request.push_back(static_cast<unsigned char>(port & 0xFF));
    if (!sendAll(send_fn, request)) {
        str_error = "Failed to send connect";
        return false;
    }

    unsigned char reply[4];
    if (!recvExact(recv_fn, reply, sizeof(reply), connect_millis)) {
        str_error = "No connect reply";
        return false;
    }
    if (SOCKS5_VERSION != reply[0]) {
        str_error = "Bad reply version";
        return false;
    }
    if (0x00 != reply[1]) {
        str_error = replyText(reply[1]);
        return false;
    }

    // Unused, but it precedes the tunnelled bytes and must leave the stream.
    size_t bound_len = 0;
    switch (reply[3]) {
        case ATYP_IPV4:
            bound_len = 4;
            break;
        case ATYP_IPV6:
            bound_len = 16;
            break;
        case ATYP_DOMAINNAME: {
            unsigned char name_len = 0;
            if (!recvExact(recv_fn, &name_len, 1, greeting_millis)) {
                str_error = "Truncated bound address";
                return false;
            }
            bound_len = name_len;
            break;
        }
        default:
            str_error = "Bad reply address type";
            return false;
    }

    std::vector<unsigned char> bound(bound_len + 2);
    if (!recvExact(recv_fn, bound.data(), bound.size(), greeting_millis)) {
        str_error = "Truncated bound address";
        return false;
    }
    return true;
}

bool socks5Connect(Transport &transport, const std::string &host, uint16_t port,
                   int greeting_millis, int connect_millis, std::string &str_error)
{
    const Socks5Send send_fn = [&transport](const unsigned char *data, size_t len) -> int {
        return SendResult::OK == transport.send(data, len) ? (int)len : -1;
    };
    const Socks5Recv recv_fn = [&transport](unsigned char *out, size_t len, int millis) -> int {
        size_t want = len;
        if (RecvResult::OK != transport.tryRecv(out, &want, millis)) {
            return -1;
        }
        return (int)want;
    };
    return socks5Connect(send_fn, recv_fn, host, port, greeting_millis, connect_millis, str_error);
}

} // namespace bsx
