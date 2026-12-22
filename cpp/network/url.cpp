/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "network/url.h"

#include "util/str.h"

namespace bsx {

static int parsePort(const std::string &str, uint16_t &out, std::string &str_error)
{
    if (str.empty() || str.size() > 5) {
        str_error = "invalid port";
        return 1;
    }
    uint32_t port = 0;
    for (const char c : str) {
        if (c < '0' || c > '9') {
            str_error = "invalid port";
            return 1;
        }
        port = (port * 10) + static_cast<uint32_t>(c - '0');
    }
    if (port < 1 || port > 65535) {
        str_error = "port out of range";
        return 1;
    }
    out = static_cast<uint16_t>(port);
    return 0;
}

int parseUrl(const std::string &url, Url &out, std::string &str_error)
{
    out = Url();

    const size_t protocol_end = url.find("://");
    if (protocol_end == std::string::npos || 0 == protocol_end) {
        str_error = "no protocol";
        return 1;
    }
    out.protocol = to_lower(url.substr(0, protocol_end));

    const size_t authority_start = protocol_end + 3;
    size_t authority_end = url.find('/', authority_start);
    if (authority_end == std::string::npos) {
        authority_end = url.size();
    } else {
        out.path = url.substr(authority_end);
    }
    const std::string authority = url.substr(authority_start, authority_end - authority_start);

    size_t port_sep;
    if (!authority.empty() && authority[0] == '[') {
        const size_t host_end = authority.find(']');
        if (host_end == std::string::npos) {
            str_error = "unterminated ipv6 address";
            return 1;
        }
        out.host = authority.substr(1, host_end - 1);
        port_sep = host_end + 1;
        if (port_sep >= authority.size() || authority[port_sep] != ':') {
            str_error = "no port";
            return 1;
        }
    } else {
        port_sep = authority.find(':');
        if (port_sep == std::string::npos) {
            str_error = "no port";
            return 1;
        }
        // An unbracketed ipv6 address cannot be told from a host and a port, so
        // it is refused rather than parsed into whichever the first colon makes it.
        if (authority.find(':', port_sep + 1) != std::string::npos) {
            str_error = "an ipv6 address must be bracketed";
            return 1;
        }
        out.host = authority.substr(0, port_sep);
    }

    if (out.host.empty()) {
        str_error = "no host";
        return 1;
    }
    return parsePort(authority.substr(port_sep + 1), out.port, str_error);
}

std::string urlWithoutLogin(const std::string &url)
{
    const size_t protocol_end = url.find("://");
    const size_t start = protocol_end == std::string::npos ? 0 : protocol_end + 3;
    // The last one: a password can hold an @ or a / of its own
    const size_t at = url.rfind('@');
    if (at == std::string::npos || at < start) {
        return url;
    }
    return url.substr(0, start) + url.substr(at + 1);
}

} // namespace bsx
