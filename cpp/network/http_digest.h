/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "support/allocators/secure.h"

#include <cstdint>
#include <string>

namespace bsx {

// Http digest access authentication with qop auth, as monerod's --rpc-login asks for it. monerod
// keeps a nonce per connection, and wants its counter to go up by one with each request.
class HttpDigest {
  public:
    // 1 for a name that can't go in the header
    int setLogin(const std::string &username, const SecureString &password);
    bool hasLogin() const { return !m_username.empty(); }
    // From the www-authenticate header of a 401. 1 when it isn't a challenge this can answer
    int challenge(const std::string &header);
    void forget() { m_nonce.clear(); }
    // The next request's whole Authorization line, empty without a challenge
    int authorization(std::string &line, const std::string &method, const std::string &uri);

  private:
    std::string m_username;
    SecureString m_password;
    std::string m_realm;
    std::string m_nonce;
    std::string m_opaque;
    bool m_session{false};
    uint32_t m_count{0};
};

} // namespace bsx
