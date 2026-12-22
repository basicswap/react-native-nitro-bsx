/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "network/http_digest.h"

#include "util/random.h"
#include "util/str.h"

#include <mbedtls/platform_util.h>
#include <psa/crypto.h>

#include <algorithm>
#include <cstdio>
#include <map>

namespace bsx {

namespace {

template <typename String> int md5Hex(String &out, const SecureString &data)
{
    unsigned char digest[16];
    size_t hashed = 0;
    if (PSA_SUCCESS != psa_crypto_init() ||
        PSA_SUCCESS != psa_hash_compute(PSA_ALG_MD5, (const unsigned char *)data.data(),
                                        data.size(), digest, sizeof(digest), &hashed)) {
        return 1;
    }
    static const char digits[] = "0123456789abcdef";
    out.clear();
    for (const unsigned char c : digest) {
        out += digits[c >> 4];
        out += digits[c & 0x0f];
    }
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return 0;
}

bool quotable(const std::string &str)
{
    return std::all_of(str.begin(), str.end(), [](unsigned char c) {
        return c >= 0x20 && c != 0x7f && c != '"' && c != '\\';
    });
}

// name=value or name="value", comma separated. Names are lower-cased
int parseParams(std::map<std::string, std::string> &out, const std::string &str)
{
    size_t o = 0;
    while (o < str.size()) {
        o = str.find_first_not_of(" \t,", o);
        if (o == std::string::npos) {
            break;
        }
        const size_t equals = str.find('=', o);
        if (equals == std::string::npos) {
            return 1;
        }
        const std::string name = to_lower(str.substr(o, equals - o));
        o = equals + 1;
        std::string value;
        if (o < str.size() && str[o] == '"') {
            const size_t end = str.find('"', o + 1);
            if (end == std::string::npos) {
                return 1;
            }
            value = str.substr(o + 1, end - o - 1);
            o = end + 1;
        } else {
            const size_t end = std::min(str.find_first_of(", \t", o), str.size());
            value = str.substr(o, end - o);
            o = end;
        }
        out[name] = value;
    }
    return 0;
}

} // namespace

int HttpDigest::setLogin(const std::string &username, const SecureString &password)
{
    if (username.empty() || !quotable(username) || username.find(':') != std::string::npos) {
        return 1;
    }
    m_username = username;
    m_password = password;
    return 0;
}

int HttpDigest::challenge(const std::string &header)
{
    forget();
    if (to_lower(header.substr(0, 7)) != "digest ") {
        return 1;
    }
    std::map<std::string, std::string> params;
    if (0 != parseParams(params, header.substr(7))) {
        return 1;
    }
    const std::string algorithm = to_lower(params["algorithm"]);
    if (!algorithm.empty() && algorithm != "md5" && algorithm != "md5-sess") {
        return 1;
    }
    const std::string offered = "," + to_lower(params["qop"]) + ",";
    std::string qop;
    std::copy_if(offered.begin(), offered.end(), std::back_inserter(qop),
                 [](char c) { return c != ' '; });
    if (qop.find(",auth,") == std::string::npos || params["nonce"].empty() ||
        !quotable(params["nonce"]) || !quotable(params["realm"]) || !quotable(params["opaque"])) {
        return 1;
    }
    m_realm = params["realm"];
    m_nonce = params["nonce"];
    m_opaque = params["opaque"];
    m_session = algorithm == "md5-sess";
    m_count = 0;
    return 0;
}

int HttpDigest::authorization(std::string &line, const std::string &method, const std::string &uri)
{
    line.clear();
    if (!hasLogin() || m_nonce.empty()) {
        return 0;
    }
    unsigned char random[16];
    if (0 != get_strong_random_bytes(random, sizeof(random))) {
        return 1;
    }
    const std::string cnonce = hex_str(random, sizeof(random));
    char count[9];
    snprintf(count, sizeof(count), "%08x", ++m_count);

    const std::string login = m_username + ":" + m_realm + ":";
    SecureString secret(login.begin(), login.end());
    secret += m_password;
    const std::string request = method + ":" + uri;
    SecureString a1;
    std::string a2, response;
    if (0 != md5Hex(a1, secret) || 0 != md5Hex(a2, SecureString(request.begin(), request.end()))) {
        return 1;
    }
    if (m_session) {
        const std::string tail = ":" + m_nonce + ":" + cnonce;
        SecureString session(a1);
        session.append(tail.data(), tail.size());
        if (0 != md5Hex(a1, session)) {
            return 1;
        }
    }
    const std::string tail = ":" + m_nonce + ":" + count + ":" + cnonce + ":auth:" + a2;
    SecureString answered(a1);
    answered.append(tail.data(), tail.size());
    if (0 != md5Hex(response, answered)) {
        return 1;
    }
    line = "Authorization: Digest username=\"" + m_username + "\", realm=\"" + m_realm +
           "\", nonce=\"" + m_nonce + "\", uri=\"" + uri +
           "\", algorithm=" + (m_session ? "MD5-sess" : "MD5") + ", qop=auth, nc=" + count +
           ", cnonce=\"" + cnonce + "\", response=\"" + response + "\"" +
           (m_opaque.empty() ? "" : ", opaque=\"" + m_opaque + "\"") + "\r\n";
    return 0;
}

} // namespace bsx
