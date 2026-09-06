/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "network/pem.h"

#include <mbedtls/x509_crt.h>

#include <psa/crypto.h>

#include <cctype>
#include <cstring>

namespace bsx {

static const char *PEM_BEGIN = "-----BEGIN CERTIFICATE-----";
static const char *PEM_END = "-----END CERTIFICATE-----";
static const size_t PEM_LINE = 64;

int normalisePem(const std::string &input, std::string &out, std::string &str_error)
{
    out.clear();

    size_t pos = 0;
    while (true) {
        const size_t begin = input.find(PEM_BEGIN, pos);
        if (begin == std::string::npos) {
            break;
        }
        const size_t body_at = begin + strlen(PEM_BEGIN);
        const size_t end = input.find(PEM_END, body_at);
        if (end == std::string::npos) {
            str_error = "A certificate has no end marker";
            return 1;
        }

        std::string body;
        for (size_t i = body_at; i < end; ++i) {
            const unsigned char c = static_cast<unsigned char>(input[i]);
            if (!std::isspace(c)) {
                body += input[i];
            }
        }
        if (body.empty()) {
            str_error = "A certificate is empty";
            return 1;
        }

        out += PEM_BEGIN;
        out += "\n";
        for (size_t i = 0; i < body.size(); i += PEM_LINE) {
            out += body.substr(i, PEM_LINE);
            out += "\n";
        }
        out += PEM_END;
        out += "\n";

        pos = end + strlen(PEM_END);
    }

    if (out.empty()) {
        str_error = "No certificate found";
        return 1;
    }

    // Rebuilt, so it is well formed; whether it is a certificate at all is a
    // separate question, and the answer belongs here rather than at the next
    // connection.
    mbedtls_x509_crt chain;
    mbedtls_x509_crt_init(&chain);
    // Reachable with no tls connection ever made, and parsing a certificate is
    // one of the things psa has to be running for.
    psa_crypto_init();
    const int rv = mbedtls_x509_crt_parse(
        &chain, reinterpret_cast<const unsigned char *>(out.c_str()), out.size() + 1);
    mbedtls_x509_crt_free(&chain);
    if (0 != rv) {
        str_error = "Not a valid certificate";
        return 1;
    }
    return 0;
}

} // namespace bsx
