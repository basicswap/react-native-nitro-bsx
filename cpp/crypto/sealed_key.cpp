/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "crypto/sealed_key.h"

#include "crypto/common.h"
#include "crypto/util.h"
#include "util/log.h"
#include "util/random.h"

#include <cstring>

namespace bsx {
namespace sealed_key {

static AEADChaCha20Poly1305::Nonce96 nonce_from_bytes(const unsigned char *nonce)
{
    return {ReadLE32(nonce), ReadLE64(nonce + 4)};
}

int seal(std::vector<unsigned char> &out, const unsigned char *wrap_key, const unsigned char *plain,
         size_t plain_len, const unsigned char *aad, size_t aad_len)
{
    if (!wrap_key || !plain || plain_len == 0) {
        return 1;
    }

    out.resize(NONCE_LEN + plain_len + AEADChaCha20Poly1305::EXPANSION);
    if (0 != get_strong_random_bytes(out.data(), NONCE_LEN)) {
        out.clear();
        return 1;
    }

    AEADChaCha20Poly1305 aead(wrap_key);
    aead.Encrypt(plain, plain_len, aad, aad_len, nonce_from_bytes(out.data()),
                 out.data() + NONCE_LEN);
    return 0;
}

int unseal(secure_bytes &out, const unsigned char *wrap_key,
           const std::vector<unsigned char> &sealed, const unsigned char *aad, size_t aad_len)
{
    if (!wrap_key || sealed.size() <= OVERHEAD) {
        return 1;
    }

    const size_t cipher_len = sealed.size() - NONCE_LEN;
    out.resize(cipher_len - AEADChaCha20Poly1305::EXPANSION);

    AEADChaCha20Poly1305 aead(wrap_key);
    if (!aead.Decrypt(sealed.data() + NONCE_LEN, cipher_len, aad, aad_len,
                      nonce_from_bytes(sealed.data()), out.data())) {
        out.clear();
        LOGE("sealed_key: authentication failed.");
        return 2;
    }
    return 0;
}

} // namespace sealed_key
} // namespace bsx
