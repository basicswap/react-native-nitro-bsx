/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "encrypted_seed.h"
#include "crypto/common.h"
#include "crypto/scrypt.h"
#include "crypto/util.h"
#include "util/log.h"
#include "util/random.h"

#include <cstring>

namespace bsx {
namespace encrypted_seed {

static const size_t KEY_LEN = AEADChaCha20Poly1305::KEYLEN;

static AEADChaCha20Poly1305::Nonce96 read_nonce(const unsigned char *nonce)
{
    return {ReadLE32(nonce), ReadLE64(nonce + 4)};
}

static int derive_key(unsigned char key[KEY_LEN], const SecureString &password,
                      const unsigned char *salt, uint32_t iterations)
{
    if (iterations < 1 || iterations > MAX_ITERATIONS) {
        LOGE("encrypted_seed: iteration count out of range.");
        return 1;
    }
    PBKDF2_SHA256((const uint8_t *)password.data(), password.size(), salt, SALT_LEN, iterations,
                  key, KEY_LEN);
    return 0;
}

int encrypt(std::vector<unsigned char> &out, const unsigned char *seed, size_t seed_len,
            const SecureString &password, uint32_t iterations)
{
    if (!seed || seed_len < 1) {
        LOGE("encrypted_seed: nothing to encrypt.");
        return 1;
    }

    out.resize(HEADER_LEN + seed_len + AEADChaCha20Poly1305::EXPANSION);
    if (0 != get_strong_random_bytes(out.data(), SALT_LEN + NONCE_LEN)) {
        out.clear();
        return 1;
    }
    WriteLE32(out.data() + SALT_LEN + NONCE_LEN, iterations);

    unsigned char key[KEY_LEN];
    MemoryCleanser cleanse_key(key, sizeof(key));
    if (0 != derive_key(key, password, out.data(), iterations)) {
        out.clear();
        return 1;
    }

    AEADChaCha20Poly1305 aead(key);
    aead.Encrypt(seed, seed_len, out.data(), HEADER_LEN, read_nonce(out.data() + SALT_LEN),
                 out.data() + HEADER_LEN);
    return 0;
}

int decrypt(secure_bytes &out, const std::vector<unsigned char> &envelope,
            const SecureString &password)
{
    if (envelope.size() <= OVERHEAD) {
        LOGE("encrypted_seed: envelope too short.");
        return 1;
    }

    const uint32_t iterations = ReadLE32(envelope.data() + SALT_LEN + NONCE_LEN);
    unsigned char key[KEY_LEN];
    MemoryCleanser cleanse_key(key, sizeof(key));
    if (0 != derive_key(key, password, envelope.data(), iterations)) {
        return 1;
    }

    out.resize(envelope.size() - OVERHEAD);
    AEADChaCha20Poly1305 aead(key);
    if (!aead.Decrypt(envelope.data() + HEADER_LEN, envelope.size() - HEADER_LEN, envelope.data(),
                      HEADER_LEN, read_nonce(envelope.data() + SALT_LEN), out.data())) {
        out.clear();
        LOGE("encrypted_seed: authentication failed.");
        return 2;
    }
    return 0;
}

uint32_t iterations(const std::vector<unsigned char> &envelope)
{
    return envelope.size() <= OVERHEAD ? 0 : ReadLE32(envelope.data() + SALT_LEN + NONCE_LEN);
}

} // namespace encrypted_seed
} // namespace bsx
