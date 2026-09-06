// Copyright (c) 2023 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_CHACHA20POLY1305_H
#define BITCOIN_CRYPTO_CHACHA20POLY1305_H

#include "chacha20.h"
#include "poly1305.h"

#include <cstddef>
#include <stdint.h>

/** The AEAD_CHACHA20_POLY1305 authenticated encryption algorithm from RFC8439 section 2.8. */
class AEADChaCha20Poly1305
{
    ChaCha20 m_chacha20;

public:
    static constexpr unsigned KEYLEN = 32;

    /** Ciphertext is this many bytes longer than its plaintext. */
    static constexpr unsigned EXPANSION = Poly1305::TAGLEN;

    explicit AEADChaCha20Poly1305(const unsigned char key[KEYLEN]) noexcept;
    void SetKey(const unsigned char key[KEYLEN]) noexcept;

    using Nonce96 = ChaCha20::Nonce96;

    /** cipher must have room for plain_len + EXPANSION bytes. A nonce must never
     * be reused with the same key. */
    void Encrypt(const unsigned char *plain, size_t plain_len,
                 const unsigned char *aad, size_t aad_len,
                 Nonce96 nonce, unsigned char *cipher) noexcept;

    /** plain must have room for cipher_len - EXPANSION bytes. Returns false, and
     * leaves plain untouched, if the tag does not verify. */
    bool Decrypt(const unsigned char *cipher, size_t cipher_len,
                 const unsigned char *aad, size_t aad_len,
                 Nonce96 nonce, unsigned char *plain) noexcept;

    /** Equivalent to Encrypt() of len zero bytes, dropping the trailing tag. */
    void Keystream(Nonce96 nonce, unsigned char *out, size_t len) noexcept;
};

#endif // BITCOIN_CRYPTO_CHACHA20POLY1305_H
