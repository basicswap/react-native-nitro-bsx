// Copyright (c) 2019-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_POLY1305_H
#define BITCOIN_CRYPTO_POLY1305_H

#include <cstddef>
#include <stdint.h>

#define POLY1305_BLOCK_SIZE 16

namespace poly1305_donna {

// Based on the public domain implementation by Andrew Moon
// poly1305-donna-32.h from https://github.com/floodyberry/poly1305-donna

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    size_t leftover;
    unsigned char buffer[POLY1305_BLOCK_SIZE];
    unsigned char final;
} poly1305_context;

void poly1305_init(poly1305_context *st, const unsigned char key[32]) noexcept;
void poly1305_update(poly1305_context *st, const unsigned char *m, size_t bytes) noexcept;
void poly1305_finish(poly1305_context *st, unsigned char mac[16]) noexcept;

}  // namespace poly1305_donna

class Poly1305
{
    poly1305_donna::poly1305_context m_ctx;

public:
    static constexpr unsigned TAGLEN{16};
    static constexpr unsigned KEYLEN{32};

    explicit Poly1305(const unsigned char key[KEYLEN]) noexcept
    {
        poly1305_donna::poly1305_init(&m_ctx, key);
    }

    Poly1305& Update(const unsigned char *msg, size_t len) noexcept
    {
        poly1305_donna::poly1305_update(&m_ctx, msg, len);
        return *this;
    }

    /** out must have room for TAGLEN bytes. */
    void Finalize(unsigned char *out) noexcept
    {
        poly1305_donna::poly1305_finish(&m_ctx, out);
    }
};

#endif // BITCOIN_CRYPTO_POLY1305_H
