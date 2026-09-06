// Copyright (c) 2023 The Bitcoin Core developers
// Copyright (c) 2026 The Basicswap developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chacha20poly1305.h"
#include "chacha20.h"
#include "common.h"
#include "poly1305.h"
#include "util.h"

#include <cstddef>

AEADChaCha20Poly1305::AEADChaCha20Poly1305(const unsigned char key[KEYLEN]) noexcept : m_chacha20(key)
{
}

void AEADChaCha20Poly1305::SetKey(const unsigned char key[KEYLEN]) noexcept
{
    m_chacha20.SetKey(key);
}

namespace {

/** Compute poly1305 tag. chacha20 must be set to the right nonce, block 0. Will be at block 1 after. */
void ComputeTag(ChaCha20& chacha20, const unsigned char *aad, size_t aad_len,
                const unsigned char *cipher, size_t cipher_len, unsigned char *tag) noexcept
{
    static const unsigned char PADDING[16] = {0};

    // A full block, so the poly1305 key comes out of chacha20 without engaging its buffering.
    unsigned char first_block[ChaCha20Aligned::BLOCKLEN];
    chacha20.Keystream(first_block, sizeof(first_block));

    Poly1305 poly1305(first_block);

    poly1305.Update(aad, aad_len).Update(PADDING, (16 - (aad_len % 16)) % 16);
    poly1305.Update(cipher, cipher_len).Update(PADDING, (16 - (cipher_len % 16)) % 16);

    unsigned char length_desc[Poly1305::TAGLEN];
    WriteLE64(length_desc, aad_len);
    WriteLE64(length_desc + 8, cipher_len);
    poly1305.Update(length_desc, sizeof(length_desc));

    poly1305.Finalize(tag);
    bsx::memory_cleanse(first_block, sizeof(first_block));
}

} // namespace

void AEADChaCha20Poly1305::Encrypt(const unsigned char *plain, size_t plain_len,
                                   const unsigned char *aad, size_t aad_len,
                                   Nonce96 nonce, unsigned char *cipher) noexcept
{
    // Encrypt using ChaCha20 (starting at block 1).
    m_chacha20.Seek(nonce, 1);
    m_chacha20.Crypt(plain, plain_len, cipher);

    // Seek to block 0, and compute tag using key drawn from there.
    m_chacha20.Seek(nonce, 0);
    ComputeTag(m_chacha20, aad, aad_len, cipher, plain_len, cipher + plain_len);
}

bool AEADChaCha20Poly1305::Decrypt(const unsigned char *cipher, size_t cipher_len,
                                   const unsigned char *aad, size_t aad_len,
                                   Nonce96 nonce, unsigned char *plain) noexcept
{
    if (cipher_len < EXPANSION) {
        return false;
    }
    const size_t plain_len = cipher_len - EXPANSION;

    // Verify tag (using key drawn from block 0).
    m_chacha20.Seek(nonce, 0);
    unsigned char expected_tag[EXPANSION];
    ComputeTag(m_chacha20, aad, aad_len, cipher, plain_len, expected_tag);
    if (bsx::memcmp_nta(expected_tag, cipher + plain_len, EXPANSION)) {
        return false;
    }

    // ComputeTag consumed exactly block 0, so the cipher is already positioned at block 1.
    m_chacha20.Crypt(cipher, plain_len, plain);
    return true;
}

void AEADChaCha20Poly1305::Keystream(Nonce96 nonce, unsigned char *out, size_t len) noexcept
{
    // Skip the first output block, as it's used for generating the poly1305 key.
    m_chacha20.Seek(nonce, 1);
    m_chacha20.Keystream(out, len);
}
