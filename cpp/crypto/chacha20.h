// Copyright (c) 2017-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_CHACHA20_H
#define BITCOIN_CRYPTO_CHACHA20_H

#include <cstddef>
#include <stdint.h>
#include <utility>

// The 128-bit input is here implemented as a 96-bit nonce and a 32-bit block
// counter, as in RFC8439 Section 2.3. When the 32-bit block counter overflows
// the first 32-bit part of the nonce is automatically incremented, making it
// conceptually compatible with variants that use a 64/64 split instead.

/** ChaCha20 cipher that only operates on multiples of 64 bytes. */
class ChaCha20Aligned
{
private:
    uint32_t input[12];

public:
    static constexpr unsigned KEYLEN{32};
    static constexpr unsigned BLOCKLEN{64};

    /** For safety, disallow initialization without key. */
    ChaCha20Aligned() noexcept = delete;
    explicit ChaCha20Aligned(const unsigned char key[KEYLEN]) noexcept;
    ~ChaCha20Aligned();

    /** Set 32-byte key, and seek to nonce 0 and block position 0. */
    void SetKey(const unsigned char key[KEYLEN]) noexcept;

    /** First field is the LE32-encoded first 4 bytes of the 96-bit nonce, second
     * the LE64-encoded last 8. RFC8439 Example 2.8.2 calls the first the
     * '32-bit fixed-common part'. */
    using Nonce96 = std::pair<uint32_t, uint64_t>;

    /** Seek to byte BLOCKLEN*block_counter. After 256 GiB the block counter
     * overflows and nonce.first is incremented. */
    void Seek(Nonce96 nonce, uint32_t block_counter) noexcept;

    /** len must be a multiple of BLOCKLEN. */
    void Keystream(unsigned char *out, size_t len) noexcept;

    /** len must be a multiple of BLOCKLEN. */
    void Crypt(const unsigned char *in, size_t len, unsigned char *out) noexcept;
};

/** Unrestricted ChaCha20 cipher. */
class ChaCha20
{
private:
    ChaCha20Aligned m_aligned;
    unsigned char m_buffer[ChaCha20Aligned::BLOCKLEN];
    unsigned m_bufleft{0};

public:
    static constexpr unsigned KEYLEN = ChaCha20Aligned::KEYLEN;

    /** For safety, disallow initialization without key. */
    ChaCha20() noexcept = delete;
    explicit ChaCha20(const unsigned char key[KEYLEN]) noexcept : m_aligned(key) {}
    ~ChaCha20();

    /** Set 32-byte key, and seek to nonce 0 and block position 0. */
    void SetKey(const unsigned char key[KEYLEN]) noexcept;

    using Nonce96 = ChaCha20Aligned::Nonce96;

    void Seek(Nonce96 nonce, uint32_t block_counter) noexcept
    {
        m_aligned.Seek(nonce, block_counter);
        m_bufleft = 0;
    }

    void Crypt(const unsigned char *in, size_t len, unsigned char *out) noexcept;
    void Keystream(unsigned char *out, size_t len) noexcept;
};

#endif // BITCOIN_CRYPTO_CHACHA20_H
