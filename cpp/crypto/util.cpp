/*Copyright (c) 2025 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "util.h"
#include "crypto/ripemd160.h"
#include "support/cleanse.h"
#include <secp256k1_hash.h>

namespace bsx {

int sha256(unsigned char *out, const unsigned char *data, size_t data_len)
{
    secp256k1_sha256 sha;
    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write_(&sha, data, data_len);
    secp256k1_sha256_finalize_(&sha, out);

    return 0;
}

int double_sha256(unsigned char *out, const unsigned char *data, size_t data_len)
{
    secp256k1_sha256 sha;
    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write_(&sha, data, data_len);
    secp256k1_sha256_finalize_(&sha, out);

    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write_(&sha, out, 32);
    secp256k1_sha256_finalize_(&sha, out);
    return 0;
}

int ripemd160(unsigned char *out, const unsigned char *data, size_t data_len)
{
    CRIPEMD160 hasher;
    hasher.Write(data, data_len);
    hasher.Finalize(out);
    return 0;
}

int get_pubkeyid(unsigned char *out, const unsigned char *pubkey_data)
{
    unsigned char b[32];
    sha256(b, pubkey_data, 33);
    ripemd160(out, b, 32);
    return 0;
}

int memcmp_nta(const void *cs, const void *ct, size_t count)
{
    const unsigned char *su1, *su2;
    int rv{0};
    for (su1 = (unsigned char *)cs, su2 = (unsigned char *)ct; 0 < count; ++su1, ++su2, count--) {
        rv |= (*su1 ^ *su2);
    }
    return rv;
}

void memory_cleanse(void *ptr, size_t len)
{
    if (!ptr || len == 0) {
        return;
    }
    ::memory_cleanse(ptr, len);
}

void memcpy_reverse(void *d, const void *s, size_t count)
{
    unsigned char *ud = (unsigned char *)d;
    const unsigned char *us = (const unsigned char *)s + count;
    for (size_t i = 0; i < count; ++i) {
        *ud++ = *--us;
    }
}
} // namespace bsx
