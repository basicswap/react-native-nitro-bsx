#ifndef SECP256K1_INC_HASH_H
#define SECP256K1_INC_HASH_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

#include "visibility.h"
typedef struct {
    uint32_t s[8];
    unsigned char buf[64];
    uint64_t bytes;
} secp256k1_sha256;

typedef void (*secp256k1_sha256_compression_function)(
    uint32_t *state,
    const unsigned char *blocks64,
    size_t n_blocks
);

typedef struct {
    secp256k1_sha256_compression_function fn_sha256_compression;
} secp256k1_hash_ctx;

SECP256K1_API void secp256k1_hash_ctx_init(secp256k1_hash_ctx *hash_ctx);

SECP256K1_API void secp256k1_sha256_initialize(secp256k1_sha256 *hash);
SECP256K1_API void secp256k1_sha256_write_(secp256k1_sha256 *hash, const unsigned char *data, size_t size);
SECP256K1_API void secp256k1_sha256_finalize_(secp256k1_sha256 *hash, unsigned char *out32);

typedef struct {
    secp256k1_sha256 inner, outer;
} secp256k1_hmac_sha256;

SECP256K1_API void secp256k1_hmac_sha256_initialize_(secp256k1_hmac_sha256 *hash, const unsigned char *key, size_t size);
SECP256K1_API void secp256k1_hmac_sha256_write_(secp256k1_hmac_sha256 *hash, const unsigned char *data, size_t size);
SECP256K1_API void secp256k1_hmac_sha256_finalize_(secp256k1_hmac_sha256 *hash, unsigned char *out32);

#ifdef __cplusplus
}
#endif

#endif /* SECP256K1_INC_HASH_H */
