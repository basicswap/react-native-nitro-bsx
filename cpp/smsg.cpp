/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "smsg.h"
#include "BSXContext.h"
#include "arith_uint256.h"
#include "crypto/aes.h"
#include "crypto/common.h"
#include "crypto/ripemd160.h"
#include "crypto/util.h"
#include "support/allocators/secure.h"
#include "uint256.h"
#include "util/log.h"
#include "util/str.h"
#include <compat/endian.h>
#include <cstring>
#include <secp256k1.h>
#include <secp256k1_ecdh.h>
#include <secp256k1_ed25519.h> // sha512
#include <secp256k1_hash.h>
#include <secp256k1_recovery.h>

namespace bsx {
namespace smsg {
const int SMSG_HDR_LEN =
    108; // Length of unencrypted header, 4 + 4 + 2 + 1 + 8 + 4 + 16 + 33 + 32 + 4
/*
 * 4,  0   hash
 * 4,  4   nonce
 * 2,  8   version
 * 1,  10  flags
 * 8,  11  timestamp
 * 4,  19  ttl
 * 16, 23  iv
 * 33, 39  R
 * 32, 72  MAC
 * 4,  104 msg length
 */
const int SMSG_PL_HDR_LEN = 1 + 20 + 65 + 4 + 1; // Length of encrypted header in payload
const int SMSG_VERSION_OFS = 8;
const int SMSG_TIMESTAMP_OFS = 11;
const int SMSG_MAC_OFS = 72;
const uint8_t SMSG_VERSION_FREE = 2;
// 2.2: the signature also covers the version, timestamp and recipient, and the MAC
// every header field but the pow hash and nonce, which are set after it.
const uint8_t SMSG_VERSION_BOUND = 2;
// 2.3: the signature covers the header from the version to R, the recipient and the payload, under a tagged hash.
const uint8_t SMSG_VERSION_HEADER_SIGNED = 3;
const char SMSG_HEADER_SIGNED_TAG[] = "Particl SMSG 2.3";

inline static void memput_uint32_le(uint8_t *p, uint32_t v)
{
    v = htole32_internal((uint32_t)v);
    memcpy(p, &v, 4);
}

inline static void memput_int64_le(uint8_t *p, int64_t v)
{
    v = (int64_t)htole64_internal((uint64_t)v);
    memcpy(p, &v, 8);
}

static void boundHash(unsigned char *out, int64_t timestamp, const unsigned char *pk_to,
                      const unsigned char *payload, size_t payload_len)
{
    const unsigned char version[2] = {SMSG_VERSION_FREE, SMSG_VERSION_BOUND};
    unsigned char timestamp_le[8], first[32];
    memput_int64_le(timestamp_le, timestamp);
    secp256k1_sha256 sha;
    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write_(&sha, version, 2);
    secp256k1_sha256_write_(&sha, timestamp_le, 8);
    secp256k1_sha256_write_(&sha, pk_to, 33);
    secp256k1_sha256_write_(&sha, payload, payload_len);
    secp256k1_sha256_finalize_(&sha, first);
    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write_(&sha, first, 32);
    secp256k1_sha256_finalize_(&sha, out);
}

static void headerSignedHash(unsigned char *out, const unsigned char *header,
                             const unsigned char *pk_to, const unsigned char *payload,
                             size_t payload_len)
{
    unsigned char tag_hash[32];
    secp256k1_sha256 sha;
    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write_(&sha, (const unsigned char *)SMSG_HEADER_SIGNED_TAG,
                            sizeof(SMSG_HEADER_SIGNED_TAG) - 1);
    secp256k1_sha256_finalize_(&sha, tag_hash);
    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write_(&sha, tag_hash, 32);
    secp256k1_sha256_write_(&sha, tag_hash, 32);
    secp256k1_sha256_write_(&sha, header, SMSG_MAC_OFS - SMSG_VERSION_OFS);
    secp256k1_sha256_write_(&sha, pk_to, 33);
    secp256k1_sha256_write_(&sha, payload, payload_len);
    secp256k1_sha256_finalize_(&sha, out);
}

static void headerMac(unsigned char *out, const unsigned char *key_m, const unsigned char *msg,
                      size_t msg_len)
{
    secp256k1_hmac_sha256 hmac;
    secp256k1_hmac_sha256_initialize_(&hmac, key_m, 32);
    secp256k1_hmac_sha256_write_(&hmac, msg + SMSG_VERSION_OFS, SMSG_MAC_OFS - SMSG_VERSION_OFS);
    secp256k1_hmac_sha256_write_(&hmac, msg + SMSG_MAC_OFS + 32, msg_len - SMSG_MAC_OFS - 32);
    secp256k1_hmac_sha256_finalize_(&hmac, out);
}

int getPOWHash(unsigned char *out, const unsigned char *msg, size_t msg_len)
{
    if (msg_len <= 4) {
        return 1;
    }
    unsigned char iv[32];
    unsigned char *nonce = out + 4;
    for (int i = 0; i < 32; i += 4) {
        memcpy(iv + i, nonce, 4);
    }
    secp256k1_hmac_sha256 hmac;
    secp256k1_hmac_sha256_initialize_(&hmac, iv, 32);
    secp256k1_hmac_sha256_write_(&hmac, msg + 4, msg_len - 4);
    secp256k1_hmac_sha256_finalize_(&hmac, out);

    return 0;
}

int getTimestamp(int64_t &out, const unsigned char *msg, size_t msg_len)
{
    if (msg_len <= SMSG_HDR_LEN) {
        return 1;
    }
    out = (int64_t)ReadLE64(msg + SMSG_TIMESTAMP_OFS);
    return 0;
}

int getTTL(int32_t &out, const unsigned char *msg, size_t msg_len)
{
    if (msg_len <= SMSG_HDR_LEN) {
        return 1;
    }
    out = (int32_t)ReadLE32(msg + 19);
    return 0;
}

bool expired(const unsigned char *msg, size_t msg_len, int64_t now, int64_t clock_skew)
{
    int64_t sent_at{0};
    int32_t ttl{0};
    if (0 != getTimestamp(sent_at, msg, msg_len) || 0 != getTTL(ttl, msg, msg_len)) {
        return true;
    }
    return sent_at + ttl + clock_skew < now;
}

int getID(unsigned char *out, const unsigned char *msg, size_t msg_len)
{
    if (msg_len <= SMSG_HDR_LEN) {
        return 1;
    }
    // Reverse to convert timestamp from le to be
    memcpy_reverse(out, msg + 11, 8);
    CRIPEMD160 hasher;
    hasher.Write(msg + 8, msg_len - 8);
    hasher.Finalize(out + 8);
    return 0;
}

int encrypt(std::vector<unsigned char> &out, std::span<const unsigned char> key_from,
            const std::vector<unsigned char> &pk_to, const std::vector<unsigned char> &msg,
            BSXContext *bsxm, EncryptOptions *options)
{
    if (key_from.size() != 32 || pk_to.size() != 33) {
        LOGE("smsg_encrypt: bad key size.");
        return 1;
    }
    if (!options || !options->deterministic || options->timestamp <= 0 ||
        (options->minor_version != SMSG_VERSION_BOUND &&
         options->minor_version != SMSG_VERSION_HEADER_SIGNED)) {
        LOGE("smsg_encrypt: bad options.");
        return 1;
    }

    secp256k1_sha256 sha;
    unsigned char p[32], r[32], K[33], *e, *m, h[64];
    // p is the ECDH secret, r the ephemeral private key, h the derived key_e||key_m.
    MemoryCleanser cleanse_p(p, sizeof(p)), cleanse_r(r, sizeof(r)), cleanse_h(h, sizeof(h));

    std::vector<unsigned char, secure_allocator<unsigned char>> vch_payload(SMSG_PL_HDR_LEN +
                                                                            msg.size());
    int ciphertext_size = vch_payload.size() + (AES_BLOCKSIZE - vch_payload.size() % AES_BLOCKSIZE);

    out.resize(SMSG_HDR_LEN + ciphertext_size);
    unsigned char *iv = out.data() + 23;
    unsigned char *R = out.data() + 39;

    const char *tag = "smsg";
    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write_(&sha, (const unsigned char *)tag, 4);
    secp256k1_sha256_write_(&sha, key_from.data(), 32);
    secp256k1_sha256_write_(&sha, pk_to.data(), 33);
    secp256k1_sha256_write_(&sha, msg.data(), msg.size());
    int64_t tmp = htobe64_internal(options->timestamp);
    secp256k1_sha256_write_(&sha, (unsigned char *)&tmp, 8);
    secp256k1_sha256_finalize_(&sha, r);

    const char *tag_iv = "smsg_iv";
    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write_(&sha, (const unsigned char *)tag_iv, 7);
    secp256k1_sha256_write_(&sha, r, 32);
    secp256k1_sha256_finalize_(&sha, iv);

    secp256k1_pubkey pk;
    int rv;
    if (!secp256k1_ec_pubkey_parse(bsxm->m_ctx, &pk, pk_to.data(), 33)) {
        LOGE("smsg_decrypt: secp256k1_ec_pubkey_parse failed.");
        return 1;
    }

    if (!secp256k1_ecdh(bsxm->m_ctx, p, &pk, r, nullptr, nullptr)) {
        LOGE("smsg_encrypt: secp256k1_ecdh failed.");
        return 1;
    }

    if (!(rv = secp256k1_ec_pubkey_create(bsxm->m_ctx, &pk, r))) {
        LOGE("smsg_encrypt: secp256k1_ec_pubkey_create failed.");
        return 1;
    }
    size_t outlen = 33;
    if (1 != secp256k1_ec_pubkey_serialize(bsxm->m_ctx, R, &outlen, &pk, SECP256K1_EC_COMPRESSED) ||
        outlen != 33) {
        LOGE("smsg_encrypt: secp256k1_ec_pubkey_serialize failed.");
        return 1;
    }

    if (0 != crypto_hash_sha512(h, p, 32)) {
        LOGE("smsg_encrypt: crypto_hash_sha512 failed.");
        return 1;
    }
    e = h;
    m = h + 32;

    vch_payload[0] = 249; // payload format version 2 marker
    vch_payload[1] = 0;   // compression marker

    if (!(rv = secp256k1_ec_pubkey_create(bsxm->m_ctx, &pk, key_from.data()))) {
        LOGE("smsg_encrypt: secp256k1_ec_pubkey_create failed.");
        return 1;
    }
    outlen = 33;
    if (1 != secp256k1_ec_pubkey_serialize(bsxm->m_ctx, K, &outlen, &pk, SECP256K1_EC_COMPRESSED) ||
        outlen != 33) {
        LOGE("smsg_encrypt: secp256k1_ec_pubkey_serialize failed.");
        return 1;
    }

    get_pubkeyid(&vch_payload[2], K);

    size_t o = 0;
    memset(out.data() + o, 0, 4);
    o += 4; // hash
    memset(out.data() + o, 0, 4);
    o += 4; // pow nonce
    out[o] = SMSG_VERSION_FREE;
    o++; // version
    out[o] = options->minor_version;
    o++; // version
    out[o] = 0;
    o++; // flags
    memput_int64_le(&out[o], options->timestamp);
    o += 8;
    memput_uint32_le(&out[o], options->ttl);
    o += 4;
    o += 16; // iv is already set
    o += 33; // R is already set

    unsigned char msg_hash[32];
    if (options->minor_version == SMSG_VERSION_HEADER_SIGNED) {
        headerSignedHash(msg_hash, out.data() + SMSG_VERSION_OFS, pk_to.data(), msg.data(),
                         msg.size());
    } else {
        boundHash(msg_hash, options->timestamp, pk_to.data(), msg.data(), msg.size());
    }
    int rec = -1;
    secp256k1_ecdsa_recoverable_signature rsig;
    rv = secp256k1_ecdsa_sign_recoverable(bsxm->m_ctx, &rsig, msg_hash, key_from.data(),
                                          secp256k1_nonce_function_rfc6979, nullptr);
    if (!rv) {
        LOGE("smsg_encrypt: secp256k1_ecdsa_sign_recoverable failed.");
        return 1;
    }

    unsigned char *sig_pos = &vch_payload[22];
    rv = secp256k1_ecdsa_recoverable_signature_serialize_compact(bsxm->m_ctx, sig_pos + 1, &rec,
                                                                 &rsig);
    if (!rv || rec == -1) {
        LOGE("smsg_encrypt: secp256k1_ecdsa_recoverable_signature_serialize_compact failed.");
        return 1;
    }
    *sig_pos = 27 + rec + 4;

    memput_uint32_le(&vch_payload[22 + 65], msg.size()); // Length of uncompressed plain text
    memcpy(&vch_payload[SMSG_PL_HDR_LEN], msg.data(), msg.size());

    AES256CBCEncrypt enc(e, iv, true);
    rv = enc.Encrypt(vch_payload.data(), vch_payload.size(), out.data() + SMSG_HDR_LEN);
    if (rv != ciphertext_size) {
        LOGE("smsg_encrypt: AES256CBCEncrypt failed.");
        return 1;
    }

    memput_uint32_le(&out[o + 32], ciphertext_size);
    headerMac(out.data() + o, m, out.data(), out.size());

    uint256 hash;
    arith_uint256 target;
    target.SetCompact(options->difficulty_target);

    for (;;) {
        getPOWHash(hash.data(), out.data(), out.size());
        memcpy(out.data(), hash.data(), 4);
        if (UintToArith256(hash) <= target) {
            break;
        }
        uint32_t nonce = ReadLE32(out.data() + 4);
        nonce++;
        if (nonce >= 0xFFFFFFFFU) {
            LOGE("smsg_encrypt: Failed to find pow hash.");
            return 3;
        }
        memput_uint32_le(out.data() + 4, nonce);
    }

    return 0;
}

// The one encoding encrypt writes: recovery byte 31 to 34 and a low s
static bool canonicalSignature(const unsigned char *sig, BSXContext *bsxm)
{
    if (sig[0] < 31 || sig[0] > 34) {
        return false;
    }
    secp256k1_ecdsa_recoverable_signature rsig;
    secp256k1_ecdsa_signature nsig;
    if (!secp256k1_ecdsa_recoverable_signature_parse_compact(bsxm->m_ctx, &rsig, sig + 1,
                                                             sig[0] - 31)) {
        return false;
    }
    secp256k1_ecdsa_recoverable_signature_convert(bsxm->m_ctx, &nsig, &rsig);
    return secp256k1_ecdsa_signature_normalize(bsxm->m_ctx, nullptr, &nsig) == 0;
}

static int recoverFromHash(std::vector<unsigned char> &pk_from, const unsigned char *sig,
                           const unsigned char *msg_hash, BSXContext *bsxm)
{
    int recid = (*sig - 27) & 3;
    secp256k1_pubkey pubkey;
    secp256k1_ecdsa_recoverable_signature rsig;
    if (!secp256k1_ecdsa_recoverable_signature_parse_compact(bsxm->m_ctx, &rsig, sig + 1, recid)) {
        LOGE("smsg_decrypt: secp256k1_ecdsa_recoverable_signature_parse_compact failed.");
        return 1;
    }
    if (!secp256k1_ecdsa_recover(bsxm->m_ctx, &pubkey, &rsig, msg_hash)) {
        LOGE("smsg_decrypt: secp256k1_ecdsa_recover failed.");
        return 1;
    }

    size_t outlen = 33;
    pk_from.resize(outlen);
    if (1 != secp256k1_ec_pubkey_serialize(bsxm->m_ctx, pk_from.data(), &outlen, &pubkey,
                                           SECP256K1_EC_COMPRESSED) ||
        outlen != 33) {
        LOGE("smsg_decrypt: secp256k1_ec_pubkey_serialize failed.");
        return 1;
    }
    return 0;
}

int decrypt(std::vector<unsigned char> &out, std::vector<unsigned char> &pk_from,
            std::span<const unsigned char> key, const std::vector<unsigned char> &msg,
            BSXContext *bsxm, std::vector<unsigned char> *sig_out)
{
    if (key.size() != 32) {
        LOGE("smsg_decrypt: bad key size.");
        return 1;
    }
    if (msg.size() <= SMSG_HDR_LEN + AES_BLOCKSIZE) {
        LOGE("smsg_decrypt: ciphertext too short.");
        return 2;
    }
    const uint8_t minor_version = msg[SMSG_VERSION_OFS + 1];
    if (msg[SMSG_VERSION_OFS] != SMSG_VERSION_FREE ||
        (minor_version != SMSG_VERSION_BOUND && minor_version != SMSG_VERSION_HEADER_SIGNED)) {
        LOGE("smsg_decrypt: unsupported message version %d.%d.", msg[SMSG_VERSION_OFS],
             msg[SMSG_VERSION_OFS + 1]);
        return 3;
    }

    const unsigned char *R = msg.data() + 39;
    secp256k1_pubkey pk;
    if (!secp256k1_ec_pubkey_parse(bsxm->m_ctx, &pk, R, 33)) {
        LOGE("smsg_decrypt: secp256k1_ec_pubkey_parse failed.");
        return 1;
    }

    unsigned char p[32], h[64], *e, *m, mac_local[32];
    MemoryCleanser cleanse_p(p, sizeof(p)), cleanse_h(h, sizeof(h));

    if (!secp256k1_ecdh(bsxm->m_ctx, p, &pk, key.data(), nullptr, nullptr)) {
        LOGE("smsg_decrypt: secp256k1_ecdh failed.");
        return 1;
    }
    if (0 != crypto_hash_sha512(h, p, 32)) {
        LOGE("smsg_decrypt: crypto_hash_sha512 failed.");
        return 1;
    }
    e = h;
    m = h + 32;

    const unsigned char *iv = msg.data() + 4 + 4 + 2 + 1 + 8 + 4;
    const unsigned char *mac = msg.data() + SMSG_MAC_OFS;

    int ciphertext_size = msg.size() - SMSG_HDR_LEN;

    headerMac(mac_local, m, msg.data(), msg.size());

    if (memcmp_nta(mac_local, mac, 32) != 0) {
        LOGE("smsg_decrypt: MAC mismatch.");
        return 2;
    }

    std::vector<unsigned char, secure_allocator<unsigned char>> plaintext;
    plaintext.resize(ciphertext_size);
    AES256CBCDecrypt dec(e, iv, true);
    int rv = dec.Decrypt(msg.data() + SMSG_HDR_LEN, ciphertext_size, plaintext.data());
    if (rv < SMSG_PL_HDR_LEN) {
        LOGE("smsg_decrypt: AES256CBCDecrypt failed.");
        return 1;
    }
    plaintext.resize(rv);

    if (plaintext[0] != 249) {
        LOGE("smsg_decrypt: Invalid plaintext version.");
        return 1;
    }
    if (plaintext[1] != 0) {
        LOGE("smsg_decrypt: Unsupported plaintext compression.");
        return 1;
    }

    size_t o = 2;

    unsigned char *pkh_from = &plaintext[o];
    o += 20;
    unsigned char *sig_data = &plaintext[o];
    o += 65;
    const uint32_t len_plain = ReadLE32(&plaintext[o]);
    o += 4;
    unsigned char *msg_data = &plaintext[o];

    size_t msg_len = plaintext.size() - o;

    secp256k1_pubkey own;
    unsigned char pk_own[33];
    size_t own_len = 33;
    if (!secp256k1_ec_pubkey_create(bsxm->m_ctx, &own, key.data()) ||
        !secp256k1_ec_pubkey_serialize(bsxm->m_ctx, pk_own, &own_len, &own,
                                       SECP256K1_EC_COMPRESSED)) {
        LOGE("smsg_decrypt: secp256k1_ec_pubkey_create failed.");
        return 1;
    }
    if (minor_version == SMSG_VERSION_HEADER_SIGNED) {
        // A field the signature leaves out may not vary, or one signature would make many messages
        if (ReadLE32(msg.data() + SMSG_MAC_OFS + 32) != (uint32_t)ciphertext_size ||
            len_plain != msg_len || !canonicalSignature(sig_data, bsxm)) {
            LOGE("smsg_decrypt: non-canonical 2.3 plaintext.");
            return 1;
        }
        unsigned char msg_hash[32];
        headerSignedHash(msg_hash, msg.data() + SMSG_VERSION_OFS, pk_own, msg_data, msg_len);
        if (0 != recoverFromHash(pk_from, sig_data, msg_hash, bsxm)) {
            return 1;
        }
    } else if (0 != recoverSender(pk_from, sig_data,
                                  (int64_t)ReadLE64(msg.data() + SMSG_TIMESTAMP_OFS), pk_own,
                                  msg_data, msg_len, bsxm)) {
        return 1;
    }
    unsigned char pkh_recovered[20];
    if (0 != get_pubkeyid(pkh_recovered, pk_from.data())) {
        LOGE("smsg_decrypt: get_pubkeyid failed.");
        return 1;
    }
    if (0 != memcmp(pkh_recovered, pkh_from, 20)) {
        LOGE("smsg_decrypt: mismatched pubkeyhash.");
        return 1;
    }

    out.resize(msg_len);
    memcpy(out.data(), msg_data, msg_len);
    if (sig_out) {
        sig_out->assign(sig_data, sig_data + 65);
    }

    return 0;
}

int recoverSender(std::vector<unsigned char> &pk_from, const unsigned char *sig, int64_t timestamp,
                  const unsigned char *pk_to, const unsigned char *msg, size_t msg_len,
                  BSXContext *bsxm)
{
    unsigned char msg_hash[32];
    boundHash(msg_hash, timestamp, pk_to, msg, msg_len);
    return recoverFromHash(pk_from, sig, msg_hash, bsxm);
}

} // namespace smsg
} // namespace bsx
