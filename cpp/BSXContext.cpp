/*Copyright (c) 2025 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "BSXContext.h"

#include "crypto/util.h"
#include "util/log.h"

#include <compat/endian.h>
#include <cstdint>
#include <cstring>
#include <secp256k1.h>
#include <secp256k1_ecdh.h>
#include <secp256k1_ecdsaotves.h>
#include <secp256k1_ed25519.h>

namespace bsx {

static constexpr unsigned int MAX_SIGNATURE_SIZE =
    72; // 6 + 33 + 33; most often 70 with low-s and low-r, can be less

BSXContext::BSXContext()
{
    m_ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    // Blinds the signing multiplications against side channels
    unsigned char seed[32];
    if (0 != get_strong_random_bytes(seed, sizeof(seed)) ||
        !secp256k1_context_randomize(m_ctx, seed)) {
        LOGW("BSXContext: context not randomized.");
    }
    memory_cleanse(seed, sizeof(seed));
}

BSXContext::~BSXContext() { secp256k1_context_destroy(m_ctx); }

int BSXContext::getKeyId(std::vector<unsigned char> &out, std::span<const unsigned char> vk) const
{
    if (vk.size() != 32) {
        LOGE("Invalid key size.");
        return 1;
    }
    std::vector<unsigned char> pk;
    if (0 != getPubkey(pk, vk) || pk.size() != 33) {
        LOGE("getPubkey failed.");
        return 1;
    }
    out.resize(20);
    if (0 != get_pubkeyid(out.data(), pk.data())) {
        LOGE("getPubkey failed.");
        return 1;
    }

    return 0;
}

int BSXContext::getPubkey(std::vector<unsigned char> &out, std::span<const unsigned char> vk) const
{
    if (vk.size() != 32) {
        LOGE("Invalid key size.");
        return 1;
    }
    int rv;
    secp256k1_pubkey pubkey;
    size_t outlen = 33;
    if (1 != (rv = secp256k1_ec_pubkey_create(m_ctx, &pubkey, vk.data()))) {
        LOGE("secp256k1_ec_pubkey_create failed %d.", rv);
        return 1;
    }
    out.resize(33);
    if (1 != secp256k1_ec_pubkey_serialize(m_ctx, &out[0], &outlen, &pubkey,
                                           SECP256K1_EC_COMPRESSED) ||
        outlen != 33) {
        LOGE("secp256k1_ec_pubkey_serialize failed.");
        return 1;
    }

    return 0;
}

int BSXContext::getPubkeyED25519(std::vector<unsigned char> &out,
                                 std::span<const unsigned char> vk) const
{
    if (vk.size() != 32) {
        LOGE("Invalid key size.");
        return 1;
    }
    out.resize(32);
    return crypto_scalarmult_ed25519_base(out.data(), vk.data());
}

int BSXContext::sumKeys(unsigned char *out, const unsigned char *a, const unsigned char *b) const
{
    memcpy(out, a, 32);
    if (1 != secp256k1_ec_seckey_tweak_add(m_ctx, out, b)) {
        return 1;
    }
    return 0;
}

int BSXContext::sumPubkeys(unsigned char *out, const unsigned char *A, const unsigned char *B) const
{
    secp256k1_pubkey R, K[2];
    if (!secp256k1_ec_pubkey_parse(m_ctx, &K[0], A, 33) ||
        !secp256k1_ec_pubkey_parse(m_ctx, &K[1], B, 33)) {
        return 1;
    }
    const secp256k1_pubkey *pK[2] = {&K[0], &K[1]};
    if (!secp256k1_ec_pubkey_combine(m_ctx, &R, pK, 2)) {
        return 1;
    }
    size_t outlen = 33;
    secp256k1_ec_pubkey_serialize(m_ctx, out, &outlen, &R, SECP256K1_EC_COMPRESSED);
    return 0;
}

int BSXContext::tweakAddPubkey(unsigned char *out, const unsigned char *A,
                               const unsigned char *tweak) const
{
    secp256k1_pubkey R;
    if (!secp256k1_ec_pubkey_parse(m_ctx, &R, A, 33) ||
        !secp256k1_ec_pubkey_tweak_add(m_ctx, &R, tweak)) {
        return 1;
    }
    size_t outlen = 33;
    secp256k1_ec_pubkey_serialize(m_ctx, out, &outlen, &R, SECP256K1_EC_COMPRESSED);
    return 0;
}

int BSXContext::ecdh(unsigned char *out, const unsigned char *A, const unsigned char *key) const
{
    secp256k1_pubkey Q;
    if (!secp256k1_ec_pubkey_parse(m_ctx, &Q, A, 33) ||
        !secp256k1_ecdh(m_ctx, out, &Q, key, nullptr, nullptr)) {
        return 1;
    }
    return 0;
}

bool BSXContext::isValidPubkey(const unsigned char *A) const
{
    secp256k1_pubkey P;
    return secp256k1_ec_pubkey_parse(m_ctx, &P, A, 33) == 1;
}

int BSXContext::signECDSA(std::vector<unsigned char> &out, const unsigned char *hash,
                          const unsigned char *key)
{
    out.resize(MAX_SIGNATURE_SIZE);

    secp256k1_ecdsa_signature sig;
    unsigned char extra_entropy[32] = {0};

    for (uint32_t nonce = 0; nonce < 100000; nonce++) {
        uint32_t t = htole32_internal(nonce);
        memcpy(extra_entropy, &t, 4);
        int rv = secp256k1_ecdsa_sign(m_ctx, &sig, hash, key, secp256k1_nonce_function_rfc6979,
                                      nonce == 0 ? nullptr : extra_entropy);
        if (rv < 1) {
            LOGE("secp256k1_ecdsa_sign failed: %d.", rv);
            return 1;
        }
        secp256k1_ecdsa_signature_serialize_compact(m_ctx, out.data(), &sig);
        // In DER serialization, all values are interpreted as big-endian, signed integers. The
        // highest bit in the integer indicates its signed-ness; 0 is positive, 1 is negative. When
        // the value is interpreted as a negative integer, it must be converted to a positive value
        // by prepending a 0x00 byte so that the highest bit is 0. We can avoid this prepending by
        // ensuring that our highest bit is always 0, and thus we must check that the first byte is
        // less than 0x80.
        if (out[0] >= 0x80) {
            continue;
        }
        size_t sig_len = out.size();
        secp256k1_ecdsa_signature_serialize_der(m_ctx, out.data(), &sig_len, &sig);
        out.resize(sig_len);
        return 0;
    }

    return 1;
}

int BSXContext::verifyECDSA(const unsigned char *hash, const unsigned char *pubkey,
                            const unsigned char *sig, size_t sig_len)
{
    secp256k1_pubkey pk;
    secp256k1_ecdsa_signature ecdsa_sig;
    if (!secp256k1_ec_pubkey_parse(m_ctx, &pk, pubkey, 33)) {
        return 1;
    }
    if (!secp256k1_ecdsa_signature_parse_der(m_ctx, &ecdsa_sig, sig, sig_len)) {
        return 2;
    }
    // No normalize: a high-S signature is unrelayable, and the refund tx it
    // would go into is the leader's only exit. Reject it here instead.
    if (secp256k1_ecdsa_verify(m_ctx, &ecdsa_sig, hash, &pk)) {
        return 0;
    }
    return 3;
}

int BSXContext::signCompact(std::vector<unsigned char> &out, const unsigned char *hash,
                            const unsigned char *key)
{
    secp256k1_ecdsa_signature sig;
    if (!secp256k1_ecdsa_sign(m_ctx, &sig, hash, key, secp256k1_nonce_function_rfc6979, nullptr)) {
        return 1;
    }

    // Additional verification step to prevent using a potentially corrupted signature
    secp256k1_pubkey pk;
    if (!secp256k1_ec_pubkey_create(m_ctx, &pk, key) ||
        !secp256k1_ecdsa_verify(m_ctx, &sig, hash, &pk)) {
        return 2;
    }
    out.resize(64);
    secp256k1_ecdsa_signature_serialize_compact(m_ctx, out.data(), &sig);
    return 0;
}

int BSXContext::verifyCompact(const unsigned char *hash, const unsigned char *pubkey,
                              const unsigned char *sig)
{
    secp256k1_pubkey pk;
    secp256k1_ecdsa_signature ecdsa_sig;
    if (!secp256k1_ec_pubkey_parse(m_ctx, &pk, pubkey, 33)) {
        return 1;
    }
    if (!secp256k1_ecdsa_signature_parse_compact(m_ctx, &ecdsa_sig, sig)) {
        return 2;
    }
    if (secp256k1_ecdsa_verify(m_ctx, &ecdsa_sig, hash, &pk)) {
        return 0;
    }
    return 3;
}

int BSXContext::signTxOtVES(std::vector<unsigned char> &ct, const unsigned char *hash,
                            const unsigned char *ks, const unsigned char *Ke) const
{
    ct.resize(196);
    int rv = ecdsaotves_enc_sign(m_ctx, ct.data(), ks, Ke, hash);
    if (rv != 1) {
        return 1;
    }
    return 0;
}

int BSXContext::verifyTxOtVES(const unsigned char *hash, const unsigned char *Ks,
                              const unsigned char *Ke, const std::vector<unsigned char> &ct) const
{
    if (ct.size() != 196) {
        return 1;
    }
    int rv = ecdsaotves_enc_verify(m_ctx, Ks, Ke, hash, ct.data());
    if (rv != 1) {
        return 2;
    }

    return 0;
}

int BSXContext::decryptOtVES(std::vector<unsigned char> &sig, const unsigned char *ke,
                             const std::vector<unsigned char> &ct) const
{
    if (ct.size() != 196) {
        return 1;
    }
    sig.resize(100);
    size_t siglen = 100;
    int rv = ecdsaotves_dec_sig(m_ctx, sig.data(), &siglen, ke, ct.data());
    sig.resize(siglen);
    if (rv != 1) {
        return 2;
    }
    return 0;
}

int BSXContext::recoverEncKey(secure_bytes &ke, const std::vector<unsigned char> &ct,
                              const std::vector<unsigned char> &sig, const unsigned char *Ke) const
{
    if (ct.size() != 196) {
        return 1;
    }
    ke.resize(32);
    size_t siglen = sig.size();
    int rv = ecdsaotves_rec_enc_key(m_ctx, ke.data(), Ke, ct.data(), sig.data(), siglen);
    if (rv != 1) {
        return 3;
    }
    return 0;
}

} // namespace bsx
