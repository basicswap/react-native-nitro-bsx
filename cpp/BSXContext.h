/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "crypto/secure_bytes.h"
#include "util/random.h"
#include <vector>

typedef struct secp256k1_context_struct secp256k1_context;

namespace bsx {

class BSXContext {
  public:
    BSXContext();
    virtual ~BSXContext();

    virtual bool debug() const { return false; }

    int getKeyId(std::vector<unsigned char> &out, std::span<const unsigned char> vk) const;
    int getPubkey(std::vector<unsigned char> &out, std::span<const unsigned char> vk) const;
    int getPubkeyED25519(std::vector<unsigned char> &out, std::span<const unsigned char> vk) const;

    int sumKeys(unsigned char *out, const unsigned char *a, const unsigned char *b) const;
    int sumPubkeys(unsigned char *out, const unsigned char *A, const unsigned char *B) const;
    int tweakAddPubkey(unsigned char *out, const unsigned char *A,
                       const unsigned char *tweak) const;
    // out = SHA256 of the compressed point key * A, libsecp256k1's default ECDH hash
    int ecdh(unsigned char *out, const unsigned char *A, const unsigned char *key) const;
    bool isValidPubkey(const unsigned char *A) const;

    int signECDSA(std::vector<unsigned char> &out, const unsigned char *hash,
                  const unsigned char *key);
    int verifyECDSA(const unsigned char *hash, const unsigned char *pubkey,
                    const unsigned char *sig, size_t sig_len);
    int signCompact(std::vector<unsigned char> &out, const unsigned char *hash,
                    const unsigned char *key);
    int verifyCompact(const unsigned char *hash, const unsigned char *pubkey,
                      const unsigned char *sig);

    int signTxOtVES(std::vector<unsigned char> &ct, const unsigned char *hash,
                    const unsigned char *ks, const unsigned char *Ke) const;
    int verifyTxOtVES(const unsigned char *hash, const unsigned char *Ks, const unsigned char *Ke,
                      const std::vector<unsigned char> &ct) const;
    int decryptOtVES(std::vector<unsigned char> &sig, const unsigned char *ke,
                     const std::vector<unsigned char> &ct) const;
    int recoverEncKey(secure_bytes &ke, const std::vector<unsigned char> &ct,
                      const std::vector<unsigned char> &sig, const unsigned char *Ke) const;

    RandomContext m_random_context;
    secp256k1_context *m_ctx{nullptr};
};

} // namespace bsx
