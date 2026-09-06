/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace bsx {

class BSXContext;

const uint32_t BIP32_HARDENED = 0x80000000;

inline uint32_t hardened(uint32_t i) { return i | BIP32_HARDENED; }

// BIP32 extended key. Serialised as the 74-byte payload only.
class ExtKey {
  public:
    static const size_t SERIALISED_SIZE = 74;
    static const size_t PUBKEY_SIZE = 33;

    explicit ExtKey(const BSXContext &ctx) : m_ctx(&ctx) {}
    ExtKey(const ExtKey &) = default;
    ExtKey &operator=(const ExtKey &) = default;
    ~ExtKey();

    int setSeed(const unsigned char *seed, size_t seed_len);
    void clear();

    bool haveKey() const { return m_have_key; }
    const unsigned char *key() const { return m_key; }
    const unsigned char *chaincode() const { return m_chaincode; }
    uint8_t depth() const { return m_depth; }
    uint32_t childNo() const { return m_child_no; }

    int getPubkey(unsigned char *out /* PUBKEY_SIZE */) const;

    // Discards the private key. Derivation still works for non-hardened children.
    int neuter();

    // Safe to call with out aliasing *this.
    int derive(ExtKey &out, uint32_t child_no) const;

    // Levels separated by '/', a trailing h, H or ' meaning hardened. A leading
    // "m" or "s" level is ignored.
    int derivePath(ExtKey &out, const std::string &path) const;

    int encodeV(unsigned char *out /* SERIALISED_SIZE */) const;
    int encodeP(unsigned char *out /* SERIALISED_SIZE */) const;
    int decode(const unsigned char *data /* SERIALISED_SIZE */);

  private:
    const BSXContext *m_ctx;
    uint8_t m_depth{0};
    uint32_t m_child_no{0};
    unsigned char m_fingerprint[4]{};
    unsigned char m_chaincode[32]{};
    unsigned char m_key[32]{};
    unsigned char m_pubkey[PUBKEY_SIZE]{};
    bool m_have_key{false};
};

} // namespace bsx
