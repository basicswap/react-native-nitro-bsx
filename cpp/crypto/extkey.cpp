/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "extkey.h"
#include "BSXContext.h"
#include "common.h"
#include "hmac_sha512.h"
#include "util.h"

#include <cstring>
#include <vector>

namespace bsx {

static void bip32Hash(unsigned char out[64], const unsigned char chaincode[32], uint32_t child_no,
                      unsigned char key_data_type, const unsigned char *keydata /* 32 */)
{
    unsigned char data[37];
    data[0] = key_data_type;
    memcpy(data + 1, keydata, 32);
    WriteBE32(data + 33, child_no);
    CHMAC_SHA512(chaincode, 32).Write(data, sizeof(data)).Finalize(out);
    memory_cleanse(data, sizeof(data));
}

ExtKey::~ExtKey()
{
    memory_cleanse(m_key, sizeof(m_key));
    memory_cleanse(m_chaincode, sizeof(m_chaincode));
}

void ExtKey::clear()
{
    memory_cleanse(m_key, sizeof(m_key));
    memory_cleanse(m_chaincode, sizeof(m_chaincode));
    memory_cleanse(m_pubkey, sizeof(m_pubkey));
    memory_cleanse(m_fingerprint, sizeof(m_fingerprint));
    m_depth = 0;
    m_child_no = 0;
    m_have_key = false;
}

int ExtKey::setSeed(const unsigned char *seed, size_t seed_len)
{
    unsigned char hashout[64];
    CHMAC_SHA512((const unsigned char *)"Bitcoin seed", 12).Write(seed, seed_len).Finalize(hashout);

    // Ensure the hashed seed is a valid pubkey
    std::vector<unsigned char> pk;
    if (0 != m_ctx->getPubkey(pk, std::span<const unsigned char>(hashout, 32))) {
        memory_cleanse(hashout, sizeof(hashout));
        return 1;
    }

    memcpy(m_key, hashout, 32);
    memcpy(m_chaincode, hashout + 32, 32);
    memset(m_fingerprint, 0, sizeof(m_fingerprint));
    m_depth = 0;
    m_child_no = 0;
    m_have_key = true;
    memory_cleanse(hashout, sizeof(hashout));
    return 0;
}

int ExtKey::getPubkey(unsigned char *out) const
{
    if (!m_have_key) {
        memcpy(out, m_pubkey, PUBKEY_SIZE);
        return 0;
    }
    std::vector<unsigned char> pk;
    if (0 != m_ctx->getPubkey(pk, std::span<const unsigned char>(m_key, 32)) ||
        pk.size() != PUBKEY_SIZE) {
        return 1;
    }
    memcpy(out, pk.data(), PUBKEY_SIZE);
    return 0;
}

int ExtKey::neuter()
{
    if (!m_have_key) {
        return 1;
    }
    unsigned char pubkey[PUBKEY_SIZE];
    if (0 != getPubkey(pubkey)) {
        return 1;
    }
    memcpy(m_pubkey, pubkey, PUBKEY_SIZE);
    memory_cleanse(m_key, sizeof(m_key));
    m_have_key = false;
    return 0;
}

int ExtKey::derive(ExtKey &out, uint32_t child_no) const
{
    unsigned char parent_pubkey[PUBKEY_SIZE];
    if (0 != getPubkey(parent_pubkey)) {
        return 1;
    }

    unsigned char new_hash[64];
    unsigned char new_key[32]{};
    unsigned char new_pubkey[PUBKEY_SIZE]{};
    bool new_have_key;

    if ((child_no & BIP32_HARDENED) == 0) {
        bip32Hash(new_hash, m_chaincode, child_no, parent_pubkey[0], parent_pubkey + 1);
        if (m_have_key) {
            if (0 != m_ctx->sumKeys(new_key, m_key, new_hash)) {
                memory_cleanse(new_hash, sizeof(new_hash));
                return 1;
            }
            new_have_key = true;
        } else {
            // K_child = K_parent + I_L*G
            std::vector<unsigned char> tweak(new_hash, new_hash + 32), tweak_pubkey;
            if (0 != m_ctx->getPubkey(tweak_pubkey, tweak) ||
                0 != m_ctx->sumPubkeys(new_pubkey, parent_pubkey, tweak_pubkey.data())) {
                memory_cleanse(new_hash, sizeof(new_hash));
                return 1;
            }
            new_have_key = false;
        }
    } else {
        if (!m_have_key) {
            return 1;
        }
        bip32Hash(new_hash, m_chaincode, child_no, 0, m_key);
        if (0 != m_ctx->sumKeys(new_key, m_key, new_hash)) {
            memory_cleanse(new_hash, sizeof(new_hash));
            return 1;
        }
        new_have_key = true;
    }

    unsigned char parent_id[20];
    get_pubkeyid(parent_id, parent_pubkey);

    out.m_ctx = m_ctx;
    out.m_depth = m_depth + 1;
    out.m_child_no = child_no;
    memcpy(out.m_fingerprint, parent_id, sizeof(out.m_fingerprint));
    memcpy(out.m_chaincode, new_hash + 32, 32);
    memcpy(out.m_key, new_key, sizeof(new_key));
    memcpy(out.m_pubkey, new_pubkey, sizeof(new_pubkey));
    out.m_have_key = new_have_key;

    memory_cleanse(new_hash, sizeof(new_hash));
    memory_cleanse(new_key, sizeof(new_key));
    return 0;
}

int ExtKey::derivePath(ExtKey &out, const std::string &path) const
{
    ExtKey current(*this);

    size_t start = 0;
    for (size_t i = 0; start <= path.size(); ++i) {
        size_t end = path.find('/', start);
        std::string level = path.substr(start, end == std::string::npos ? end : end - start);
        start = (end == std::string::npos) ? path.size() + 1 : end + 1;

        if (i == 0 && (level == "m" || level == "M" || level == "s" || level == "S")) {
            continue;
        }

        bool should_harden = false;
        if (level.size() > 1) {
            char last = level.back();
            if (last == 'h' || last == 'H' || last == '\'') {
                level.pop_back();
                should_harden = true;
            }
        }
        if (level.empty()) {
            return 1;
        }

        uint64_t child_no = 0;
        for (char c : level) {
            if (c < '0' || c > '9') {
                return 1;
            }
            child_no = child_no * 10 + (uint64_t)(c - '0');
            if (child_no > 0xffffffffull) {
                return 1;
            }
        }
        if (should_harden) {
            if (child_no >= BIP32_HARDENED) {
                return 1;
            }
            child_no = hardened((uint32_t)child_no);
        }

        if (0 != current.derive(current, (uint32_t)child_no)) {
            return 1;
        }
    }

    out = current;
    return 0;
}

int ExtKey::encodeV(unsigned char *out) const
{
    if (!m_have_key) {
        return 1;
    }
    out[0] = m_depth;
    memcpy(out + 1, m_fingerprint, 4);
    WriteBE32(out + 5, m_child_no);
    memcpy(out + 9, m_chaincode, 32);
    out[41] = 0;
    memcpy(out + 42, m_key, 32);
    return 0;
}

int ExtKey::encodeP(unsigned char *out) const
{
    unsigned char pubkey[PUBKEY_SIZE];
    if (0 != getPubkey(pubkey)) {
        return 1;
    }
    out[0] = m_depth;
    memcpy(out + 1, m_fingerprint, 4);
    WriteBE32(out + 5, m_child_no);
    memcpy(out + 9, m_chaincode, 32);
    memcpy(out + 41, pubkey, PUBKEY_SIZE);
    return 0;
}

int ExtKey::decode(const unsigned char *data)
{
    m_depth = data[0];
    memcpy(m_fingerprint, data + 1, 4);
    m_child_no = ReadBE32(data + 5);
    memcpy(m_chaincode, data + 9, 32);

    if (data[41] == 0) {
        memcpy(m_key, data + 42, 32);
        memset(m_pubkey, 0, sizeof(m_pubkey));
        m_have_key = true;
    } else {
        if (data[41] != 2 && data[41] != 3) {
            return 1;
        }
        memcpy(m_pubkey, data + 41, PUBKEY_SIZE);
        memory_cleanse(m_key, sizeof(m_key));
        m_have_key = false;
    }
    return 0;
}

} // namespace bsx
