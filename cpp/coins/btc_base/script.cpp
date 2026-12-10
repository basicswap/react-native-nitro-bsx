/*Copyright (c) 2025 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "script.h"
#include <crypto/util.h>
#include <secp256k1_hash.h>
#include <util/int.h>

#include <compat/endian.h>
#include <vector>

#include <util/log.h>
#include <util/str.h>

namespace bsx {
namespace btc_base {

int SegwitV0SignatureHash(unsigned char *out, const std::vector<unsigned char> &prevout_script,
                          const Transaction &tx, unsigned int input_n, int hash_type,
                          int64_t prevout_value, SignatureHashes &hashes)
{
    const static unsigned char null_hash[32] = {0};
    unsigned char buf[32];
    std::vector<unsigned char> tmp;
    secp256k1_sha256 sha;

    if (input_n < 0 || input_n >= tx.m_vin.size()) {
        return 1;
    }

    secp256k1_sha256_initialize(&sha);

    uint32_t t32 = htole32_internal(tx.m_version);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t32, 4);

    if (!(hash_type & SIGHASH_ANYONECANPAY)) {
        if (!hashes.m_hashed_prevouts) {
            secp256k1_sha256 sha_inner;
            secp256k1_sha256_initialize(&sha_inner);
            for (const auto &txin : tx.m_vin) {
                const auto ptxin = dynamic_cast<Input *>(txin.get());
                ptxin->m_prevout.to_bytes(tmp);
                secp256k1_sha256_write_(&sha_inner, tmp.data(), tmp.size());
            }
            secp256k1_sha256_finalize_(&sha_inner, hashes.m_hash_prevouts);
            sha256(hashes.m_hash_prevouts, hashes.m_hash_prevouts, 32);
            hashes.m_hashed_prevouts = true;
        }
        secp256k1_sha256_write_(&sha, hashes.m_hash_prevouts, 32);
    } else {
        secp256k1_sha256_write_(&sha, null_hash, 32);
    }

    if (!(hash_type & SIGHASH_ANYONECANPAY) && (hash_type & 0x1f) != SIGHASH_SINGLE &&
        (hash_type & 0x1f) != SIGHASH_NONE) {
        if (!hashes.m_hashed_sequence) {
            secp256k1_sha256 sha_inner;
            secp256k1_sha256_initialize(&sha_inner);
            for (const auto &txin : tx.m_vin) {
                const auto ptxin = dynamic_cast<Input *>(txin.get());
                t32 = htole32_internal(ptxin->m_sequence);
                secp256k1_sha256_write_(&sha_inner, (unsigned char *)&t32, 4);
            }
            secp256k1_sha256_finalize_(&sha_inner, hashes.m_hash_sequence);
            sha256(hashes.m_hash_sequence, hashes.m_hash_sequence, 32);
            hashes.m_hashed_sequence = true;
        }
        secp256k1_sha256_write_(&sha, hashes.m_hash_sequence, 32);
    } else {
        secp256k1_sha256_write_(&sha, hashes.m_hash_sequence, 32);
    }

    const auto txin_input_n = dynamic_cast<Input *>(tx.m_vin[input_n].get());
    txin_input_n->m_prevout.to_bytes(tmp);
    secp256k1_sha256_write_(&sha, tmp.data(), tmp.size());

    int cl = encode_compactsize(buf, prevout_script.size());
    secp256k1_sha256_write_(&sha, buf, cl);
    secp256k1_sha256_write_(&sha, prevout_script.data(), prevout_script.size());

    int64_t t64 = htole64_internal(prevout_value);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t64, 8);

    t32 = htole32_internal(txin_input_n->m_sequence);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t32, 4);

    if ((hash_type & 0x1f) != SIGHASH_SINGLE && (hash_type & 0x1f) != SIGHASH_NONE) {
        if (!hashes.m_hashed_outputs) {
            secp256k1_sha256 sha_inner;
            secp256k1_sha256_initialize(&sha_inner);
            for (const auto &txout : tx.m_vout) {
                txout->to_bytes(tmp);
                secp256k1_sha256_write_(&sha_inner, tmp.data(), tmp.size());
            }
            secp256k1_sha256_finalize_(&sha_inner, hashes.m_hash_outputs);
            sha256(hashes.m_hash_outputs, hashes.m_hash_outputs, 32);
            hashes.m_hashed_outputs = true;
        }
        secp256k1_sha256_write_(&sha, hashes.m_hash_outputs, 32);
    } else if ((hash_type & 0x1f) == SIGHASH_SINGLE && input_n < tx.m_vout.size()) {
        tx.m_vout[input_n]->to_bytes(tmp);
        double_sha256(buf, tmp.data(), tmp.size());
        secp256k1_sha256_write_(&sha, buf, 32);
    } else {
        secp256k1_sha256_write_(&sha, null_hash, 32);
    }
    t32 = htole32_internal(tx.m_locktime);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t32, 4);
    t32 = htole32_internal(hash_type);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t32, 4);
    secp256k1_sha256_finalize_(&sha, out);
    sha256(out, out, 32);
    return 0;
}

int is_script_P2PKH(const std::vector<unsigned char> &script)
{
    if (script.size() != 25) {
        return 0;
    }
    if (script[0] != OP_DUP) {
        return 0;
    }
    if (script[1] != OP_HASH160) {
        return 0;
    }
    if (script[2] != 20) {
        return 0;
    }
    if (script[23] != OP_EQUALVERIFY) {
        return 0;
    }
    if (script[24] != OP_CHECKSIG) {
        return 0;
    }
    return 1;
}

int make_script_P2PKH(std::vector<unsigned char> &script, const std::vector<unsigned char> &pkh)
{
    if (pkh.size() != 20) {
        script.clear();
        return 1;
    }
    script = {OP_DUP, OP_HASH160, 20};
    script.insert(script.end(), pkh.begin(), pkh.end());
    script.insert(script.end(), {OP_EQUALVERIFY, OP_CHECKSIG});
    return 0;
}

int make_script_P2SH(std::vector<unsigned char> &script,
                     const std::vector<unsigned char> &script_hash)
{
    if (script_hash.size() != 20) {
        script.clear();
        return 1;
    }
    script = {OP_HASH160, 20};
    script.insert(script.end(), script_hash.begin(), script_hash.end());
    script.push_back(OP_EQUAL);
    return 0;
}

int is_script_P2SH(const std::vector<unsigned char> &script)
{
    return script.size() == 23 && script[0] == OP_HASH160 && script[1] == 20 &&
           script[22] == OP_EQUAL;
}

int get_P2PKH_pubkey_hash(std::vector<unsigned char> &pkh, const std::vector<unsigned char> &script)
{
    if (!is_script_P2PKH(script)) {
        pkh.clear();
        return 1;
    }
    pkh.assign(script.begin() + 3, script.begin() + 23);
    return 0;
}

int is_script_P2WPKH(const std::vector<unsigned char> &script)
{
    if (script.size() != 22) {
        return 0;
    }
    if (script[0] != OP_0) {
        return 0;
    }
    if (script[1] != 20) {
        return 0;
    }
    return 1;
}

int extract_signing_key_ids(std::vector<std::vector<unsigned char>> &out,
                            const std::vector<unsigned char> &script)
{
    out.resize(0);
    int num_found = 0;
    if (is_script_P2PKH(script)) {
        out.emplace_back(script.begin() + 3, script.begin() + 23);
        num_found = 1;
    } else if (is_script_P2WPKH(script)) {
        out.emplace_back(script.begin() + 2, script.begin() + 22);
        num_found = 1;
    }
    return num_found;
}

int push_script_data(std::vector<unsigned char> &script, const unsigned char *data, size_t data_len)
{
    size_t nb{1};
    if (data_len < OP_PUSHDATA1) {
        script.emplace_back(data_len);
    } else if (data_len <= 0xff) {
        script.emplace_back(OP_PUSHDATA1);
        script.emplace_back(data_len);
        nb = 2;
    } else if (data_len <= 0xffff) {
        script.emplace_back(OP_PUSHDATA2);
        nb = 3;
        const uint16_t z = htole16_internal(data_len);
        static_assert(sizeof(z) == 2, "The size of uint16_t is not 2 bytes");
        script.insert(script.end(), (const unsigned char *)&z,
                      (const unsigned char *)&z + sizeof(z));
    } else {
        script.emplace_back(OP_PUSHDATA4);
        nb = 5;
        const uint32_t z = htole32_internal(data_len);
        static_assert(sizeof(z) == 4, "The size of uint32_t is not 4 bytes");
        script.insert(script.end(), (const unsigned char *)&z,
                      (const unsigned char *)&z + sizeof(z));
    }

    script.insert(script.end(), data, data + data_len);

    return nb + data_len;
}

int push_script_data(std::vector<unsigned char> &script, const std::vector<unsigned char> &data)
{
    return push_script_data(script, data.data(), data.size());
}

int push_script_num(std::vector<unsigned char> &script, int64_t n)
{
    if (n == 0) {
        script.emplace_back(OP_0);
        return 1;
    }
    if (n == -1 || (n >= 1 && n <= 16)) {
        script.emplace_back(n + OP_1 - 1);
        return 1;
    }

    size_t num_bytes_offset = script.size();
    script.emplace_back(0);

    int nb{0};
    const bool neg = n < 0;
    uint64_t absvalue = neg ? ~static_cast<uint64_t>(n) + 1 : static_cast<uint64_t>(n);

    while (absvalue) {
        script.emplace_back(absvalue & 0xff);
        absvalue >>= 8;
        nb++;
    }

    //    - If the most significant byte is >= 0x80 and the value is positive, push a
    //    new zero-byte to make the significant byte < 0x80 again.

    //    - If the most significant byte is >= 0x80 and the value is negative, push a
    //    new 0x80 byte that will be popped off when converting to an integral.

    //    - If the most significant byte is < 0x80 and the value is negative, add
    //    0x80 to it, since it will be subtracted and interpreted as a negative when
    //    converting to an integral.
    if (script.back() & 0x80) {
        script.emplace_back(neg ? 0x80 : 0);
        nb++;
    } else if (neg) {
        script.back() |= 0x80;
    }
    script[num_bytes_offset] = nb;
    return nb + 1;
}

int decode_script_num(int64_t &n, const unsigned char *data, size_t data_len)
{
    if (data_len < 1) {
        return -1;
    }
    unsigned char b = *data++;
    if (b == OP_0) {
        n = 0;
        return 1;
    }
    if (b >= OP_1 and b <= OP_16) {
        n = (b - OP_1) + 1;
        return 1;
    }
    int nb = b;
    if ((int)data_len < 1 + nb) {
        return -1;
    }
    n = 0;
    for (int i = 0; i < nb; ++i) {
        b = *data++;
        // Negative flag set in last byte, if num is positive and > 0x80 an extra 0x00 byte will be
        // appended
        if (i == nb - 1 && b & 0x80) {
            b &= ~(0x80) & 0xFF;
            n += int64_t(b) << 8 * i;
            n *= -1;
        } else {
            n += int64_t(b) << 8 * i;
        }
    }
    return nb + 1;
}

} // namespace btc_base
} // namespace bsx
