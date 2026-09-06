/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "primitives.h"
#include <crypto/util.h>
#include <secp256k1_hash.h>
#include <uint256.h>
#include <util/int.h>
#include <util/log.h>
#include <util/str.h>

#include <compat/endian.h>
#include <cstring>
#include <vector>

namespace bsx {
namespace btc_base {

// A length read from the wire, bounded by the bytes remaining after it.
static bool read_len(uint32_t &l, const unsigned char *data, size_t &o, size_t data_len)
{
    l = 0;
    const int cl = decode_compactsize(l, data + o, data_len - o);
    if (cl < 1 || l > data_len - o - cl) {
        return false;
    }
    o += cl;
    return true;
}

// An element count, bounded by the smallest serialisation each element can
// have, so a hostile count cannot drive an allocation past the buffer.
static bool read_count(uint32_t &n, const unsigned char *data, size_t &o, size_t data_len,
                       size_t min_each)
{
    n = 0;
    const int cl = decode_compactsize(n, data + o, data_len - o);
    if (cl < 1 || n > (data_len - o - cl) / min_each) {
        return false;
    }
    o += cl;
    return true;
}

int OutPoint::from_bytes(const unsigned char *data, size_t data_len)
{
    if (data_len < 36) {
        return -1;
    }
    memcpy(m_txid, data, 32);
    int t;
    memcpy(&t, data + 32, 4);
    m_n = le32toh_internal(t);
    return 36;
}

int OutPoint::to_bytes(unsigned char *data, size_t data_len) const
{
    if (data_len < 36) {
        return -1;
    }
    size_t o = 0;
    memcpy(data + o, m_txid, 32);
    o += 32;
    int t = htole32_internal(m_n);
    memcpy(data + o, &t, 4);
    o += 4;
    return o;
}

int OutPoint::to_bytes(std::vector<unsigned char> &out, bool append) const
{
    out.resize(append ? out.size() + 36 : 36);
    size_t o = out.size() - 36;

    return to_bytes(out.data() + o, out.size() - o);
}

int Output::from_bytes(const unsigned char *data, size_t data_len)
{
    if (data_len < 9) {
        return -1;
    }
    int64_t t;
    memcpy(&t, data, 8);
    m_value = le64toh_internal(t);
    size_t o = 8;
    uint32_t l{0};
    if (!read_len(l, data, o, data_len)) {
        return -1;
    }
    m_script.resize(l);
    if (l > 0) {
        memcpy(m_script.data(), data + o, l);
    }
    o += l;
    return o;
}

int Output::to_bytes(std::vector<unsigned char> &out, bool append) const
{
    unsigned char tmp[16];
    int cl = encode_compactsize(tmp, m_script.size());
    size_t data_len = 8 + cl + m_script.size();
    out.resize(append ? out.size() + data_len : data_len);
    size_t o = out.size() - data_len;
    int64_t t = htole64_internal(m_value);
    memcpy(out.data() + o, &t, 8);
    o += 8;
    memcpy(out.data() + o, tmp, cl);
    o += cl;
    if (m_script.size()) {
        memcpy(out.data() + o, m_script.data(), m_script.size());
    }
    o += m_script.size();

    return data_len;
}

int Output::get_bytes_size() const
{
    return 8 + bytes_compactsize(m_script.size()) + m_script.size();
}

int Input::from_bytes(const unsigned char *data, size_t data_len)
{
    if (data_len < 36 /* prevout */ + 1 /* scriptlen */ + 4 /* sequence */) {
        return -1;
    }
    size_t o = m_prevout.from_bytes(data, data_len);
    uint32_t l{0};
    if (!read_len(l, data, o, data_len) || data_len - o < (size_t)l + 4 /* sequence */) {
        return -1;
    }
    m_script.resize(l);
    if (l > 0) {
        memcpy(m_script.data(), data + o, l);
    }
    o += l;
    memcpy(&l, data + o, 4);
    m_sequence = le32toh_internal(l);
    o += 4;
    return o;
}

int Input::to_bytes(std::vector<unsigned char> &out, bool append) const
{
    unsigned char tmp[16];
    int cl = encode_compactsize(tmp, m_script.size());
    size_t data_len = 36 + cl + m_script.size() + 4;
    out.resize(append ? out.size() + data_len : data_len);
    size_t o = out.size() - data_len;
    o += m_prevout.to_bytes(out.data() + o, out.size() - o);
    memcpy(out.data() + o, tmp, cl);
    o += cl;
    if (m_script.size()) {
        memcpy(out.data() + o, m_script.data(), m_script.size());
    }
    o += m_script.size();
    uint32_t t = htole32_internal(m_sequence);
    memcpy(out.data() + o, &t, 4);
    o += 4;
    return data_len;
}

int Input::get_bytes_size() const
{
    return 36 + bytes_compactsize(m_script.size()) + m_script.size() + 4;
}

int Input::setPrevout(const std::vector<unsigned char> &txid, int n)
{
    if (txid.size() != 32) {
        return 1;
    }

    memcpy_reverse(m_prevout.m_txid, txid.data(), 32);
    m_prevout.m_n = n;
    return 0;
}

int Input::setPrevout(const bsx::OutPoint *op)
{
    auto ptxid = op->txid();
    if (!ptxid) {
        return 1;
    }
    memcpy(m_prevout.m_txid, ptxid, 32);
    m_prevout.m_n = op->vout();
    return 0;
}

int Input::setWitnessData(const std::vector<std::vector<unsigned char>> &script_witness)
{
    m_script_witness = script_witness;
    return 0;
}

int Input::getWitnessData(std::vector<std::vector<unsigned char>> &script_witness)
{
    script_witness = m_script_witness;
    return 0;
}

int Transaction::from_bytes(const unsigned char *data, size_t data_len, bool allow_witness)
{
    if (data_len < 4 + 4 + 2) {
        return -1;
    }
    size_t o = 0;
    uint32_t l;
    memcpy(&l, data, 4);
    m_version = le32toh_internal(l);
    o += 4;
    int rv, cl = decode_compactsize(l, data + o, data_len - o);
    if (cl < 1) {
        return -1;
    }
    o += cl;

    unsigned char flags = 0;
    if (l == 0 && allow_witness) {
        // Could include witness data
        if (o >= data_len) {
            return -1;
        }
        flags = *(data + o);
        o++;
        if (flags != 0) {
            if (!read_count(l, data, o, data_len, 41 /* min input */)) {
                return -1;
            }
            m_vin.reserve(l);
            for (size_t i = 0; i < l; ++i) {
                auto txin = makeInput();
                if (0 > (rv = txin->from_bytes(data + o, data_len - o))) {
                    return rv;
                }
                m_vin.push_back(std::move(txin));
                o += rv;
            }
            if (!read_count(l, data, o, data_len, 9 /* min output */)) {
                return -1;
            }
            m_vout.reserve(l);
            for (size_t i = 0; i < l; ++i) {
                auto txout = makeOutput();
                if (0 > (rv = txout->from_bytes(data + o, data_len - o))) {
                    return rv;
                }
                m_vout.push_back(std::move(txout));
                o += rv;
            }
        }
    } else {
        if (l > (data_len - o) / 41 /* min input */) {
            return -1;
        }
        m_vin.reserve(l);
        for (size_t i = 0; i < l; ++i) {
            auto txin = makeInput();
            if (0 > (rv = txin->from_bytes(data + o, data_len - o))) {
                return rv;
            }
            m_vin.push_back(std::move(txin));
            o += rv;
        }
        if (!read_count(l, data, o, data_len, 9 /* min output */)) {
            return -1;
        }
        m_vout.reserve(l);
        for (size_t i = 0; i < l; ++i) {
            auto txout = makeOutput();
            if (0 > (rv = txout->from_bytes(data + o, data_len - o))) {
                return rv;
            }
            m_vout.push_back(std::move(txout));
            o += rv;
        }
    }
    if (flags & 1) {
        for (size_t i = 0; i < m_vin.size(); ++i) {
            if (!read_count(l, data, o, data_len, 1 /* min element */)) {
                return -1;
            }
            auto txin = dynamic_cast<Input *>(m_vin[i].get());
            txin->m_script_witness.resize(l);
            for (size_t j = 0; j < txin->m_script_witness.size(); ++j) {
                if (!read_len(l, data, o, data_len)) {
                    return -1;
                }
                txin->m_script_witness[j].resize(l);
                if (l) {
                    memcpy(txin->m_script_witness[j].data(), data + o,
                           txin->m_script_witness[j].size());
                    o += txin->m_script_witness[j].size();
                }
            }
        }
    }
    if (0 != readExtension(flags & ~1, data, o, data_len) || data_len - o < 4) {
        return -1;
    }
    memcpy(&l, data + o, 4);
    m_locktime = le32toh_internal(l);
    o += 4;
    return o;
}

static bool has_witness(const Transaction &tx)
{
    for (const auto &txin : tx.m_vin) {
        const auto ptxin = dynamic_cast<Input *>(txin.get());
        if (ptxin->m_script_witness.size()) {
            return true;
        }
    }
    return false;
}

int Transaction::to_bytes(std::vector<unsigned char> &out, bool append, bool with_witness) const
{
    const bool have_witness = with_witness && has_witness(*this);
    const unsigned char flags = (have_witness ? 1 : 0) | (with_witness ? extensionFlags() : 0);
    size_t size = get_bytes_size(with_witness);
    out.reserve(append ? out.size() + size : size);

    unsigned char tmp[16];
    int cl = encode_compactsize(tmp, m_vin.size());
    size = 4 + cl + (flags ? 2 : 0);
    out.resize(append ? out.size() + size : size);
    size_t o = out.size() - size;

    uint32_t t = htole32_internal(m_version);
    memcpy(out.data() + o, &t, 4);
    o += 4;

    if (flags) {
        out[o] = 0;
        out[o + 1] = flags;
        o += 2;
    }
    memcpy(out.data() + o, tmp, cl);
    o += cl;
    for (const auto &txin : m_vin) {
        o += txin->to_bytes(out, true);
    }

    cl = encode_compactsize(tmp, m_vout.size());
    out.resize(out.size() + cl);
    memcpy(out.data() + o, tmp, cl);
    o += cl;
    for (const auto &txout : m_vout) {
        o += txout->to_bytes(out, true);
    }
    if (have_witness) {
        o += witness_to_bytes(out, *this, true);
    }
    if (flags & ~1) {
        const size_t before = out.size();
        writeExtension(out);
        o += out.size() - before;
    }

    out.resize(out.size() + 4);
    t = htole32_internal(m_locktime);
    memcpy(out.data() + o, &t, 4);
    o += 4;

    return o;
}

int Transaction::get_bytes_size(bool with_witness) const
{
    int size = 4;
    const bool have_witness = with_witness && has_witness(*this);
    const bool have_extension = with_witness && extensionFlags() != 0;
    if (have_witness || have_extension) {
        size += 2;
    }
    size += bytes_compactsize(m_vin.size());
    for (const auto &txin : m_vin) {
        size += txin->get_bytes_size();
    }
    size += bytes_compactsize(m_vout.size());
    for (const auto &txout : m_vout) {
        size += txout->get_bytes_size();
    }
    if (have_witness) {
        size += get_witness_bytes_size(*this);
    }
    if (have_extension) {
        size += extensionSize();
    }
    size += 4;
    return size;
}

int Transaction::getTxid(unsigned char *out, bool le) const
{
    // TODO: hash directly
    std::vector<unsigned char> data;
    int rv = to_bytes(data, false, false);
    if (rv < 1) {
        return rv;
    }
    secp256k1_sha256 sha;
    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write_(&sha, data.data(), data.size());
    secp256k1_sha256_finalize_(&sha, out);

    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write_(&sha, out, 32);
    secp256k1_sha256_finalize_(&sha, out);

    if (!le) {
        reverse_in_place(out, 32);
    }

    return 0;
}

int BlockHeader::from_bytes(const unsigned char *data, size_t data_len)
{
    if (data_len < 80) {
        return -1;
    }
    size_t o = 0;
    uint32_t l;
    memcpy(&l, data + o, 4);
    m_version = le32toh_internal(l);
    o += 4;
    memcpy(m_hash_prev_block, data + o, 32);
    o += 32;
    memcpy(m_hash_merkle_root, data + o, 32);
    o += 32;
    memcpy(&l, data + o, 4);
    m_time = le32toh_internal(l);
    o += 4;
    memcpy(&l, data + o, 4);
    m_bits = le32toh_internal(l);
    o += 4;
    memcpy(&l, data + o, 4);
    m_nonce = le32toh_internal(l);
    o += 4;
    return o;
}

int BlockHeader::to_bytes(std::vector<unsigned char> &out, bool append) const
{
    size_t data_len = 80;
    out.resize(append ? out.size() + data_len : data_len);
    size_t o = out.size() - data_len;
    uint32_t t = htole32_internal(m_version);
    memcpy(out.data() + o, &t, 4);
    o += 4;
    memcpy(out.data() + o, m_hash_prev_block, 32);
    o += 32;
    memcpy(out.data() + o, m_hash_merkle_root, 32);
    o += 32;
    t = htole32_internal(m_time);
    memcpy(out.data() + o, &t, 4);
    o += 4;
    t = htole32_internal(m_bits);
    memcpy(out.data() + o, &t, 4);
    o += 4;
    t = htole32_internal(m_nonce);
    memcpy(out.data() + o, &t, 4);
    o += 4;
    return data_len;
}

int BlockHeader::getBlockHash(uint256 &block_hash) const
{
    secp256k1_sha256 sha;
    secp256k1_sha256_initialize(&sha);
    uint32_t t = htole32_internal(m_version);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t, 4);
    secp256k1_sha256_write_(&sha, m_hash_prev_block, 32);
    secp256k1_sha256_write_(&sha, m_hash_merkle_root, 32);
    t = htole32_internal(m_time);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t, 4);
    t = htole32_internal(m_bits);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t, 4);
    t = htole32_internal(m_nonce);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t, 4);
    secp256k1_sha256_finalize_(&sha, block_hash.data());

    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write_(&sha, block_hash.data(), 32);
    secp256k1_sha256_finalize_(&sha, block_hash.data());

    return 0;
}

size_t get_witness_bytes_size(const bsx::Transaction &tx)
{
    size_t size{0};
    for (const auto &txin : tx.m_vin) {
        const auto script_witness = txin->pWitnessData();
        if (!script_witness) {
            return -1;
        }
        size += bytes_compactsize(script_witness->size());
        if (!script_witness->size()) {
            continue;
        }
        for (size_t i = 0; i < script_witness->size(); i++) {
            int el = ((*script_witness)[i]).size();
            size += bytes_compactsize(el) + el;
        }
    }
    return size;
}

int witness_to_bytes(std::vector<unsigned char> &out, const bsx::Transaction &tx, bool append)
{
    size_t o{0};
    unsigned char tmp[16];
    if (append) {
        o = out.size();
    } else {
        out.resize(0);
    }
    size_t start_size = out.size();

    for (const auto &txin : tx.m_vin) {
        const auto script_witness = txin->pWitnessData();
        if (!script_witness) {
            return -1;
        }
        int cl = encode_compactsize(tmp, script_witness->size());
        out.resize(out.size() + cl);
        memcpy(out.data() + o, tmp, cl);
        o += cl;
        if (!script_witness->size()) {
            continue;
        }
        for (size_t i = 0; i < script_witness->size(); i++) {
            int el = ((*script_witness)[i]).size();
            cl = encode_compactsize(tmp, el);
            out.resize(out.size() + cl + el);
            memcpy(out.data() + o, tmp, cl);
            o += cl;
            if (!el) {
                continue;
            }
            memcpy(out.data() + o, ((*script_witness)[i]).data(), el);
            o += el;
        }
    }

    return o - start_size;
}

int witness_from_bytes(bsx::Transaction &tx, const std::vector<unsigned char> &data) { return 0; }

} // namespace btc_base
} // namespace bsx
