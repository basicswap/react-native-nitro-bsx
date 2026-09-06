/*Copyright (c) 2026 The Basicswap developers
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
namespace part {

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

static bool read_vector(std::vector<unsigned char> &v, const unsigned char *data, size_t &o,
                        size_t data_len)
{
    uint32_t l{0};
    if (!read_len(l, data, o, data_len)) {
        return false;
    }
    v.assign(data + o, data + o + l);
    o += l;
    return true;
}

static void write_vector(std::vector<unsigned char> &out, const std::vector<unsigned char> &v)
{
    unsigned char tmp[16];
    int cl = encode_compactsize(tmp, v.size());
    out.insert(out.end(), tmp, tmp + cl);
    out.insert(out.end(), v.begin(), v.end());
}

static int vector_bytes_size(const std::vector<unsigned char> &v)
{
    return bytes_compactsize(v.size()) + v.size();
}

int OutputCT::from_bytes(const unsigned char *data, size_t data_len)
{
    if (data_len < m_commitment.size()) {
        return -1;
    }
    memcpy(m_commitment.data(), data, m_commitment.size());
    size_t o = m_commitment.size();
    if (!read_vector(m_data, data, o, data_len) || !read_vector(m_script, data, o, data_len) ||
        !read_vector(m_range_proof, data, o, data_len)) {
        return -1;
    }
    return o;
}

// Without the witness Particl writes an empty range proof, so the txid never covers it
int OutputCT::to_bytes(std::vector<unsigned char> &out, bool append, bool with_range_proof) const
{
    if (!append) {
        out.clear();
    }
    const size_t start = out.size();
    out.insert(out.end(), m_commitment.begin(), m_commitment.end());
    write_vector(out, m_data);
    write_vector(out, m_script);
    write_vector(out, with_range_proof ? m_range_proof : std::vector<unsigned char>());
    return out.size() - start;
}

int OutputCT::get_bytes_size(bool with_range_proof) const
{
    return m_commitment.size() + vector_bytes_size(m_data) + vector_bytes_size(m_script) +
           (with_range_proof ? vector_bytes_size(m_range_proof) : 1);
}

int OutputRingCT::from_bytes(const unsigned char *data, size_t data_len)
{
    if (data_len < m_pubkey.size() + m_commitment.size()) {
        return -1;
    }
    memcpy(m_pubkey.data(), data, m_pubkey.size());
    memcpy(m_commitment.data(), data + m_pubkey.size(), m_commitment.size());
    size_t o = m_pubkey.size() + m_commitment.size();
    if (!read_vector(m_data, data, o, data_len) || !read_vector(m_range_proof, data, o, data_len)) {
        return -1;
    }
    return o;
}

int OutputRingCT::to_bytes(std::vector<unsigned char> &out, bool append,
                           bool with_range_proof) const
{
    if (!append) {
        out.clear();
    }
    const size_t start = out.size();
    out.insert(out.end(), m_pubkey.begin(), m_pubkey.end());
    out.insert(out.end(), m_commitment.begin(), m_commitment.end());
    write_vector(out, m_data);
    write_vector(out, with_range_proof ? m_range_proof : std::vector<unsigned char>());
    return out.size() - start;
}

int OutputRingCT::get_bytes_size(bool with_range_proof) const
{
    return m_pubkey.size() + m_commitment.size() + vector_bytes_size(m_data) +
           (with_range_proof ? vector_bytes_size(m_range_proof) : 1);
}

static int output_to_bytes(const bsx::Output &txout, std::vector<unsigned char> &out,
                           bool with_witness)
{
    if (txout.type() == OutputTypes::CT) {
        return static_cast<const OutputCT &>(txout).to_bytes(out, true, with_witness);
    }
    if (txout.type() == OutputTypes::RINGCT) {
        return static_cast<const OutputRingCT &>(txout).to_bytes(out, true, with_witness);
    }
    return txout.to_bytes(out, true);
}

static int output_bytes_size(const bsx::Output &txout, bool with_witness)
{
    if (txout.type() == OutputTypes::CT) {
        return static_cast<const OutputCT &>(txout).get_bytes_size(with_witness);
    }
    if (txout.type() == OutputTypes::RINGCT) {
        return static_cast<const OutputRingCT &>(txout).get_bytes_size(with_witness);
    }
    return txout.get_bytes_size();
}

int OutputData::from_bytes(const unsigned char *data, size_t data_len)
{
    if (data_len < 1) {
        return -1;
    }
    size_t o{0};
    uint32_t l{0};
    if (!read_len(l, data, o, data_len)) {
        return -1;
    }
    m_data.resize(l);
    if (l > 0) {
        memcpy(m_data.data(), data + o, l);
    }
    o += l;
    return o;
}

int OutputData::to_bytes(std::vector<unsigned char> &out, bool append) const
{
    unsigned char tmp[16];
    int cl = encode_compactsize(tmp, m_data.size());
    size_t data_len = cl + m_data.size();
    out.resize(append ? out.size() + data_len : data_len);
    size_t o = out.size() - data_len;
    memcpy(out.data() + o, tmp, cl);
    o += cl;
    if (m_data.size()) {
        memcpy(out.data() + o, m_data.data(), m_data.size());
    }
    o += m_data.size();

    return data_len;
}

int OutputData::get_bytes_size() const { return bytes_compactsize(m_data.size()) + m_data.size(); }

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
    m_script_data.clear();
    if (isAnon()) {
        uint32_t count{0};
        if (!read_count(count, data, o, data_len, 1)) {
            return -1;
        }
        m_script_data.resize(count);
        for (auto &item : m_script_data) {
            if (!read_vector(item, data, o, data_len)) {
                return -1;
            }
        }
    }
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
    if (isAnon()) {
        int count_len = encode_compactsize(tmp, m_script_data.size());
        out.insert(out.end(), tmp, tmp + count_len);
        for (const auto &item : m_script_data) {
            write_vector(out, item);
        }
    }
    return get_bytes_size();
}

int Input::get_bytes_size() const
{
    int size = 36 + bytes_compactsize(m_script.size()) + m_script.size() + 4;
    if (isAnon()) {
        size += bytes_compactsize(m_script_data.size());
        for (const auto &item : m_script_data) {
            size += vector_bytes_size(item);
        }
    }
    return size;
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
    if (data_len < 2 + 4 + 2) {
        return -1;
    }
    size_t o = 0;
    uint16_t version;
    memcpy(&version, data, 2);
    m_version = le16toh_internal(version);
    o += 2;
    uint32_t l;
    memcpy(&l, data + o, 4);
    m_locktime = le32toh_internal(l);
    o += 4;

    int rv;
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
    if (!read_count(l, data, o, data_len, 2 /* type byte + min data output */)) {
        return -1;
    }
    m_vout.reserve(l);
    for (size_t i = 0; i < l; ++i) {
        if (o >= data_len) {
            return -1;
        }
        unsigned char output_type = data[o++];
        std::unique_ptr<bsx::Output> txout;
        if (output_type == OutputTypes::STANDARD) {
            txout = makeOutput();
        } else if (output_type == OutputTypes::DATA) {
            txout = makeDataOutput();
        } else if (output_type == OutputTypes::CT) {
            txout = makeCTOutput();
        } else if (output_type == OutputTypes::RINGCT) {
            txout = makeRingCTOutput();
        } else {
            return -1;
        }

        if (0 > (rv = txout->from_bytes(data + o, data_len - o))) {
            return rv;
        }
        m_vout.push_back(std::move(txout));
        o += rv;
    }
    if (allow_witness) {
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

    return o;
}

int Transaction::to_bytes(std::vector<unsigned char> &out, bool append, bool with_witness) const
{
    size_t size = get_bytes_size(with_witness);
    out.reserve(append ? out.size() + size : size);

    unsigned char tmp[16];
    int cl = encode_compactsize(tmp, m_vin.size());
    size = 6 + cl;
    out.resize(append ? out.size() + size : size);
    size_t o = out.size() - size;

    uint16_t w = htole16_internal(m_version);
    memcpy(out.data() + o, &w, 2);
    o += 2;
    uint32_t t = htole32_internal(m_locktime);
    memcpy(out.data() + o, &t, 4);
    o += 4;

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
        out.resize(out.size() + 1);
        out[o++] = txout->type();
        o += output_to_bytes(*txout, out, with_witness);
    }
    if (with_witness) {
        o += witness_to_bytes(out, *this, true);
    }

    return o;
}

int Transaction::get_bytes_size(bool with_witness) const
{
    int size{6};
    size += bytes_compactsize(m_vin.size());
    for (const auto &txin : m_vin) {
        size += txin->get_bytes_size();
    }
    size += bytes_compactsize(m_vout.size());
    for (const auto &txout : m_vout) {
        size++; // output_type
        size += output_bytes_size(*txout, with_witness);
    }
    if (with_witness) {
        size += get_witness_bytes_size(*this);
    }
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
    if (data_len < (size_t)get_bytes_size()) {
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
    memcpy(m_hash_witness_merkle_root, data + o, 32);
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
    size_t data_len = get_bytes_size();
    out.resize(append ? out.size() + data_len : data_len);
    size_t o = out.size() - data_len;
    uint32_t t = htole32_internal(m_version);
    memcpy(out.data() + o, &t, 4);
    o += 4;
    memcpy(out.data() + o, m_hash_prev_block, 32);
    o += 32;
    memcpy(out.data() + o, m_hash_merkle_root, 32);
    o += 32;
    memcpy(out.data() + o, m_hash_witness_merkle_root, 32);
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
    secp256k1_sha256_write_(&sha, m_hash_witness_merkle_root, 32);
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

} // namespace part
} // namespace bsx
