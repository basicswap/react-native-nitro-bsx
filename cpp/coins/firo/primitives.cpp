/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "primitives.h"
#include <crypto/util.h>
#include <uint256.h>
#include <util/int.h>

#include <cstring>

namespace bsx {
namespace firo {

bool Transaction::hasExtraPayload() const
{
    const uint32_t header = m_version;
    return (header >> 16) != 0 && (header & 0xffff) >= 3;
}

int Transaction::from_bytes(const unsigned char *data, size_t data_len, bool allow_witness)
{
    int o = btc_base::Transaction::from_bytes(data, data_len, /* allow_witness */ false);
    if (o <= 0) {
        return -1;
    }
    m_extra_payload.clear();
    if (!hasExtraPayload()) {
        return o;
    }
    uint32_t payload_len;
    int cl = decode_compactsize(payload_len, data + o, data_len - o);
    if (cl < 1 || payload_len > data_len - o - cl) {
        return -1;
    }
    o += cl;
    m_extra_payload.assign(data + o, data + o + payload_len);
    return o + payload_len;
}

int Transaction::to_bytes(std::vector<unsigned char> &out, bool append, bool with_witness) const
{
    const size_t start = append ? out.size() : 0;
    if (btc_base::Transaction::to_bytes(out, append, /* with_witness */ false) < 1) {
        return -1;
    }
    if (hasExtraPayload()) {
        unsigned char tmp[9];
        int cl = encode_compactsize(tmp, m_extra_payload.size());
        out.insert(out.end(), tmp, tmp + cl);
        out.insert(out.end(), m_extra_payload.begin(), m_extra_payload.end());
    }
    return out.size() - start;
}

int Transaction::get_bytes_size(bool with_witness) const
{
    int size = btc_base::Transaction::get_bytes_size(/* with_witness */ false);
    if (hasExtraPayload()) {
        size += bytes_compactsize(m_extra_payload.size()) + m_extra_payload.size();
    }
    return size;
}

size_t BlockHeader::extensionSize() const
{
    if (m_time >= m_progpow_start_time) {
        return 40;
    }
    if (m_version & 0x1000) {
        return 100;
    }
    return 0;
}

int BlockHeader::getBlockHash(uint256 &block_hash) const
{
    std::vector<unsigned char> data;
    if (to_bytes(data) != get_bytes_size()) {
        return 1;
    }
    return double_sha256(block_hash.data(), data.data(), data.size());
}

int BlockHeader::from_bytes(const unsigned char *data, size_t data_len)
{
    int rv = btc_base::BlockHeader::from_bytes(data, data_len);
    if (rv != 80) {
        return -1;
    }
    const size_t extension_size = extensionSize();
    if (data_len < 80 + extension_size) {
        return -1;
    }
    m_extension.assign(data + 80, data + 80 + extension_size);
    return 80 + extension_size;
}

int BlockHeader::to_bytes(std::vector<unsigned char> &out, bool append) const
{
    if (btc_base::BlockHeader::to_bytes(out, append) != 80) {
        return -1;
    }
    out.insert(out.end(), m_extension.begin(), m_extension.end());
    return get_bytes_size();
}

} // namespace firo
} // namespace bsx
