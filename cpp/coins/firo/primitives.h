/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <coins/btc_base/primitives.h>

#include <vector>

namespace bsx {
namespace firo {

class Transaction : public btc_base::Transaction {
  public:
    using btc_base::Transaction::to_bytes;

    int from_bytes(const unsigned char *data, size_t data_len, bool allow_witness = true) override;
    int to_bytes(std::vector<unsigned char> &out, bool append = false,
                 bool with_witness = true) const override;
    int get_bytes_size(bool with_witness) const override;

    bool hasExtraPayload() const;

    std::vector<unsigned char> m_extra_payload;
};

class BlockHeader : public btc_base::BlockHeader {
  public:
    explicit BlockHeader(int64_t progpow_start_time) : m_progpow_start_time(progpow_start_time) {};

    int getBlockHash(uint256 &block_hash) const override;

    int from_bytes(const unsigned char *data, size_t data_len) override;
    int to_bytes(std::vector<unsigned char> &out, bool append = false) const override;
    int get_bytes_size() const override { return 80 + m_extension.size(); };

    std::vector<unsigned char> m_extension;

  private:
    size_t extensionSize() const;

    int64_t m_progpow_start_time;
};

} // namespace firo
} // namespace bsx
