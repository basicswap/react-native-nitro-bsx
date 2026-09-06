/*Copyright (c) 2025 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "coins/interface.h"
#include <cstdint>
#include <cstring>
#include <vector>

namespace bsx {
namespace btc_base {

class OutPoint : public bsx::OutPoint {
  public:
    int from_bytes(const unsigned char *data, size_t data_len) override;
    int to_bytes(unsigned char *data, size_t data_len) const override;
    int to_bytes(std::vector<unsigned char> &out, bool append = false) const override;
    int get_bytes_size() const override { return 36; };

    const unsigned char *txid() const override { return m_txid; };
    unsigned char *txid_data() override { return m_txid; };
    int vout() const override { return m_n; };
    void setVout(int n) override { m_n = n; };

    bool operator==(const OutPoint &other) const
    {
        return memcmp(m_txid, other.m_txid, 32) == 0 && m_n == other.m_n;
    }
    bool operator<(const OutPoint &other) const
    {
        int t = memcmp(m_txid, other.m_txid, 32);
        return t < 0 || m_n < other.m_n;
    }

    uint8_t m_txid[32];
    int m_n;
};

class Output : public bsx::Output {
  public:
    int type() const override { return -1; };
    int64_t value() const override { return m_value; };
    void setValue(int64_t value) override { m_value = value; };
    const std::vector<unsigned char> *script() const override { return &m_script; }
    std::vector<unsigned char> *script() override { return &m_script; }

    int from_bytes(const unsigned char *data, size_t data_len) override;
    int to_bytes(std::vector<unsigned char> &out, bool append = false) const override;
    int get_bytes_size() const override;
    bool matchScript(const std::vector<unsigned char> &script) override
    {
        return m_script == script;
    };

    int64_t m_value;
    std::vector<unsigned char> m_script;
};

class Input : public bsx::Input {
  public:
    int from_bytes(const unsigned char *data, size_t data_len) override;
    int to_bytes(std::vector<unsigned char> &out, bool append = false) const override;
    int get_bytes_size() const override;

    int setPrevout(const std::vector<unsigned char> &txid, int n) override;
    int setPrevout(const bsx::OutPoint *op) override;
    void setSequence(uint32_t sequence) override { m_sequence = sequence; };
    uint32_t sequence() const override { return m_sequence; };
    int setWitnessData(const std::vector<std::vector<unsigned char>> &script_witness) override;
    int getWitnessData(std::vector<std::vector<unsigned char>> &script_witness) override;
    const std::vector<std::vector<unsigned char>> *pWitnessData() const override
    {
        return &m_script_witness;
    };

    const unsigned char *txid() const override { return m_prevout.txid(); };
    int vout() const override { return m_prevout.vout(); };
    bool matchScript(const std::vector<unsigned char> &script) override
    {
        return m_script == script;
    };
    bool matchPrevout(const bsx::OutPoint *op) const override
    {
        return memcmp(m_prevout.m_txid, op->txid(), 32) == 0 && m_prevout.m_n == op->vout();
    };

    OutPoint m_prevout;
    std::vector<unsigned char> m_script;
    uint32_t m_sequence;
    std::vector<std::vector<unsigned char>> m_script_witness;
};

class Transaction : public bsx::Transaction {
  public:
    int from_bytes(const unsigned char *data, size_t data_len, bool allow_witness = true) override;
    int to_bytes(std::vector<unsigned char> &out, bool append = false,
                 bool with_witness = true) const override;
    int to_bytes(unsigned char *data, size_t data_len, bool with_witness = true) const override
    {
        assert(false);
        return -1;
    };
    int get_bytes_size(bool with_witness) const override;
    // int get_hash(unsigned char *out);
    int getTxid(unsigned char *out, bool le = false) const override;
    std::unique_ptr<bsx::Input> makeInput() const override { return std::make_unique<Input>(); };
    std::unique_ptr<bsx::Output> makeOutput() const override { return std::make_unique<Output>(); };

    void setVersion(int version) override { m_version = version; };
    void setLocktime(int locktime) override { m_locktime = locktime; };
    int32_t version() const override { return m_version; };
    uint32_t locktime() const override { return m_locktime; };

    int32_t m_version{0};
    uint32_t m_locktime{0};

  protected:
    // Data after the witness, marked by flag bits other than the witness bit
    virtual int readExtension(unsigned char flags, const unsigned char *data, size_t &o,
                              size_t data_len)
    {
        return flags == 0 ? 0 : -1;
    }
    virtual unsigned char extensionFlags() const { return 0; }
    virtual void writeExtension(std::vector<unsigned char> &out) const {}
    virtual int extensionSize() const { return 0; }
};

class BlockHeader : public bsx::BlockHeader {
  public:
    int64_t getBlockTime() const override { return m_time; };
    int getBlockHash(uint256 &block_hash) const override;
    const uint8_t *getPrevHash() const override { return m_hash_prev_block; };
    const unsigned char *getMerkleRoot() const override { return m_hash_merkle_root; };
    uint32_t getBits() const override { return m_bits; };

    int from_bytes(const unsigned char *data, size_t data_len) override;
    int to_bytes(std::vector<unsigned char> &out, bool append = false) const override;
    int get_bytes_size() const override { return 80; };

    int32_t m_version;
    uint8_t m_hash_prev_block[32];
    uint8_t m_hash_merkle_root[32];
    uint32_t m_time;
    uint32_t m_bits;
    uint32_t m_nonce;
};

size_t get_witness_bytes_size(const bsx::Transaction &tx);
int witness_to_bytes(std::vector<unsigned char> &out, const bsx::Transaction &tx,
                     bool append = false);
int witness_from_bytes(bsx::Transaction &tx, const std::vector<unsigned char> &data);

} // namespace btc_base
} // namespace bsx
