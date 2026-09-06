/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <coins/btc_base/primitives.h>

#include <array>

namespace bsx {
namespace part {

namespace OutputTypes {
enum OutputTypes {
    NONE = 0,
    STANDARD = 1,
    CT = 2,
    RINGCT = 3,
    DATA = 4,
};
}; // namespace OutputTypes

namespace TransactionTypes {
enum TransactionTypes {
    STANDARD = 0,
    COINBASE = 1,
    COINSTAKE = 2,
};
}; // namespace TransactionTypes

class OutPoint : public btc_base::OutPoint {
  public:
};

class Output : public btc_base::Output {
  public:
    int type() const override { return OutputTypes::STANDARD; };
};

class OutputCT : public bsx::Output {
  public:
    int type() const override { return OutputTypes::CT; };
    // Blinded, the amount is only in the commitment
    int64_t value() const override { return -1; };
    const std::vector<unsigned char> *script() const override { return &m_script; };
    std::vector<unsigned char> *script() override { return &m_script; };
    bool matchScript(const std::vector<unsigned char> &script) override
    {
        return m_script == script;
    };
    using bsx::Output::to_bytes;
    int from_bytes(const unsigned char *data, size_t data_len) override;
    int to_bytes(std::vector<unsigned char> &out, bool append = false) const override
    {
        return to_bytes(out, append, true);
    };
    int to_bytes(std::vector<unsigned char> &out, bool append, bool with_range_proof) const;
    int get_bytes_size() const override { return get_bytes_size(true); };
    int get_bytes_size(bool with_range_proof) const;

    std::array<unsigned char, 33> m_commitment{};
    std::vector<unsigned char> m_data;
    std::vector<unsigned char> m_script;
    std::vector<unsigned char> m_range_proof;
};

class OutputRingCT : public bsx::Output {
  public:
    int type() const override { return OutputTypes::RINGCT; };
    int64_t value() const override { return -1; };
    const std::vector<unsigned char> *script() const override { return nullptr; };
    std::vector<unsigned char> *script() override { return nullptr; };
    bool matchScript(const std::vector<unsigned char> &script) override { return false; };
    using bsx::Output::to_bytes;
    int from_bytes(const unsigned char *data, size_t data_len) override;
    int to_bytes(std::vector<unsigned char> &out, bool append = false) const override
    {
        return to_bytes(out, append, true);
    };
    int to_bytes(std::vector<unsigned char> &out, bool append, bool with_range_proof) const;
    int get_bytes_size() const override { return get_bytes_size(true); };
    int get_bytes_size(bool with_range_proof) const;

    std::array<unsigned char, 33> m_pubkey{};
    std::array<unsigned char, 33> m_commitment{};
    std::vector<unsigned char> m_data;
    std::vector<unsigned char> m_range_proof;
};

class OutputData : public bsx::Output {
  public:
    int type() const override { return OutputTypes::DATA; };
    int from_bytes(const unsigned char *data, size_t data_len) override;
    int to_bytes(std::vector<unsigned char> &out, bool append = false) const override;
    int get_bytes_size() const override;

    std::vector<unsigned char> m_data;
};

class Input : public btc_base::Input {
  public:
    static constexpr uint32_t ANON_MARKER = 0xffffffa0;
    bool isAnon() const { return static_cast<uint32_t>(m_prevout.m_n) == ANON_MARKER; };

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
    std::vector<std::vector<unsigned char>> m_script_data;
};

class Transaction : public btc_base::Transaction {
  public:
    int from_bytes(const unsigned char *data, size_t data_len, bool allow_witness = true) override;
    int to_bytes(std::vector<unsigned char> &out, bool append = false,
                 bool with_witness = true) const override;
    int get_bytes_size(bool with_witness) const override;

    int getTxid(unsigned char *out, bool le = false) const override;
    std::unique_ptr<bsx::Input> makeInput() const override { return std::make_unique<Input>(); };
    std::unique_ptr<bsx::Output> makeOutput() const override { return std::make_unique<Output>(); };
    std::unique_ptr<bsx::Output> makeDataOutput() const { return std::make_unique<OutputData>(); };
    std::unique_ptr<bsx::Output> makeCTOutput() const { return std::make_unique<OutputCT>(); };
    std::unique_ptr<bsx::Output> makeRingCTOutput() const
    {
        return std::make_unique<OutputRingCT>();
    };

    void setVersion(int version) override { m_version = version; };
    void setLocktime(int locktime) override { m_locktime = locktime; };
    int32_t version() const override { return m_version; };
    uint32_t locktime() const override { return m_locktime; };

    int32_t m_version{0};
    uint32_t m_locktime{0};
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
    int get_bytes_size() const override { return 112; };

    int32_t m_version;
    uint8_t m_hash_prev_block[32];
    uint8_t m_hash_merkle_root[32];
    uint8_t m_hash_witness_merkle_root[32];
    uint32_t m_time;
    uint32_t m_bits;
    uint32_t m_nonce;
};

} // namespace part
} // namespace bsx
