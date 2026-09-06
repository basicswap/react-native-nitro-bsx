/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "uint256.h"

#include <memory>
#include <stdexcept>
#include <vector>

namespace bsx {

class Writeable {
  public:
    virtual ~Writeable() {}
    virtual int from_bytes(const unsigned char *data, size_t data_len) = 0;
    virtual int to_bytes(std::vector<unsigned char> &out, bool append = false) const = 0;
    virtual int to_bytes(unsigned char *data, size_t data_len) const
    {
        assert(false);
        return -1;
    };
    virtual int get_bytes_size() const = 0;
};

class OutPoint : public Writeable {
  public:
    virtual const unsigned char *txid() const = 0;
    virtual unsigned char *txid_data() = 0;
    virtual int vout() const = 0;
    virtual void setVout(int n) = 0;
};

class Output : public Writeable {
  public:
    virtual int type() const = 0;
    virtual int64_t value() const
    {
        assert(false);
        return -1;
    };
    virtual void setValue(int64_t value) { assert(false); };
    virtual const std::vector<unsigned char> *script() const
    {
        assert(false);
        return nullptr;
    };
    virtual std::vector<unsigned char> *script()
    {
        assert(false);
        return nullptr;
    };
    virtual bool matchScript(const std::vector<unsigned char> &script)
    {
        assert(false);
        return false;
    };
};

class Input : public Writeable {
  public:
    virtual int setPrevout(const std::vector<unsigned char> &txid, int n) = 0;
    virtual int setPrevout(const OutPoint *op) = 0;
    virtual void setSequence(uint32_t sequence) = 0;
    virtual uint32_t sequence() const = 0;
    virtual int setWitnessData(const std::vector<std::vector<unsigned char>> &script_witness) = 0;
    virtual int getWitnessData(std::vector<std::vector<unsigned char>> &script_witness) = 0;
    virtual const std::vector<std::vector<unsigned char>> *pWitnessData() const = 0;
    virtual const unsigned char *txid() const = 0;
    virtual int vout() const = 0;
    virtual bool matchScript(const std::vector<unsigned char> &script) = 0;
    virtual bool matchPrevout(const OutPoint *op) const = 0;
};

class SwapInput {
  public:
    std::shared_ptr<OutPoint> m_outpoint;
    std::shared_ptr<Output> m_output;
};

class Transaction {
  public:
    virtual ~Transaction() {};
    /**
     * Set transaction from data
     * @return bytes read, < 0 for error
     */
    virtual int from_bytes(const unsigned char *data, size_t data_len,
                           bool allow_witness = true) = 0;
    virtual int to_bytes(std::vector<unsigned char> &out, bool append = false,
                         bool with_witness = true) const = 0;
    virtual int to_bytes(unsigned char *data, size_t data_len, bool with_witness = true) const = 0;
    virtual int get_bytes_size(bool with_witness = true) const = 0;

    virtual int getTxid(unsigned char *out, bool le = false) const = 0;
    virtual std::unique_ptr<Input> makeInput() const = 0;
    virtual std::unique_ptr<Output> makeOutput() const = 0;

    virtual void setVersion(int version) {};
    virtual void setLocktime(int locktime) {};
    virtual int32_t version() const = 0;
    virtual uint32_t locktime() const = 0;

    std::vector<std::unique_ptr<Input>> m_vin;
    std::vector<std::unique_ptr<Output>> m_vout;
};

class BlockHeader : public Writeable {
  public:
    virtual int64_t getBlockTime() const = 0;
    virtual int getBlockHash(uint256 &block_hash) const = 0;
    virtual const uint8_t *getPrevHash() const = 0;
    virtual const unsigned char *getMerkleRoot() const = 0;
    virtual uint32_t getBits() const = 0;
    uint256 getHash() const
    {
        uint256 block_hash;
        getBlockHash(block_hash);
        return block_hash;
    };
};

} // namespace bsx
