/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <coins/btc_base/interface.h>
#include <coins/ltc/chainparams.h>
#include <coins/ltc/primitives.h>

namespace bsx {
class BSXContext;
namespace ltc {

class OutPoint : public btc_base::OutPoint {
  public:
};

class Output : public btc_base::Output {
  public:
};

class Input : public btc_base::Input {
  public:
};

class Transaction : public btc_base::Transaction {
  public:
    static constexpr unsigned char MWEB_FLAG = 0x08;

    std::unique_ptr<bsx::Input> makeInput() const override { return std::make_unique<Input>(); };
    std::unique_ptr<bsx::Output> makeOutput() const override { return std::make_unique<Output>(); };

    // The block's integrating tx, whose MWEB body is empty; it pays the peg-outs
    bool m_hogex{false};

  protected:
    int readExtension(unsigned char flags, const unsigned char *data, size_t &o,
                      size_t data_len) override;
    unsigned char extensionFlags() const override { return m_hogex ? MWEB_FLAG : 0; }
    void writeExtension(std::vector<unsigned char> &out) const override;
    int extensionSize() const override { return m_hogex ? 1 : 0; }
};

class Interface : public btc_base::Interface {
  public:
    Interface(BSXContext *context, int chain_type,
              std::unique_ptr<bsx::ChainParams> chain_params = nullptr)
        : btc_base::Interface(context, chain_type,
                              chain_params ? std::move(chain_params)
                                           : std::make_unique<ltc::ChainParams>(chain_type)) {};
    int coinType() const override { return Coins::LTC; };
    int txVersion() const override { return 2; };
    int witnessScaleFactor() const override { return 4; };
    int64_t dustRelayFee() const override { return 30000; }
    int makePsbt(std::vector<unsigned char> &out, const bsx::Transaction &tx,
                 const std::map<int, bsx::SwapInput> &prevouts) const override;
    int64_t MaxMoney() const override { return 84000000 * Coin(); }
    const char *coinTicker() const override { return "LTC"; }
    uint32_t mainnetSlip44() const override { return 2; }

    std::shared_ptr<bsx::Transaction> getTransaction() const override
    {
        auto tx = static_pointer_cast<bsx::Transaction>(std::make_shared<Transaction>());
        tx->setVersion(txVersion());
        return tx;
    }
    std::shared_ptr<bsx::BlockHeader> getBlockHeader() const override
    {
        return static_pointer_cast<bsx::BlockHeader>(std::make_shared<BlockHeader>());
    }

  protected:
    int retargetLookback(int height) const override;
    bool retargetShiftsNearLimit() const override { return true; }

  private:
    bool checkBlockHeader(int height, std::shared_ptr<bsx::BlockHeader> header) const override;
};

} // namespace ltc
} // namespace bsx
