/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "coins/btc/chainparams.h"
#include "coins/btc_base/interface.h"
#include "coins/btc_base/psbt.h"

namespace bsx {
namespace btc {

class Interface : public btc_base::Interface {
  public:
    Interface(BSXContext *context, int chain_type,
              std::unique_ptr<bsx::ChainParams> chain_params = nullptr)
        : btc_base::Interface(context, chain_type,
                              chain_params ? std::move(chain_params)
                                           : std::make_unique<btc::ChainParams>(chain_type)) {};
    int coinType() const override { return Coins::BTC; };
    int txVersion() const override { return 2; };
    int witnessScaleFactor() const override { return 4; };
    int makePsbt(std::vector<unsigned char> &out, const bsx::Transaction &tx,
                 const std::map<int, bsx::SwapInput> &prevouts) const override
    {
        return btc_base::makePsbtV2(out, tx, prevouts);
    }
    const char *coinTicker() const override { return "BTC"; }
    uint32_t mainnetSlip44() const override { return 0; }
    // Core 30 lowered the default minrelaytxfee to 100.
    int64_t minFeeRate() const override { return 100; }
};

} // namespace btc
} // namespace bsx
