/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "coins/registry.h"

#include "coin_config.h"
#include "coins/types.h"

#if BSX_COIN_BTC
#include "coins/btc/interface.h"
#endif
#if BSX_COIN_LTC
#include "coins/ltc/ltc.h"
#endif
#if BSX_COIN_PART
#include "coins/part/part.h"
#endif
#if BSX_COIN_FIRO
#include "coins/firo/firo.h"
#endif
#if BSX_COIN_XMR
#include "coins/xmr/xmr.h"
#endif

namespace bsx {

static const CoinDescriptor coin_descriptors[] = {
#if BSX_COIN_PART
    {Coins::PART, []() -> std::shared_ptr<OutPoint> { return std::make_shared<part::OutPoint>(); },
     []() -> std::shared_ptr<Output> { return std::make_shared<part::Output>(); },
     [](BSXContext *context, int chain_type) -> std::shared_ptr<CoinInterface> {
         return std::make_shared<part::Interface>(context, chain_type);
     }},
#endif
#if BSX_COIN_BTC
    {Coins::BTC,
     []() -> std::shared_ptr<OutPoint> { return std::make_shared<btc_base::OutPoint>(); },
     []() -> std::shared_ptr<Output> { return std::make_shared<btc_base::Output>(); },
     [](BSXContext *context, int chain_type) -> std::shared_ptr<CoinInterface> {
         return std::make_shared<btc::Interface>(context, chain_type);
     }},
#endif
#if BSX_COIN_LTC
    {Coins::LTC, []() -> std::shared_ptr<OutPoint> { return std::make_shared<ltc::OutPoint>(); },
     []() -> std::shared_ptr<Output> { return std::make_shared<ltc::Output>(); },
     [](BSXContext *context, int chain_type) -> std::shared_ptr<CoinInterface> {
         return std::make_shared<ltc::Interface>(context, chain_type);
     }},
#endif
#if BSX_COIN_FIRO
    {Coins::FIRO,
     []() -> std::shared_ptr<OutPoint> { return std::make_shared<btc_base::OutPoint>(); },
     []() -> std::shared_ptr<Output> { return std::make_shared<btc_base::Output>(); },
     [](BSXContext *context, int chain_type) -> std::shared_ptr<CoinInterface> {
         return std::make_shared<firo::Interface>(context, chain_type);
     }},
#endif
#if BSX_COIN_XMR
    {Coins::XMR, []() -> std::shared_ptr<OutPoint> { return nullptr; },
     []() -> std::shared_ptr<Output> { return nullptr; },
     [](BSXContext *context, int chain_type) -> std::shared_ptr<CoinInterface> {
         return std::make_shared<xmr::Interface>(context, chain_type);
     }},
#endif
};

const CoinDescriptor *coinDescriptor(int coin_type)
{
    for (const auto &descriptor : coin_descriptors) {
        if (descriptor.coin_type == coin_type) {
            return &descriptor;
        }
    }
    return nullptr;
}

std::vector<int> compiledCoins()
{
    std::vector<int> out;
    for (const auto &descriptor : coin_descriptors) {
        out.push_back(descriptor.coin_type);
    }
    return out;
}

std::shared_ptr<OutPoint> makeOutpoint(int coin_type)
{
    const CoinDescriptor *descriptor = coinDescriptor(coin_type);
    return descriptor ? descriptor->make_outpoint() : nullptr;
}

std::shared_ptr<Output> makeOutput(int coin_type)
{
    const CoinDescriptor *descriptor = coinDescriptor(coin_type);
    return descriptor ? descriptor->make_output() : nullptr;
}

} // namespace bsx
