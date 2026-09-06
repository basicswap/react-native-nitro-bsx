/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "coins/primitives.h"

#include <memory>
#include <vector>

namespace bsx {

class BSXContext;
class CoinInterface;

struct CoinDescriptor {
    int coin_type;
    std::shared_ptr<OutPoint> (*make_outpoint)();
    std::shared_ptr<Output> (*make_output)();
    std::shared_ptr<CoinInterface> (*make_interface)(BSXContext *context, int chain_type);
};

/** Null for a coin not built in, which the caller must fail on. */
const CoinDescriptor *coinDescriptor(int coin_type);
/** The coin types this build implements, in registry order. */
std::vector<int> compiledCoins();

std::shared_ptr<OutPoint> makeOutpoint(int coin_type);
std::shared_ptr<Output> makeOutput(int coin_type);

} // namespace bsx
