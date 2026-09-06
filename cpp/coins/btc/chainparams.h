/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <coins/chainparams.h>
#include <uint256.h>

namespace bsx {
namespace btc {

class ChainParams : public bsx::ChainParams {
  public:
    ChainParams(int chain_type);

    void initMainnet();
    void initTestnet();
    void initRegtest();
};

} // namespace btc
} // namespace bsx
