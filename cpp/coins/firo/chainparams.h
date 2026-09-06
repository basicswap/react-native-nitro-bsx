/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <coins/chainparams.h>

namespace bsx {
namespace firo {

class ChainParams : public bsx::ChainParams {
  public:
    ChainParams(int chain_type);

    void initMainnet();
    void initTestnet();
    void initRegtest();

    int64_t m_progpow_start_time{0};
};

} // namespace firo
} // namespace bsx
