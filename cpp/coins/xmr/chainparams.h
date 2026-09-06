/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <coins/chainparams.h>

#include <cstdint>

namespace bsx {
namespace xmr {

class ChainParams : public bsx::ChainParams {
  public:
    ChainParams(int chain_type);

    uint64_t m_address_prefix{0};
    uint64_t m_integrated_address_prefix{0};
    uint64_t m_subaddress_prefix{0};
};

} // namespace xmr
} // namespace bsx
