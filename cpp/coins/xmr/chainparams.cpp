/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "chainparams.h"

#include "cryptonote_config.h"

#include <util/log.h>

namespace bsx {
namespace xmr {

ChainParams::ChainParams(int chain_type) : bsx::ChainParams(chain_type)
{
    if (chain_type != MAINNET && chain_type != TESTNET && chain_type != REGTEST) {
        LOGE("Unknown chain type %d", chain_type);
        return;
    }
    // bsx's XMR testnet and regtest take mainnet's prefixes too
    m_address_prefix = config::CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX;
    m_integrated_address_prefix = config::CRYPTONOTE_PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX;
    m_subaddress_prefix = config::CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX;
    m_pow_target_spacing = DIFFICULTY_TARGET_V2;
}

} // namespace xmr
} // namespace bsx
