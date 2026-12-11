/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <coins/chainparams.h>

namespace bsx {
namespace part {

namespace Base58Type {
enum Base58Type {
    PUBKEY_ADDRESS = 0,
    SCRIPT_ADDRESS,
    SECRET_KEY,
    EXT_PUBLIC_KEY,
    EXT_SECRET_KEY,
    STEALTH_ADDRESS,
    EXT_KEY_HASH,
    EXT_ACC_HASH,
    EXT_PUBLIC_KEY_BTC,
    EXT_SECRET_KEY_BTC,
    PUBKEY_ADDRESS_256,
    SCRIPT_ADDRESS_256,
    STAKE_ONLY_PKADDR,
};
} // namespace Base58Type

class ChainParams : public bsx::ChainParams {
  public:
    ChainParams(int chain_type);

    void initMainnet();
    void initTestnet();
    void initRegtest();

    std::vector<unsigned char> m_stealth_prefix;
    std::string m_stealth_hrp;
    int m_stake_min_confirmations{225};
    uint256 m_pow_limit;
    int64_t m_target_spacing{120};
    int64_t m_target_timespan{24 * 60};
    int m_last_import_height{68};
    uint32_t m_stake_timestamp_mask{15};
};

} // namespace part
} // namespace bsx
