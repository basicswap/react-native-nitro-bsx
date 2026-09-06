/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "chainparams.h"
#include <util/log.h>

namespace bsx {
namespace firo {

ChainParams::ChainParams(int chain_type) : bsx::ChainParams(chain_type)
{
    if (chain_type == MAINNET) {
        initMainnet();
    } else if (chain_type == TESTNET) {
        initTestnet();
    } else if (chain_type == REGTEST) {
        initRegtest();
    } else {
        LOGE("Unknown chain type %d", chain_type);
    }
}

void ChainParams::initMainnet()
{
    m_genesis_hash = uint256S("4381deb85b1b2c9843c222944b616d997516dcbd6a964e1eaf0def0830695233");
    m_base58Prefixes.resize(2);
    m_base58Prefixes[Base58Type::PUBKEY_ADDRESS] = {82};
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS] = {7};
    m_progpow_start_time = 1635228000;
}

void ChainParams::initTestnet()
{
    m_genesis_hash = uint256S("aa22adcc12becaf436027ffe62a8fb21b234c58c23865291e5dc52cf53f64fca");
    m_base58Prefixes.resize(2);
    m_base58Prefixes[Base58Type::PUBKEY_ADDRESS] = {65};
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS] = {178};
    m_progpow_start_time = 1630069200;
}

void ChainParams::initRegtest()
{
    m_genesis_hash = uint256S("a42b98f04cc2916e8adfb5d9db8a2227c4629bc205748ed2f33180b636ee885b");
    m_base58Prefixes.resize(2);
    m_base58Prefixes[Base58Type::PUBKEY_ADDRESS] = {65};
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS] = {178};
    m_progpow_start_time = 2147483647;
}

} // namespace firo
} // namespace bsx
