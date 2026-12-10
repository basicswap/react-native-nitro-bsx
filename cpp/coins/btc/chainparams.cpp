/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "chainparams.h"
#include <util/log.h>

namespace bsx {
namespace btc {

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
    m_genesis_hash = uint256S("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
    m_bech32_hrp = "bc";
    m_base58Prefixes.resize(2);
    m_base58Prefixes[Base58Type::PUBKEY_ADDRESS] = {0};
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS] = {5};
    m_pow_limit = uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    m_pow_target_timespan = 14 * 24 * 60 * 60;
    m_pow_target_spacing = 10 * 60;

    // The best chain should have at least this much work.
    m_minimum_chainwork =
        uint256S("0x0000000000000000000000000000000000000001128750f82f4c366153a3a030");
    m_assume_valid_hash =
        uint256S("0x00000000000000000000ccebd6d74d9194d8dcdc1d177c478e094bfad51ba5ac");
    m_assume_valid_height = 938343;
    m_assume_valid_bits = 0x1701F303;
}

void ChainParams::initTestnet()
{
    m_genesis_hash = uint256S("000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943");
    m_bech32_hrp = "tb";
    m_base58Prefixes.resize(2);
    m_base58Prefixes[Base58Type::PUBKEY_ADDRESS] = {111};
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS] = {196};
    m_pow_limit = uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    m_pow_target_timespan = 14 * 24 * 60 * 60;
    m_pow_target_spacing = 10 * 60;
    m_pow_allow_min_difficulty_blocks = true;

    // The best chain should have at least this much work.
    m_minimum_chainwork =
        uint256S("0x0000000000000000000000000000000000000000000017dde1c649f3708d14b6");
    m_assume_valid_hash =
        uint256S("0x000000007a61e4230b28ac5cb6b5e5a0130de37ac1faf2f8987d2fa6505b67f4");
    m_assume_valid_height = 4842348;
}

void ChainParams::initRegtest()
{
    m_genesis_hash = uint256S("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206");
    m_bech32_hrp = "bcrt";
    m_base58Prefixes.resize(2);
    m_base58Prefixes[Base58Type::PUBKEY_ADDRESS] = {111};
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS] = {196};
    m_pow_limit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    m_pow_target_timespan = 24 * 60 * 60;
    m_pow_target_spacing = 10 * 60;
    m_pow_allow_min_difficulty_blocks = true;
    m_pow_no_retargeting = true;
}

} // namespace btc
} // namespace bsx
