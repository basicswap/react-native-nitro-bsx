/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "chainparams.h"
#include <util/log.h>

namespace bsx {
namespace part {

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
    m_genesis_hash = uint256S("0000ee0784c195317ac95623e22fddb8c7b8825dc3998e0bb924d66866eccf4c");
    m_bech32_hrp = "pw";
    m_pow_limit = uint256S("000000000000bfffffffffffffffffffffffffffffffffffffffffffffffffff");

    m_base58Prefixes.resize(2);
    m_base58Prefixes[Base58Type::PUBKEY_ADDRESS] = {0x38}; // P
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS] = {0x3c};

    m_bech32Prefixes.resize(2);
    m_bech32Prefixes[Base58Type::PUBKEY_ADDRESS] = {'p', 'h'};
    m_bech32Prefixes[Base58Type::SCRIPT_ADDRESS] = {'p', 'r'};
    m_stealth_prefix = {0x14};
    m_stealth_hrp = "ps";

    // The best chain should have at least this much work.
    m_minimum_chainwork =
        uint256S("0x000000000000000000000000000000000000000000000229f50f635d1cac504d");
    m_assume_valid_hash =
        uint256S("0x6227f3f2adab9b0e850aec49c0bf9b9ead61d4107d3c05dbb377001fd84a26f5");
    m_assume_valid_height = 2180600;
}

void ChainParams::initTestnet()
{
    m_genesis_hash = uint256S("0000594ada5310b367443ee0afd4fa3d0bbd5850ea4e33cdc7d6a904a7ec7c90");
    m_bech32_hrp = "tpw";
    m_pow_limit = uint256S("000000000005ffffffffffffffffffffffffffffffffffffffffffffffffffff");

    m_base58Prefixes.resize(2);
    m_base58Prefixes[Base58Type::PUBKEY_ADDRESS] = {0x76}; // p
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS] = {0x7a};

    m_bech32Prefixes.resize(2);
    m_bech32Prefixes[Base58Type::PUBKEY_ADDRESS] = {'t', 'p', 'h'};
    m_bech32Prefixes[Base58Type::SCRIPT_ADDRESS] = {'t', 'p', 'r'};
    m_stealth_prefix = {0x15};
    m_stealth_hrp = "tps";

    // The best chain should have at least this much work.
    m_minimum_chainwork =
        uint256S("0x00000000000000000000000000000000000000000000003be3fe99722e8da275");
    m_assume_valid_hash =
        uint256S("0xda190768a53b88972ff4d6711e1c6c3c5d3c78925aabdc3330c5a54510b648e2");
    m_assume_valid_height = 1908295;
}

void ChainParams::initRegtest()
{
    m_genesis_hash = uint256S("6cd174536c0ada5bfa3b8fde16b98ae508fff6586f2ee24cf866867098f25907");
    m_bech32_hrp = "rtpw";
    m_stake_min_confirmations = 12;
    m_pow_limit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    m_target_spacing = 5;
    m_target_timespan = 16 * 60;
    m_last_import_height = 0;
    m_stake_timestamp_mask = 0;

    m_base58Prefixes.resize(2);
    m_base58Prefixes[Base58Type::PUBKEY_ADDRESS] = {0x76}; // p
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS] = {0x7a};

    m_bech32Prefixes.resize(2);
    m_bech32Prefixes[Base58Type::PUBKEY_ADDRESS] = {'t', 'p', 'h'};
    m_bech32Prefixes[Base58Type::SCRIPT_ADDRESS] = {'t', 'p', 'r'};
    m_stealth_prefix = {0x15};
    m_stealth_hrp = "tps";
}

} // namespace part
} // namespace bsx
