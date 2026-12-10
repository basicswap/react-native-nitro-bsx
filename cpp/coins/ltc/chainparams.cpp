/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "chainparams.h"
#include <util/log.h>

namespace bsx {
namespace ltc {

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
    m_genesis_hash = uint256S("12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2");
    m_bech32_hrp = "ltc";
    m_base58Prefixes.resize(3);
    m_base58Prefixes[Base58Type::PUBKEY_ADDRESS] = {48};
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS] = {5};
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS2] = {50};
    m_pow_limit = uint256S("00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    m_pow_target_timespan = 84 * 60 * 60;
    m_pow_target_spacing = 150;

    // The best chain should have at least this much work.
    m_minimum_chainwork =
        uint256S("0x00000000000000000000000000000000000000000000146878abee06fa883e0a");
    m_assume_valid_hash =
        uint256S("0x80cdb35c080484df5bf384b311fde3c4694d3405765bc0f596e9eb369ff286e5");
    m_assume_valid_height = 2772730;
    m_assume_valid_bits = 0x1965865B;
}

void ChainParams::initTestnet()
{
    m_genesis_hash = uint256S("4966625a4b2851d9fdee139e56211a0d88575f59ed816ff5e6a63deb4e3e29a0");
    m_bech32_hrp = "tltc";
    m_base58Prefixes.resize(3);
    m_base58Prefixes[Base58Type::PUBKEY_ADDRESS] = {111};
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS] = {196};
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS2] = {58};
    m_pow_limit = uint256S("00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    m_pow_target_timespan = 84 * 60 * 60;
    m_pow_target_spacing = 150;
    m_pow_allow_min_difficulty_blocks = true;

    // The best chain should have at least this much work.
    m_minimum_chainwork =
        uint256S("0x000000000000000000000000000000000000000000000000004260a1758f04aa");
    m_assume_valid_hash =
        uint256S("0x4a280c0e150e3b74ebe19618e6394548c8a39d5549fd9941b9c431c73822fbd5");
    m_assume_valid_height = 1737876;
}

void ChainParams::initRegtest()
{
    m_genesis_hash = uint256S("530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9");
    m_bech32_hrp = "rltc";
    m_base58Prefixes.resize(3);
    m_base58Prefixes[Base58Type::PUBKEY_ADDRESS] = {111};
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS] = {196};
    m_base58Prefixes[Base58Type::SCRIPT_ADDRESS2] = {58};
    m_pow_limit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    m_pow_target_timespan = 84 * 60 * 60;
    m_pow_target_spacing = 150;
    m_pow_allow_min_difficulty_blocks = true;
    m_pow_no_retargeting = true;
}

} // namespace ltc
} // namespace bsx
