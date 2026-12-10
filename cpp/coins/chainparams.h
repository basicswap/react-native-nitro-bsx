/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <string>
#include <uint256.h>
#include <vector>

namespace bsx {

namespace Base58Type {
enum Base58Type {
    PUBKEY_ADDRESS = 0,
    SCRIPT_ADDRESS = 1,
    // Litecoin's second P2SH prefix, the one its wallets encode with
    SCRIPT_ADDRESS2 = 2,
};
} // namespace Base58Type

class ChainParams {
  public:
    enum ChainTypes {
        MAINNET = 1,
        TESTNET = 2,
        REGTEST = 3,
    };
    ChainParams(int chain_type) : m_chain_type(chain_type) {};
    virtual ~ChainParams() {};

    int getBase58Prefix(std::vector<unsigned char> &out, int type) const;
    int getBech32Prefix(std::vector<unsigned char> &out, int type) const;
    int getAddressPrefixType(int &prefix_type, int &prefix_len,
                             const std::vector<unsigned char> &address_data) const;

    int m_chain_type{0};
    std::vector<std::vector<unsigned char>> m_base58Prefixes;
    std::vector<std::vector<unsigned char>> m_bech32Prefixes;
    std::string m_bech32_hrp;
    uint256 m_genesis_hash;
    uint256 m_pow_limit;
    uint256 m_minimum_chainwork;
    uint256 m_assume_valid_hash;
    int m_assume_valid_height{0};
    // The checkpoint block's nBits. Only set where the target can't ease by the
    // min-difficulty rule (mainnet), so the anchor's work can be bounded.
    uint32_t m_assume_valid_bits{0};

    int retargetInterval() const
    {
        return m_pow_target_spacing > 0 ? int(m_pow_target_timespan / m_pow_target_spacing) : 0;
    }
    int64_t m_pow_target_timespan{0};
    int64_t m_pow_target_spacing{0};
    bool m_pow_allow_min_difficulty_blocks{false};
    bool m_pow_no_retargeting{false};
};

} // namespace bsx
