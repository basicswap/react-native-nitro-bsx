/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "arith_uint256.h"
#include "coins/primitives.h"
#include "uint256.h"

namespace bsx {

class BlockIndex {
  public:
    std::string getHashHex() const;
    const unsigned char *getMerkleRoot() const;
    int64_t getBlockTime() const;

    //! pointer to the hash of the block, if any
    const uint256 *m_pblock_hash{nullptr};
    //! pointer to the index of the predecessor of this block
    BlockIndex *m_prev{nullptr};

    //! height of the entry in the chain. The genesis block has height 0
    int m_height{0};
    //! (memory only) Total amount of work (expected number of hashes) in the chain up to and
    //! including this block
    arith_uint256 m_chain_work{};
    //! (memory only) Stake modifier, once the block's stake proof has been checked
    uint256 m_stake_modifier{};

    std::shared_ptr<bsx::BlockHeader> m_header;
};

} // namespace bsx
