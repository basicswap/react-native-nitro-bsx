/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "block_index.h"

namespace bsx {

std::string BlockIndex::getHashHex() const
{
    if (!m_pblock_hash) {
        return "not set";
    }
    return m_pblock_hash->ToString();
}

const unsigned char *BlockIndex::getMerkleRoot() const
{
    if (!m_header) {
        return nullptr;
    }
    return m_header->getMerkleRoot();
}

int64_t BlockIndex::getBlockTime() const
{
    if (!m_header) {
        return -1;
    }
    return m_header->getBlockTime();
}

} // namespace bsx
