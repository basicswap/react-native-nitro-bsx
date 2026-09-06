/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <uint256.h>

#include <functional>
#include <vector>

namespace bsx {

static constexpr size_t MAX_MERKLE_BRANCH = 30;

// Refuses inner nodes is_tx accepts (CVE-2017-12842) and self-paired right children (CVE-2012-2459)
int hash_merkle_root(uint256 &out, const std::vector<uint256> &hashes, const uint256 &txid,
                     int tx_pos, const std::function<bool(const unsigned char *, size_t)> &is_tx);

} // namespace bsx
