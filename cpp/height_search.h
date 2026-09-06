/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "view_key_chain.h"

#include <cstdint>
#include <map>
#include <vector>

namespace bsx {

// wallet2's get_blockchain_height_by_date over any chain's block times
struct HeightSearch {
    ViewKeyHeightSearch m_result;
    uint64_t m_target{0};
    uint64_t m_min{0};
    uint64_t m_max{0};
    std::map<uint64_t, uint64_t> m_timestamps;
};

// The heights whose block times the next step needs; none once the search has ended
std::vector<uint64_t> stepHeightSearch(HeightSearch &search);

} // namespace bsx
