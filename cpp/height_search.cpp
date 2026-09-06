/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "height_search.h"

#include <set>

namespace bsx {

namespace {
constexpr uint64_t SEARCH_BUFFER_SECONDS = 2 * 24 * 60 * 60;
constexpr uint64_t SEARCH_MIN_RANGE = 2 * 24 * 30;

void finish(HeightSearch &search, uint64_t height)
{
    search.m_result.m_state = ViewKeySearchStates::FOUND;
    search.m_result.m_height = height;
}
} // namespace

std::vector<uint64_t> stepHeightSearch(HeightSearch &search)
{
    while (search.m_result.m_state == ViewKeySearchStates::SEARCHING) {
        const uint64_t mid = (search.m_min + search.m_max) / 2;
        std::set<uint64_t> needed;
        for (const uint64_t height : {search.m_min, mid, search.m_max}) {
            if (!search.m_timestamps.count(height)) {
                needed.insert(height);
            }
        }
        if (!needed.empty()) {
            return std::vector<uint64_t>(needed.begin(), needed.end());
        }
        const uint64_t at_min = search.m_timestamps[search.m_min];
        const uint64_t at_mid = search.m_timestamps[mid];
        const uint64_t at_max = search.m_timestamps[search.m_max];
        if (!(at_min <= at_mid && at_mid <= at_max)) {
            finish(search, search.m_min);
            break;
        }
        if (search.m_target > at_max) {
            search.m_result.m_state = ViewKeySearchStates::FAILED;
            search.m_result.m_error = "the date is after the chain's tip";
            break;
        }
        if (search.m_target <= at_min + SEARCH_BUFFER_SECONDS) {
            finish(search, search.m_min);
            break;
        }
        if (search.m_target <= at_mid) {
            search.m_max = mid;
        } else {
            search.m_min = mid;
        }
        if (search.m_max - search.m_min <= SEARCH_MIN_RANGE) {
            finish(search, search.m_min);
            break;
        }
    }
    return {};
}

} // namespace bsx
