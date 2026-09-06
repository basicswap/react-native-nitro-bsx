/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "coins/xmr/tx.h"

#include <climits>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace bsx {
namespace xmr {

// get_fee_estimate's tiers (piconero per byte, lowest first) and quantization mask.
struct FeeEstimate {
    std::vector<uint64_t> fees;
    uint64_t quantization_mask{1};
};

struct BacklogEntry {
    uint64_t weight{0};
    uint64_t fee{0};
};

// The most a fee may come to: half of int64's range, so twice a fee still
// fits the signed amounts the module keeps.  feeFromWeight saturates here.
constexpr uint64_t MAX_FEE = uint64_t(INT64_MAX) / 2;
// The most a tier (piconero per byte) or the quantization mask may be; see parseFeeEstimate.
// 100000000 piconero per byte is 0.0001 XMR per byte: twenty-five times
// the highest tier the network has reported, and 0.2 XMR for a 2 kB tx.
constexpr uint64_t MAX_FEE_PER_BYTE = 100000000ULL;

// Whether a daemon's estimate is within the bounds above and has a tier.
bool feeEstimateSane(const FeeEstimate &estimate);
// weight * base_fee rounded up to the mask, saturating at MAX_FEE.
uint64_t feeFromWeight(uint64_t base_fee, uint64_t weight, uint64_t quantization_mask);
// Honest daemons on one network differ by a block of weight median, never by a multiple
constexpr uint64_t FEE_DISPUTE_RATIO = 2;
// Each tier at the highest of the estimates, capped at FEE_DISPUTE_RATIO times the lowest, the
// mask at the highest: an over-reporting daemon costs at most the ratio, and an under-reporting
// one is held up by floorFees.  Returns whether a tier was capped.
bool mergeFeeEstimates(FeeEstimate &merged, const std::vector<FeeEstimate> &estimates);
// monerod's get_dynamic_base_fee at the tail reward (0.6 XMR) and the smallest median (300000):
// the most it can require per byte, while the reward is the tail's
constexpr uint64_t RELAY_FLOOR_PER_BYTE = 600000000000ULL * 3000 / 300000 / 300000 * 19 / 20;
void floorFees(FeeEstimate &estimate);
// wallet2's get_base_fee under the 2021 scaling, which falls back to FEE_PER_BYTE where this fails.
int baseFee(uint64_t &base_fee, const FeeEstimate &estimate, uint32_t priority);
// wallet2's adjust_priority with its defaults: priority 0 becomes 1, or 2 when busy.
uint32_t adjustPriority(uint32_t priority, const FeeEstimate &estimate,
                        const std::vector<BacklogEntry> &backlog, uint64_t block_weight_limit,
                        const std::vector<uint64_t> &recent_block_weights);
// Below this an output costs more to spend than it holds, and wallet2 never spends it.
uint64_t fractionalThreshold(uint64_t base_fee);
int parseBacklog(std::vector<BacklogEntry> &backlog, const std::vector<unsigned char> &blob);

} // namespace xmr
} // namespace bsx
