/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "wallet/xmr/fee.h"

#include <algorithm>
#include <cstring>

namespace bsx {
namespace xmr {

namespace {

constexpr size_t BACKLOG_ENTRY_SIZE = 24;
constexpr size_t RECENT_BLOCKS = 10;

} // namespace

// A fee rate or mask above MAX_FEE_PER_BYTE is not a fee estimate; it is a
// daemon that is wrong or hostile, and arithmetic on it would wrap.
bool feeEstimateSane(const FeeEstimate &estimate)
{
    if (estimate.fees.empty() || estimate.quantization_mask == 0 ||
        estimate.quantization_mask > MAX_FEE_PER_BYTE) {
        return false;
    }
    for (const uint64_t fee : estimate.fees) {
        if (fee > MAX_FEE_PER_BYTE) {
            return false;
        }
    }
    return true;
}

uint64_t feeFromWeight(uint64_t base_fee, uint64_t weight, uint64_t quantization_mask)
{
    if (quantization_mask == 0) {
        quantization_mask = 1;
    }
    // Saturate instead of wrapping: a fee that cannot be represented is
    // reported as the largest one, which every caller treats as too much.
    uint64_t fee = 0;
    if (base_fee != 0 && weight > MAX_FEE / base_fee) {
        return MAX_FEE;
    }
    fee = weight * base_fee;
    if (fee > MAX_FEE - quantization_mask) {
        return MAX_FEE;
    }
    fee = (fee + quantization_mask - 1) / quantization_mask * quantization_mask;
    return fee > MAX_FEE ? MAX_FEE : fee;
}

bool mergeFeeEstimates(FeeEstimate &merged, const std::vector<FeeEstimate> &estimates)
{
    merged = FeeEstimate();
    if (estimates.empty()) {
        return false;
    }
    size_t tiers = estimates.front().fees.size();
    for (const FeeEstimate &estimate : estimates) {
        tiers = std::min(tiers, estimate.fees.size());
        merged.quantization_mask = std::max(merged.quantization_mask, estimate.quantization_mask);
    }
    bool disputed = false;
    merged.fees.resize(tiers);
    for (size_t i = 0; i < tiers; ++i) {
        uint64_t lower = estimates.front().fees[i];
        uint64_t higher = lower;
        for (const FeeEstimate &estimate : estimates) {
            lower = std::min(lower, estimate.fees[i]);
            higher = std::max(higher, estimate.fees[i]);
        }
        // Every tier is within MAX_FEE_PER_BYTE, so the product cannot wrap
        const uint64_t bound = lower * FEE_DISPUTE_RATIO;
        if (higher > bound) {
            disputed = true;
        }
        merged.fees[i] = std::min(higher, bound);
    }
    return disputed;
}

void floorFees(FeeEstimate &estimate)
{
    for (uint64_t &fee : estimate.fees) {
        fee = std::max(fee, RELAY_FLOOR_PER_BYTE);
    }
}

int baseFee(uint64_t &base_fee, const FeeEstimate &estimate, uint32_t priority)
{
    if (priority == 0) {
        priority = 1;
    } else if (priority > 4) {
        priority = 4;
    }
    --priority;
    if (priority >= estimate.fees.size() || estimate.fees[priority] == 0) {
        return 1;
    }
    base_fee = estimate.fees[priority];
    return 0;
}

uint32_t adjustPriority(uint32_t priority, const FeeEstimate &estimate,
                        const std::vector<BacklogEntry> &backlog, uint64_t block_weight_limit,
                        const std::vector<uint64_t> &recent_block_weights)
{
    if (priority != 0) {
        return priority;
    }
    uint64_t base_fee = 0;
    const uint64_t full_reward_zone = block_weight_limit / 2;
    if (0 != baseFee(base_fee, estimate, 1) || full_reward_zone == 0) {
        return 1;
    }

    const double fee_level = (double)base_fee;
    uint64_t weight_at_level = 0;
    for (const auto &entry : backlog) {
        if (entry.weight == 0) {
            continue;
        }
        if (entry.fee / (double)entry.weight >= fee_level) {
            weight_at_level += entry.weight;
        }
    }
    if (weight_at_level / full_reward_zone > 0) {
        return 2;
    }

    if (recent_block_weights.size() != RECENT_BLOCKS) {
        return 1;
    }
    uint64_t block_weight_sum = 0;
    for (const uint64_t weight : recent_block_weights) {
        block_weight_sum += weight;
    }
    const uint64_t P = 100 * block_weight_sum / (RECENT_BLOCKS * full_reward_zone);
    return P > 80 ? 2 : 1;
}

uint64_t fractionalThreshold(uint64_t base_fee)
{
    const uint64_t one = estimateTxWeight(1, 2, 0), two = estimateTxWeight(2, 2, 0);
    return base_fee * (two - one);
}

int parseBacklog(std::vector<BacklogEntry> &backlog, const std::vector<unsigned char> &blob)
{
    backlog.clear();
    if (blob.size() % BACKLOG_ENTRY_SIZE != 0) {
        return 1;
    }
    for (size_t i = 0; i < blob.size(); i += BACKLOG_ENTRY_SIZE) {
        BacklogEntry entry;
        for (int b = 7; b >= 0; --b) {
            entry.weight = (entry.weight << 8) | blob[i + b];
            entry.fee = (entry.fee << 8) | blob[i + 8 + b];
        }
        backlog.push_back(entry);
    }
    return 0;
}

} // namespace xmr
} // namespace bsx
