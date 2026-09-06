// Copyright (c) 2026 The Basicswap developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or http://www.opensource.org/licenses/mit-license.php.

#ifndef BSX_COINS_PART_STAKE_H
#define BSX_COINS_PART_STAKE_H

#include "uint256.h"

#include <array>
#include <cstdint>
#include <deque>
#include <functional>
#include <vector>

namespace bsx {
class BSXContext;

namespace part {
class ChainParams;

// One pending node per level of a duplicate-last tree; bit k of length set means level k holds one
class MerkleFrontier {
  public:
    int fromNodes(uint64_t length, const std::vector<unsigned char> &nodes);
    void append(const unsigned char *hash);
    int root(unsigned char *out) const;
    std::vector<unsigned char> nodes() const;
    uint64_t length() const { return m_length; };

  private:
    uint64_t m_length{0};
    std::vector<std::array<unsigned char, 32>> m_pending;
};

struct StakeState {
    int height{-1};
    uint256 block_hash;
    uint256 modifier;
    MerkleFrontier frontier;
};

class StakeHistory {
  public:
    static constexpr size_t MAX_ENTRIES = 100;
    void push(const StakeState &state);
    void clear() { m_entries.clear(); };
    size_t size() const { return m_entries.size(); };
    const StakeState &oldest() const { return m_entries.front(); };
    const StakeState &newest() const { return m_entries.back(); };
    bool contains(int height, const uint256 &block_hash) const;
    // Drops entries whose block left the best chain; false when none is left
    bool rewind(StakeState &out, const std::function<bool(int, const uint256 &)> &on_best_chain);
    std::vector<unsigned char> toBytes() const;
    int fromBytes(const std::vector<unsigned char> &data);

  private:
    std::deque<StakeState> m_entries;
};

void stakeModifier(unsigned char *out, const unsigned char *kernel_hash,
                   const unsigned char *prev_modifier);

bool checkStakeKernel(uint32_t bits, int64_t amount, const unsigned char *modifier,
                      uint32_t block_from_time, const unsigned char *prevout_hash,
                      uint32_t prevout_n, uint32_t time);

// 0 inside the import ramp, which is never verified
uint32_t nextTargetRequired(int height, uint32_t prev_bits, int64_t prev_time,
                            int64_t prev_prev_time, const ChainParams &params);

int64_t medianTime(std::vector<int64_t> times);

bool stakeHeaderTimeValid(int64_t time, int64_t median_time_past, int64_t parent_time,
                          uint32_t timestamp_mask);
bool stakeBlockTimeValid(int64_t time, int64_t median_time_past, int64_t parent_time, int64_t now,
                         int64_t max_future, uint32_t timestamp_mask);

bool stakeSourceDeepEnough(int height, int source_height, int stake_min_confirmations);

// The kernel output, or its coinstake branch, must pay to the key that signs the block
bool stakeKeyMatchesScript(const std::vector<unsigned char> &script,
                           const std::vector<unsigned char> &pubkey);

bool checkBlockSignature(BSXContext *context, const uint256 &block_hash,
                         const std::vector<unsigned char> &pubkey,
                         const std::vector<unsigned char> &sig);

} // namespace part
} // namespace bsx

#endif // BSX_COINS_PART_STAKE_H
