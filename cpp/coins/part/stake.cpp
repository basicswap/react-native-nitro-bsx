// Copyright (c) 2026 The Basicswap developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or http://www.opensource.org/licenses/mit-license.php.

#include "coins/part/stake.h"

#include "BSXContext.h"
#include "arith_uint256.h"
#include "coins/part/chainparams.h"
#include "crypto/util.h"

#include <algorithm>
#include <cstring>

namespace bsx {
namespace part {

static void hashPair(unsigned char *out, const unsigned char *left, const unsigned char *right)
{
    unsigned char pair[64];
    memcpy(pair, left, 32);
    memcpy(pair + 32, right, 32);
    double_sha256(out, pair, 64);
}

static void writeLE32(unsigned char *out, uint32_t value)
{
    out[0] = value & 0xff;
    out[1] = (value >> 8) & 0xff;
    out[2] = (value >> 16) & 0xff;
    out[3] = (value >> 24) & 0xff;
}

int MerkleFrontier::fromNodes(uint64_t length, const std::vector<unsigned char> &nodes)
{
    if (nodes.size() != 32 * (size_t)__builtin_popcountll(length)) {
        return 1;
    }
    m_length = length;
    m_pending.clear();
    size_t o{0};
    for (int level = 0; (length >> level) > 0; level++) {
        m_pending.emplace_back();
        if ((length >> level) & 1) {
            memcpy(m_pending.back().data(), nodes.data() + o, 32);
            o += 32;
        }
    }
    return 0;
}

std::vector<unsigned char> MerkleFrontier::nodes() const
{
    std::vector<unsigned char> out;
    for (size_t level = 0; level < m_pending.size(); level++) {
        if ((m_length >> level) & 1) {
            out.insert(out.end(), m_pending[level].begin(), m_pending[level].end());
        }
    }
    return out;
}

void MerkleFrontier::append(const unsigned char *hash)
{
    unsigned char node[32];
    memcpy(node, hash, 32);
    size_t level{0};
    while ((m_length >> level) & 1) {
        hashPair(node, m_pending[level].data(), node);
        level++;
    }
    if (level == m_pending.size()) {
        m_pending.emplace_back();
    }
    memcpy(m_pending[level].data(), node, 32);
    m_length++;
}

int MerkleFrontier::root(unsigned char *out) const
{
    if (m_length < 1) {
        return 1;
    }
    size_t level = __builtin_ctzll(m_length);
    size_t top = 63 - __builtin_clzll(m_length);
    unsigned char node[32];
    memcpy(node, m_pending[level].data(), 32);
    while (level < top) {
        hashPair(node, node, node);
        level++;
        while (level <= top && ((m_length >> level) & 1)) {
            hashPair(node, m_pending[level].data(), node);
            level++;
        }
    }
    memcpy(out, node, 32);
    return 0;
}

void StakeHistory::push(const StakeState &state)
{
    m_entries.push_back(state);
    if (m_entries.size() > MAX_ENTRIES) {
        m_entries.pop_front();
    }
}

static void put_le(std::vector<unsigned char> &out, uint64_t value, int size)
{
    for (int i = 0; i < size; i++) {
        out.push_back((unsigned char)(value >> (8 * i)));
    }
}

static uint64_t get_le(const unsigned char *data, int size)
{
    uint64_t value{0};
    for (int i = 0; i < size; i++) {
        value |= (uint64_t)data[i] << (8 * i);
    }
    return value;
}

std::vector<unsigned char> StakeHistory::toBytes() const
{
    std::vector<unsigned char> out;
    for (const auto &entry : m_entries) {
        put_le(out, (uint32_t)entry.height, 4);
        put_le(out, entry.frontier.length(), 8);
        out.insert(out.end(), entry.block_hash.begin(), entry.block_hash.begin() + 32);
        out.insert(out.end(), entry.modifier.begin(), entry.modifier.begin() + 32);
        const auto nodes = entry.frontier.nodes();
        out.insert(out.end(), nodes.begin(), nodes.end());
    }
    return out;
}

int StakeHistory::fromBytes(const std::vector<unsigned char> &data)
{
    std::deque<StakeState> entries;
    size_t o{0};
    while (o < data.size()) {
        if (data.size() - o < 76) {
            return 1;
        }
        StakeState entry;
        entry.height = (int32_t)get_le(data.data() + o, 4);
        const uint64_t length = get_le(data.data() + o + 4, 8);
        entry.block_hash = uint256(data.data() + o + 12, 32);
        entry.modifier = uint256(data.data() + o + 44, 32);
        o += 76;
        const size_t nodes_size = 32 * (size_t)__builtin_popcountll(length);
        if (data.size() - o < nodes_size) {
            return 1;
        }
        std::vector<unsigned char> nodes(data.begin() + o, data.begin() + o + nodes_size);
        o += nodes_size;
        if (0 != entry.frontier.fromNodes(length, nodes)) {
            return 1;
        }
        entries.push_back(entry);
        if (entries.size() > MAX_ENTRIES) {
            entries.pop_front();
        }
    }
    m_entries = std::move(entries);
    return 0;
}

bool StakeHistory::contains(int height, const uint256 &block_hash) const
{
    for (const auto &entry : m_entries) {
        if (entry.height == height && entry.block_hash == block_hash) {
            return true;
        }
    }
    return false;
}

bool StakeHistory::rewind(StakeState &out,
                          const std::function<bool(int, const uint256 &)> &on_best_chain)
{
    while (!m_entries.empty()) {
        const StakeState &newest = m_entries.back();
        if (on_best_chain(newest.height, newest.block_hash)) {
            out = newest;
            return true;
        }
        m_entries.pop_back();
    }
    return false;
}

void stakeModifier(unsigned char *out, const unsigned char *kernel_hash,
                   const unsigned char *prev_modifier)
{
    hashPair(out, kernel_hash, prev_modifier);
}

bool checkStakeKernel(uint32_t bits, int64_t amount, const unsigned char *modifier,
                      uint32_t block_from_time, const unsigned char *prevout_hash,
                      uint32_t prevout_n, uint32_t time)
{
    if (amount <= 0 || time < block_from_time) {
        return false;
    }
    bool negative, overflow;
    arith_uint256 target;
    target.SetCompact(bits, &negative, &overflow);
    if (negative || overflow || target == 0) {
        return false;
    }
    target *= arith_uint256((uint64_t)amount);

    unsigned char preimage[76];
    memcpy(preimage, modifier, 32);
    writeLE32(preimage + 32, block_from_time);
    memcpy(preimage + 36, prevout_hash, 32);
    writeLE32(preimage + 68, prevout_n);
    writeLE32(preimage + 72, time);
    unsigned char hash[32];
    double_sha256(hash, preimage, sizeof(preimage));

    return UintToArith256(uint256(hash, 32)) <= target;
}

uint32_t nextTargetRequired(int height, uint32_t prev_bits, int64_t prev_time,
                            int64_t prev_prev_time, const ChainParams &params)
{
    if (height < params.m_last_import_height) {
        return 0;
    }
    const arith_uint256 limit = UintToArith256(params.m_pow_limit);
    if (height <= 2) {
        return limit.GetCompact();
    }
    int64_t actual_spacing = prev_time - prev_prev_time;
    if (actual_spacing > params.m_target_spacing * 10) {
        actual_spacing = params.m_target_spacing * 10;
    }
    const int64_t interval = params.m_target_timespan / params.m_target_spacing;
    arith_uint256 target;
    target.SetCompact(prev_bits);
    // Consensus resolves to operator*=(uint32_t), so a negative spacing wraps
    target *=
        (uint32_t)((interval - 1) * params.m_target_spacing + actual_spacing + actual_spacing);
    target /= arith_uint256((uint64_t)((interval + 1) * params.m_target_spacing));
    if (target == 0 || target > limit) {
        return limit.GetCompact();
    }
    return target.GetCompact();
}

int64_t medianTime(std::vector<int64_t> times)
{
    if (times.empty()) {
        return 0;
    }
    std::sort(times.begin(), times.end());
    return times[times.size() / 2];
}

bool stakeHeaderTimeValid(int64_t time, int64_t median_time_past, int64_t parent_time,
                          uint32_t timestamp_mask)
{
    return time > median_time_past && time > parent_time && (time & timestamp_mask) == 0;
}

bool stakeBlockTimeValid(int64_t time, int64_t median_time_past, int64_t parent_time, int64_t now,
                         int64_t max_future, uint32_t timestamp_mask)
{
    return stakeHeaderTimeValid(time, median_time_past, parent_time, timestamp_mask) &&
           time <= now + max_future;
}

bool stakeSourceDeepEnough(int height, int source_height, int stake_min_confirmations)
{
    const int prev_height = height - 1;
    const int required_depth = std::min(stake_min_confirmations - 1, prev_height / 2);
    return prev_height - source_height >= required_depth;
}

static bool keyHashTemplateMatches(const unsigned char *script, size_t size,
                                   const std::vector<unsigned char> &pubkey)
{
    unsigned char sha[32], hash160[20];
    if (size >= 25 && script[0] == 0x76 && script[1] == 0xa9 && script[2] == 0x14 &&
        script[23] == 0x88 && script[24] == 0xac) {
        sha256(sha, pubkey.data(), pubkey.size());
        ripemd160(hash160, sha, 32);
        return 0 == memcmp(script + 3, hash160, 20) && size == 25;
    }
    if (size >= 37 && script[0] == 0x76 && script[1] == 0xa8 && script[2] == 0x20 &&
        script[35] == 0x88 && script[36] == 0xac) {
        sha256(sha, pubkey.data(), pubkey.size());
        return 0 == memcmp(script + 3, sha, 32) && size == 37;
    }
    return false;
}

bool stakeKeyMatchesScript(const std::vector<unsigned char> &script,
                           const std::vector<unsigned char> &pubkey)
{
    if (pubkey.size() != 33) {
        return false;
    }
    if (script.size() > 2 && script[0] == 0xb8 && script[1] == 0x63) {
        for (size_t branch_size : {(size_t)25, (size_t)37}) {
            if (script.size() > 2 + branch_size && script[2 + branch_size] == 0x67 &&
                keyHashTemplateMatches(script.data() + 2, branch_size, pubkey)) {
                return true;
            }
        }
        return false;
    }
    return keyHashTemplateMatches(script.data(), script.size(), pubkey);
}

bool checkBlockSignature(BSXContext *context, const uint256 &block_hash,
                         const std::vector<unsigned char> &pubkey,
                         const std::vector<unsigned char> &sig)
{
    if (pubkey.size() != 33 || sig.empty()) {
        return false;
    }
    return 0 == context->verifyECDSA(block_hash.begin(), pubkey.data(), sig.data(), sig.size());
}

} // namespace part
} // namespace bsx
