/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "wallet/xmr/decoys.h"

#include "util/log.h"
#include "wallet/xmr/fee.h"

#include "crypto/crypto.h"
#include "cryptonote_config.h"
#include "ringct/rctOps.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <set>

namespace bsx {
namespace xmr {

namespace {

constexpr double GAMMA_SHAPE = 19.28;
constexpr double GAMMA_SCALE = 1 / 1.61;
constexpr uint64_t DEFAULT_UNLOCK_TIME = CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE * DIFFICULTY_TARGET_V2;
constexpr uint64_t RECENT_SPEND_WINDOW = 15 * DIFFICULTY_TARGET_V2;
constexpr size_t BASE_REQUESTED_OUTPUTS = (size_t)((RING_SIZE - 1 + 1) * 1.5 + 1);
constexpr size_t REQUESTED_OUTPUTS = BASE_REQUESTED_OUTPUTS + CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW -
                                     CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE;
// wallet2 has no limit; a daemon's distribution can make nearly every pick miss
constexpr size_t MAX_PICK_ATTEMPTS = 1000000;

bool inMainSubgroup(const std::array<unsigned char, 32> &bytes)
{
    rct::key k;
    memcpy(k.bytes, bytes.data(), 32);
    return rct::isInMainSubgroup(k);
}

} // namespace

GammaPicker::Engine::result_type GammaPicker::Engine::operator()()
{
    return crypto::rand<result_type>();
}

int GammaPicker::init(const std::vector<uint64_t> &rct_offsets)
{
    m_gamma = std::gamma_distribution<double>(GAMMA_SHAPE, GAMMA_SCALE);
    if (rct_offsets.size() <= CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE) {
        return 1;
    }
    m_rct_offsets = rct_offsets;
    const size_t blocks_in_a_year = 86400 * 365 / DIFFICULTY_TARGET_V2;
    const size_t blocks_to_consider = std::min<size_t>(m_rct_offsets.size(), blocks_in_a_year);
    const uint64_t outputs_to_consider =
        m_rct_offsets.back() - (blocks_to_consider < m_rct_offsets.size()
                                    ? m_rct_offsets[m_rct_offsets.size() - blocks_to_consider - 1]
                                    : 0);
    m_end = m_rct_offsets.size() - (std::max(1, CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE) - 1);
    m_num_rct_outputs = m_rct_offsets[m_end - 1];
    if (m_num_rct_outputs == 0 || outputs_to_consider == 0) {
        return 1;
    }
    m_average_output_time =
        DIFFICULTY_TARGET_V2 * blocks_to_consider / static_cast<double>(outputs_to_consider);
    return 0;
}

uint64_t GammaPicker::pick()
{
    double x = m_gamma(m_engine);
    x = exp(x);
    if (x > DEFAULT_UNLOCK_TIME) {
        x -= DEFAULT_UNLOCK_TIME;
    } else {
        x = crypto::rand_idx(RECENT_SPEND_WINDOW);
    }

    // Compared as a double: converting one past uint64_t's range is undefined
    const double scaled = x / m_average_output_time;
    if (!(scaled < (double)m_num_rct_outputs)) {
        return UINT64_MAX;
    }
    const uint64_t output_index = m_num_rct_outputs - 1 - (uint64_t)scaled;

    const auto begin = m_rct_offsets.begin(), end = m_rct_offsets.begin() + m_end;
    const auto it = std::lower_bound(begin, end, output_index);
    if (it == end) {
        return UINT64_MAX;
    }
    const uint64_t index = std::distance(begin, it);
    const uint64_t first_rct = index == 0 ? 0 : m_rct_offsets[index - 1];
    const uint64_t n_rct = m_rct_offsets[index] - first_rct;
    if (n_rct == 0) {
        return UINT64_MAX;
    }
    return first_rct + crypto::rand_idx(n_rct);
}

int pickRingCandidates(std::vector<uint64_t> &request, std::vector<uint64_t> &picking_order,
                       GammaPicker &picker, uint64_t real_global_index)
{
    request.clear();
    picking_order.clear();
    const uint64_t num_outs = picker.numRctOuts();
    if (num_outs == 0 || real_global_index >= num_outs) {
        return 1;
    }
    if (num_outs <= REQUESTED_OUTPUTS) {
        for (uint64_t i = 0; i < num_outs; ++i) {
            picking_order.push_back(i);
        }
        for (uint64_t i = num_outs; i < REQUESTED_OUTPUTS; ++i) {
            picking_order.push_back(num_outs - 1);
        }
    } else {
        std::set<uint64_t> seen{real_global_index};
        picking_order.push_back(real_global_index);
        size_t attempts{0};
        while (picking_order.size() < REQUESTED_OUTPUTS) {
            if (++attempts > MAX_PICK_ATTEMPTS) {
                request.clear();
                picking_order.clear();
                return 1;
            }
            const uint64_t i = picker.pick();
            if (i < num_outs && seen.insert(i).second) {
                picking_order.push_back(i);
            }
        }
    }
    request = picking_order;
    std::sort(request.begin(), request.end());
    return 0;
}

int buildRing(std::vector<RingMember> &ring, size_t &real_position,
              const std::vector<uint64_t> &request, const std::vector<OutsEntry> &outs,
              const std::vector<uint64_t> &picking_order, const RingMember &real)
{
    ring.clear();
    if (outs.size() != request.size() || picking_order.size() != request.size()) {
        LOGE("buildRing: the daemon returned %zu outputs for %zu requested", outs.size(),
             request.size());
        return 1;
    }
    bool real_found = false;
    for (size_t i = 0; i < request.size(); ++i) {
        if (request[i] == real.global_index && outs[i].key == real.key &&
            outs[i].mask == real.mask && outs[i].unlocked) {
            real_found = true;
        }
    }
    if (!real_found) {
        LOGE("buildRing: the daemon's answer doesn't include the real output");
        return 1;
    }
    ring.push_back(real);
    for (const uint64_t picked : picking_order) {
        if (ring.size() >= RING_SIZE) {
            break;
        }
        const size_t i = std::find(request.begin(), request.end(), picked) - request.begin();
        const OutsEntry &out = outs[i];
        const RingMember member{picked, out.key, out.mask};
        if (!out.unlocked || picked == real.global_index ||
            std::find(ring.begin(), ring.end(), member) != ring.end() || !inMainSubgroup(out.key) ||
            !inMainSubgroup(out.mask)) {
            continue;
        }
        ring.push_back(member);
    }
    if (ring.size() < RING_SIZE) {
        LOGE("buildRing: only %zu usable outputs for a ring of %zu", ring.size(), RING_SIZE);
        return 1;
    }
    std::sort(ring.begin(), ring.end(), [](const RingMember &a, const RingMember &b) {
        return a.global_index < b.global_index;
    });
    real_position = std::find(ring.begin(), ring.end(), real) - ring.begin();
    return 0;
}

int checkDistribution(const std::vector<uint64_t> &rct_offsets, uint64_t max_real_index)
{
    if (rct_offsets.size() <= CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE ||
        !std::is_sorted(rct_offsets.begin(), rct_offsets.end()) ||
        rct_offsets.back() <= max_real_index) {
        return 1;
    }
    return 0;
}

} // namespace xmr
} // namespace bsx
