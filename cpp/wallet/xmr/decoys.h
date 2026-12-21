/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <random>
#include <span>
#include <vector>

namespace bsx {
namespace xmr {

// wallet2's gamma_picker, over the cumulative RingCT output counts per block from height 0.
class GammaPicker {
  public:
    // Refers to rct_offsets, which must outlive the picks
    int init(const std::vector<uint64_t> &rct_offsets);
    int init(std::vector<uint64_t> &&) = delete;
    // An unusable pick is UINT64_MAX, as in wallet2.
    uint64_t pick();
    uint64_t numRctOuts() const { return m_num_rct_outputs; }

  private:
    struct Engine {
        typedef uint64_t result_type;
        static constexpr result_type min() { return 0; }
        static constexpr result_type max() { return UINT64_MAX; }
        result_type operator()();
    };
    Engine m_engine;
    std::gamma_distribution<double> m_gamma;
    std::span<const uint64_t> m_rct_offsets;
    size_t m_end{0};
    uint64_t m_num_rct_outputs{0};
    double m_average_output_time{0};
};

// wallet2's get_outs picks for one RingCT output: the request, sorted, and the secret picking order.
int pickRingCandidates(std::vector<uint64_t> &request, std::vector<uint64_t> &picking_order,
                       GammaPicker &picker, uint64_t real_global_index);

struct OutsEntry {
    std::array<unsigned char, 32> key{};
    std::array<unsigned char, 32> mask{};
    bool unlocked{false};
};

struct RingMember {
    uint64_t global_index{0};
    std::array<unsigned char, 32> key{};
    std::array<unsigned char, 32> mask{};
    bool operator==(const RingMember &) const = default;
};

// The daemon has to return the real output with its own key and commitment, unlocked.
int buildRing(std::vector<RingMember> &ring, size_t &real_position,
              const std::vector<uint64_t> &request, const std::vector<OutsEntry> &outs,
              const std::vector<uint64_t> &picking_order, const RingMember &real);

int checkDistribution(const std::vector<uint64_t> &rct_offsets, uint64_t max_real_index);

} // namespace xmr
} // namespace bsx
