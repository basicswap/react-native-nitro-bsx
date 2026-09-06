/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace bsx {
namespace xmr {

// Fields keep Monero's own byte order.
struct TxInput {
    bool coinbase{false};
    uint64_t height{0};
    uint64_t amount{0};
    std::vector<uint64_t> key_offsets;
    std::array<unsigned char, 32> key_image{};
    bool operator==(const TxInput &) const = default;
};

struct TxOutput {
    uint64_t amount{0};
    std::array<unsigned char, 32> key{};
    std::optional<unsigned char> view_tag;
    bool operator==(const TxOutput &) const = default;
};

struct Tx {
    uint64_t version{0};
    uint64_t unlock_time{0};
    std::vector<TxInput> inputs;
    std::vector<TxOutput> outputs;
    std::vector<unsigned char> extra;
    uint8_t rct_type{0};
    uint64_t fee{0};
    std::vector<std::array<unsigned char, 8>> ecdh_amounts;
    std::vector<std::array<unsigned char, 32>> commitments;
    std::vector<unsigned char> prunable;
    bool operator==(const Tx &) const = default;
};

struct Block {
    uint8_t major_version{0};
    uint8_t minor_version{0};
    uint64_t timestamp{0};
    std::array<unsigned char, 32> prev_id{};
    uint32_t nonce{0};
    Tx miner_tx;
    std::vector<std::array<unsigned char, 32>> tx_hashes;
    bool operator==(const Block &) const = default;
};

struct OwnedOutput {
    size_t index{0};
    size_t spend_pubkey_index{0};
    uint64_t amount{0};
    std::array<unsigned char, 32> mask{};
    std::array<unsigned char, 32> commitment{};
    std::array<unsigned char, 32> derivation{};
    // The tx public key the derivation came from
    std::array<unsigned char, 32> tx_pubkey{};
};

constexpr size_t RING_SIZE = 16;

// wallet2's estimate_tx_weight for a RingCT tx with CLSAG, Bulletproofs+ and view tags.
uint64_t estimateTxWeight(size_t n_inputs, size_t n_outputs, size_t extra_size);
// get_transaction_weight for a Bulletproofs+ tx: its size and the proof's clawback.
uint64_t txWeight(size_t blob_size, size_t n_outputs);

} // namespace xmr
} // namespace bsx
