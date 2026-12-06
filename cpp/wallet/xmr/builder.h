/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "coins/xmr/tx.h"
#include "coins/xmr/xmr.h"
#include "wallet/xmr/decoys.h"
#include "wallet/xmr/scanner.h"

#include <cstdint>
#include <vector>

namespace bsx {
namespace xmr {

struct SpendSource {
    std::vector<RingMember> ring;
    size_t real_position{0};
    OwnedOutput owned;
    // subaddressSpendKey's key for the address the output was sent to.
    secure_bytes spend_key;
};

// The spending wallet's main address, which takes any change, and its view key.
struct SpendAccount {
    std::vector<unsigned char> main_dest;
    secure_bytes view_key;
};

struct BuiltTx {
    Tx tx;
    std::vector<unsigned char> data;
    std::vector<unsigned char> txid;
    std::vector<std::array<unsigned char, 32>> key_images;
    // Paid to the destinations
    uint64_t amount{0};
    uint64_t change{0};
};

struct Payment {
    std::vector<unsigned char> dest;
    uint64_t amount{0};
};

// wallet2's TX_WEIGHT_TARGET of the tx weight limit: a tx takes inputs until its weight reaches it.
uint64_t txWeightTarget();

// wallet2's create_transactions_2, spending exactly the named sources, each payment its own output;
// with subtract_fee the fee comes off the first payment.
int buildTransfer(BuiltTx &built, const Interface &ci, const SpendAccount &account,
                  const std::vector<SpendSource> &sources, const std::vector<Payment> &payments,
                  uint64_t base_fee, uint64_t quantization_mask, bool subtract_fee = false);
// wallet2's create_transactions_from: everything in the sources, less the fee, to dest.
int buildSweep(BuiltTx &built, const Interface &ci, const SpendAccount &account,
               const std::vector<SpendSource> &sources, const std::vector<unsigned char> &dest,
               uint64_t base_fee, uint64_t quantization_mask);

// Consensus's height rule for unlock_time; a time-valued unlock_time is never taken as passed.
bool unlockTimePassed(uint64_t unlock_time, uint64_t chain_height);
// wallet2's is_transfer_unlocked at get_info's height, and its fractional threshold.
bool canSpend(const ScannedOutput &output, uint64_t chain_height, uint64_t base_fee);
uint64_t spendableAge();

} // namespace xmr
} // namespace bsx
