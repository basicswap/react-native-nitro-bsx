/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "bsx/swap.h"
#include "coins/interface.h"
#include "messages_npb.h"

#include <string>
#include <vector>

namespace bsx {

// floor(value * bps / 10000) without overflow
int64_t feeValue(int64_t value, int64_t bps);

// The rules matching the pair grouped by priority, then specificity, best first: each group
// one rule for the pair, fees in packed order and small settings the first's
void matchFeeRules(std::vector<npb::FeeRule> &out, const std::vector<npb::FeeRule> &rules,
                   int coin_x, int coin_y);

class AppFee {
  public:
    int64_t bps{0};
    std::string address;
    std::vector<unsigned char> script;
    std::string desc;
    bool referrers{false};
    int64_t dust{0}; // Of the output paying address
};

// The fees the app may pay on tx, a FeeLock in coin, knowing only that tx: those of the first
// rule with no fees, or with a fee the app pays there, which is set as rule
int appFees(std::vector<AppFee> &out, npb::FeeRule &rule, const CoinInterface &ci,
            const std::vector<npb::FeeRule> &ladder, int coin, int tx);

class FeeTx {
  public:
    int tx{0};
    int coin{0};
    int64_t value{0};
    std::vector<AppFee> fees;
    int64_t bound_bps{0};
    // Pays the app, so every fee on it comes out of what the app receives
    bool received{false};
};

int64_t feeBoundBps(const npb::FeeRule &rule, const std::vector<AppFee> &fees);

int64_t feeMinimum(const CoinInterface &ci, const npb::FeeRule &rule,
                   const std::vector<AppFee> &fees, const std::vector<unsigned char> &lock_script);

// The small-amount steps at this value, a collapse costed at its largest recipient dust
int appFeeOutputs(std::vector<SwapFeeOutput> &out, const CoinInterface &ci,
                  const npb::FeeRule &rule, const std::vector<AppFee> &fees, int64_t value);

// On a request that carried a referrer, a fee may pay an address the rules don't name on a tx
// where a fee allows referrers, up to what those fees' outputs could come to
int checkFeeOutputs(std::string &error, const std::vector<npb::FeeOutput> &outputs,
                    const std::vector<FeeTx> &txs, int64_t cap_bps, bool referred = false);

} // namespace bsx
