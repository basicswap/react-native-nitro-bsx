/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "fees.h"
#include "arith_uint256.h"

#include <algorithm>
#include <map>

namespace bsx {

int64_t feeValue(int64_t value, int64_t bps)
{
    return (value / 10000) * bps + (value % 10000) * bps / 10000;
}

static int64_t ceilDiv(int64_t a, int64_t b) { return (a + b - 1) / b; }

void matchFeeRules(std::vector<npb::FeeRule> &out, const std::vector<npb::FeeRule> &rules,
                   int coin_x, int coin_y)
{
    out.clear();
    const auto [lo, hi] = std::minmax(coin_x, coin_y);
    std::map<std::pair<int64_t, int>, std::vector<const npb::FeeRule *>> groups;
    for (const auto &rule : rules) {
        const auto [a, b] = std::minmax(rule.coin_a, rule.coin_b);
        if ((a == lo && b == hi) || (a == 0 && (b == 0 || b == lo || b == hi))) {
            groups[{rule.priority, -int((rule.coin_a == 0) + (rule.coin_b == 0))}].push_back(&rule);
        }
    }
    for (auto it = groups.rbegin(); it != groups.rend(); ++it) {
        const auto &group = it->second;
        npb::FeeRule combined;
        combined.coin_a = lo;
        combined.coin_b = hi;
        combined.priority = group.front()->priority;
        combined.collapse = group.front()->collapse;
        combined.raise_max_bps = group.front()->raise_max_bps;
        for (const auto *rule : group) {
            for (auto fee : rule->fees) {
                if (fee.payer.empty()) {
                    fee.payer = rule->payer;
                }
                combined.fees.push_back(std::move(fee));
            }
        }
        out.push_back(std::move(combined));
    }
}

int appFees(std::vector<AppFee> &out, npb::FeeRule &rule, const CoinInterface &ci,
            const std::vector<npb::FeeRule> &ladder, int coin, int tx)
{
    out.clear();
    rule = npb::FeeRule();
    const bool on_lock = tx == npb::FEE_LOCK_A || tx == npb::FEE_LOCK_B;
    for (const auto &group : ladder) {
        if (group.fees.empty()) {
            return 0;
        }
        std::vector<AppFee> fees;
        for (const auto &fee : group.fees) {
            if (fee.coin != coin || (fee.tx != 0 ? fee.tx != tx : !on_lock) ||
                std::find(fee.payer.begin(), fee.payer.end(), npb::FEE_PARTY_APP) ==
                    fee.payer.end()) {
                continue;
            }
            AppFee app_fee;
            app_fee.bps = fee.bps;
            app_fee.address = fee.address;
            app_fee.desc = fee.desc;
            app_fee.referrers = fee.referrers;
            if (0 != ci.getScriptForAddress(app_fee.script, app_fee.address)) {
                return 1;
            }
            app_fee.dust = ci.outputDustThreshold(app_fee.script);
            fees.push_back(std::move(app_fee));
        }
        if (!fees.empty()) {
            out = std::move(fees);
            rule = group;
            return 0;
        }
    }
    return 0;
}

int64_t feeBoundBps(const npb::FeeRule &rule, const std::vector<AppFee> &fees)
{
    if (fees.empty()) {
        return 0;
    }
    int64_t total{0};
    for (const auto &fee : fees) {
        total += fee.bps;
    }
    return std::max(total, rule.raise_max_bps);
}

int64_t feeMinimum(const CoinInterface &ci, const npb::FeeRule &rule,
                   const std::vector<AppFee> &fees, const std::vector<unsigned char> &lock_script)
{
    const int64_t lock_dust = ci.outputDustThreshold(lock_script);
    if (fees.empty()) {
        return lock_dust;
    }
    std::vector<int64_t> dust;
    int64_t total_bps{0}, max_dust{0}, unchanged{0};
    for (const auto &fee : fees) {
        dust.push_back(ci.outputDustThreshold(fee.script));
        total_bps += fee.bps;
        max_dust = std::max(max_dust, dust.back());
        unchanged = std::max(unchanged, ceilDiv(dust.back() * 10000, fee.bps));
    }
    int64_t minimum = unchanged;
    if (rule.collapse) {
        minimum = ceilDiv(max_dust * 10000, std::max(total_bps, rule.raise_max_bps));
    } else if (rule.raise_max_bps > 0) {
        auto raised_bps = [&](int64_t value) {
            int64_t sum{0};
            for (size_t i = 0; i < fees.size(); i++) {
                sum += std::max(fees[i].bps, ceilDiv(dust[i] * 10000, value));
            }
            return sum;
        };
        int64_t lo = 1, hi = unchanged;
        while (lo < hi) {
            const int64_t mid = lo + (hi - lo) / 2;
            if (raised_bps(mid) <= rule.raise_max_bps) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        minimum = lo;
    }
    return std::max(lock_dust, minimum);
}

int appFeeOutputs(std::vector<SwapFeeOutput> &out, const CoinInterface &ci,
                  const npb::FeeRule &rule, const std::vector<AppFee> &fees, int64_t value)
{
    out.clear();
    if (fees.empty()) {
        return 0;
    }
    if (value < 1) {
        return 1;
    }
    for (const auto &fee : fees) {
        SwapFeeOutput output;
        output.m_script = fee.script;
        output.m_address = fee.address;
        output.m_desc = fee.desc;
        output.m_bps = fee.bps;
        out.push_back(std::move(output));
    }
    std::vector<int64_t> dust;
    for (const auto &output : out) {
        dust.push_back(ci.outputDustThreshold(output.m_script));
    }
    auto any_dust = [&]() {
        for (size_t i = 0; i < out.size(); i++) {
            if (feeValue(value, out[i].m_bps) < dust[i]) {
                return true;
            }
        }
        return false;
    };
    if (any_dust() && rule.collapse && out.size() > 1) {
        int64_t total_bps{0};
        for (const auto &output : out) {
            total_bps += output.m_bps;
        }
        out.resize(1);
        out[0].m_bps = total_bps;
        dust = {*std::max_element(dust.begin(), dust.end())};
    }
    if (any_dust()) {
        if (rule.raise_max_bps < 1) {
            out.clear();
            return 1;
        }
        int64_t total_bps{0};
        for (size_t i = 0; i < out.size(); i++) {
            out[i].m_bps = std::max(out[i].m_bps, ceilDiv(dust[i] * 10000, value));
            total_bps += out[i].m_bps;
        }
        if (total_bps > rule.raise_max_bps) {
            out.clear();
            return 1;
        }
    }
    for (auto &output : out) {
        output.m_value = feeValue(value, output.m_bps);
    }
    return 0;
}

static int feeChain(int lock)
{
    switch (lock) {
        case npb::FEE_LOCK_A:
        case npb::FEE_LOCK_A_SPEND:
            return 0;
        case npb::FEE_LOCK_B:
        case npb::FEE_LOCK_B_SPEND:
            return 1;
    }
    return -1;
}

int checkFeeOutputs(std::string &error, const std::vector<npb::FeeOutput> &outputs,
                    const std::vector<FeeTx> &txs, int64_t cap_bps, bool referred)
{
    std::vector<int64_t> totals(txs.size(), 0), unnamed(txs.size(), 0);
    for (const auto &output : outputs) {
        // snapshotSwapFees places a fee by its lock alone, so its coin must be that lock's chain's
        const auto on_chain = std::find_if(txs.begin(), txs.end(), [&](const FeeTx &fee_tx) {
            return feeChain(fee_tx.tx) == feeChain(output.lock);
        });
        if (feeChain(output.lock) >= 0 && on_chain != txs.end() && on_chain->coin != output.coin) {
            error = "A fee's coin is not the coin of its lock";
            return 1;
        }
        const auto it = std::find_if(txs.begin(), txs.end(), [&](const FeeTx &fee_tx) {
            return fee_tx.tx == output.lock && fee_tx.coin == output.coin;
        });
        if (output.payer != npb::FEE_PARTY_APP) {
            if (it != txs.end() && it->received) {
                error = "A fee on what the app receives is said to be paid by another party";
                return 1;
            }
            continue;
        }
        if (it == txs.end()) {
            error = "A fee the app pays is outside its own lock";
            return 1;
        }
        if (std::none_of(it->fees.begin(), it->fees.end(),
                         [&](const AppFee &fee) { return fee.address == output.address; })) {
            if (!(referred && std::any_of(it->fees.begin(), it->fees.end(),
                                          [](const AppFee &fee) { return fee.referrers; }))) {
                error = "A fee pays an address the server's rules do not name";
                return 1;
            }
            unnamed[it - txs.begin()] += output.amount;
        }
        int64_t &total = totals[it - txs.begin()];
        if (output.amount > it->value - total) {
            error = "The fees exceed the swap amount";
            return 1;
        }
        total += output.amount;
    }
    for (size_t i = 0; i < txs.size(); i++) {
        // A referrer takes at most each fee allowing it, raised as far as its own address's dust
        int64_t referrer_bound{0};
        for (const auto &fee : txs[i].fees) {
            if (fee.referrers && txs[i].value > 0) {
                referrer_bound += feeValue(
                    txs[i].value, std::max(fee.bps, ceilDiv(fee.dust * 10000, txs[i].value)));
            }
        }
        if (unnamed[i] > referrer_bound) {
            error = "Fees to addresses the server's rules do not name exceed its referrer fees";
            return 1;
        }
    }
    arith_uint256 share_num, share_den{1};
    for (size_t i = 0; i < txs.size(); i++) {
        if (totals[i] > feeValue(txs[i].value, txs[i].bound_bps)) {
            error = "The fees exceed the server's announced rules";
            return 1;
        }
        if (totals[i] > 0) {
            const arith_uint256 value((uint64_t)txs[i].value);
            share_num = share_num * value + arith_uint256((uint64_t)totals[i]) * share_den;
            share_den *= value;
        }
    }
    if (share_num * 10000 > arith_uint256((uint64_t)std::max<int64_t>(cap_bps, 0)) * share_den) {
        error = "The fees exceed the app's fee limit";
        return 1;
    }
    return 0;
}

} // namespace bsx
