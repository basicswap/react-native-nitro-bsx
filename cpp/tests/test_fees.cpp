/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "coins/btc/interface.h"
#include "coins/firo/firo.h"
#include "coins/ltc/ltc.h"
#include "coins/part/part.h"
#include "coins/types.h"
#include "contrib/nlohmann/json.hpp"
#include "fees.h"
#include "munit.h"
#include "util/str.h"

#include <cinttypes>
#include <fstream>
#include <string>
#include <vector>

using bsx::npb::FeeOutput;
using bsx::npb::FeeRule;
using bsx::npb::FeeSpec;
using json = nlohmann::json;

namespace {
const int BTC = bsx::Coins::BTC, LTC = bsx::Coins::LTC;
const int APP = bsx::npb::FEE_PARTY_APP, PROVIDER = bsx::npb::FEE_PARTY_PROVIDER;
const int A = bsx::npb::FEE_LOCK_A, B = bsx::npb::FEE_LOCK_B, SPEND = bsx::npb::FEE_LOCK_A_SPEND;

bsx::FeeTx feeTx(int tx, int coin, int64_t value, const std::vector<bsx::AppFee> &fees,
                 int64_t bound_bps, bool received = false)
{
    bsx::FeeTx fee_tx;
    fee_tx.tx = tx;
    fee_tx.coin = coin;
    fee_tx.value = value;
    fee_tx.fees = fees;
    fee_tx.bound_bps = bound_bps;
    fee_tx.received = received;
    return fee_tx;
}

std::vector<FeeRule> canonical(const std::vector<FeeRule> &rules)
{
    bsx::npb::ServerSettings settings;
    munit_assert_int(0, ==, bsx::npb::ServerSettings::packFeeRules(settings.fee_rules, rules));
    std::vector<FeeRule> out;
    munit_assert_int(0, ==, settings.unpackFeeRules(out));
    return out;
}

// basicswap tests/basicswap/glue/fixtures/fee_vectors.json is the same file, and the two must stay
// identical
const json &vectors()
{
    static const json parsed = [] {
        std::ifstream file(std::string(BSX_TEST_DIR) + "/fee_vectors.json");
        if (!file) {
            munit_error("fee_vectors.json not found");
        }
        return json::parse(file);
    }();
    return parsed;
}

class Interfaces {
  public:
    bsx::part::Interface part{nullptr, bsx::ChainParams::REGTEST};
    bsx::btc::Interface btc{nullptr, bsx::ChainParams::REGTEST};
    bsx::ltc::Interface ltc{nullptr, bsx::ChainParams::REGTEST};
    bsx::firo::Interface firo{nullptr, bsx::ChainParams::REGTEST};

    const bsx::CoinInterface &operator[](int coin) const
    {
        switch (coin) {
            case bsx::Coins::PART:
                return part;
            case bsx::Coins::BTC:
                return btc;
            case bsx::Coins::LTC:
                return ltc;
            case bsx::Coins::FIRO:
                return firo;
        }
        munit_errorf("No interface for coin %d", coin);
    }
};

std::vector<int> parties(const json &names)
{
    std::vector<int> out;
    for (const auto &name : names) {
        out.push_back(name == "app" ? APP : PROVIDER);
    }
    return out;
}

std::vector<FeeRule> vectorRules(const json &vector)
{
    std::vector<FeeRule> rules;
    for (const auto &name : vector["rules"]) {
        json entry = vectors()["rules"][name.get<std::string>()];
        if (vector.contains("small")) {
            entry.update(vector["small"]);
        }
        FeeRule rule;
        rule.coin_a = entry["coin_a"].get<int>();
        rule.coin_b = entry["coin_b"].get<int>();
        rule.priority = entry["priority"].get<int64_t>();
        rule.payer = parties(entry["payer"]);
        rule.collapse = entry["collapse"].get<bool>();
        rule.raise_max_bps = entry["raise_max_bps"].get<int64_t>();
        for (const auto &fee : entry["fees"]) {
            FeeSpec spec;
            spec.coin = fee["coin"].get<int>();
            spec.bps = fee["bps"].get<int64_t>();
            spec.desc = fee["desc"].get<std::string>();
            spec.payer = parties(fee["payer"]);
            spec.address = fee["address"].get<std::string>();
            rule.fees.push_back(std::move(spec));
        }
        rules.push_back(std::move(rule));
    }
    return canonical(rules);
}

json ladderJson(const std::vector<FeeRule> &ladder)
{
    json groups = json::array();
    for (const auto &group : ladder) {
        json fees = json::array();
        for (const auto &fee : group.fees) {
            json payer = json::array();
            for (const int party : fee.payer) {
                payer.push_back(party == APP ? "app" : "provider");
            }
            fees.push_back({{"coin", fee.coin},
                            {"bps", fee.bps},
                            {"desc", fee.desc},
                            {"payer", payer},
                            {"address", fee.address}});
        }
        groups.push_back({{"priority", group.priority},
                          {"coin_a", group.coin_a},
                          {"coin_b", group.coin_b},
                          {"collapse", group.collapse},
                          {"raise_max_bps", group.raise_max_bps},
                          {"fees", fees}});
    }
    return groups;
}

void appFeesFor(FeeRule &rule, std::vector<bsx::AppFee> &fees, const bsx::CoinInterface &ci,
                const json &vector, int coin_send, int coin_receive)
{
    std::vector<FeeRule> ladder;
    bsx::matchFeeRules(ladder, vectorRules(vector), coin_send, coin_receive);
    munit_assert_int(0, ==, bsx::appFees(fees, rule, ci, ladder, coin_send, bsx::npb::FEE_LOCK_A));
}
} // namespace

MunitResult test_fee_value(const MunitParameter params[], void *data)
{
    munit_assert_int64(bsx::feeValue(1000000, 15), ==, 1500);
    munit_assert_int64(bsx::feeValue(9999, 15), ==, 14);
    munit_assert_int64(bsx::feeValue(2100000000000000, 10000), ==, 2100000000000000);
    munit_assert_int64(bsx::feeValue(8400000000000000, 9999), ==, 8399160000000000);

    munit_assert_int64(bsx::CoinInterface::feeForVSize(1000, 141), ==, 141);
    munit_assert_int64(bsx::CoinInterface::feeForVSize(1500, 141), ==, 212);
    munit_assert_int64(bsx::CoinInterface::feeForVSize(1, 1), ==, 1);
    munit_assert_int64(bsx::CoinInterface::feeForVSize(0, 141), ==, 0);
    return MUNIT_OK;
}

MunitResult test_fee_bound(const MunitParameter params[], void *data)
{
    FeeRule rule;
    std::vector<bsx::AppFee> fees(2);
    fees[0].bps = 15;
    fees[1].bps = 10;
    munit_assert_int64(bsx::feeBoundBps(rule, fees), ==, 25);
    munit_assert_int64(bsx::feeBoundBps(rule, {}), ==, 0);
    rule.raise_max_bps = 100;
    munit_assert_int64(bsx::feeBoundBps(rule, fees), ==, 100);
    munit_assert_int64(bsx::feeBoundBps(rule, {}), ==, 0);
    rule.raise_max_bps = 20;
    munit_assert_int64(bsx::feeBoundBps(rule, fees), ==, 25);
    return MUNIT_OK;
}

MunitResult test_fee_minimum_without_fees(const MunitParameter params[], void *data)
{
    bsx::ltc::Interface ltc(nullptr, bsx::ChainParams::MAINNET);
    std::vector<unsigned char> lock{0x00, 32};
    lock.resize(34, 0);
    munit_assert_int64(bsx::feeMinimum(ltc, FeeRule(), {}, lock), ==, 3300);
    return MUNIT_OK;
}

MunitResult test_fee_vector_dust(const MunitParameter params[], void *data)
{
    const Interfaces cis;
    for (const auto &vector : vectors()["dust"]) {
        std::vector<unsigned char> script;
        munit_assert_int(0, ==, bsx::decode_hex(script, vector["script"].get<std::string>()));
        const int64_t dust = cis[vector["coin"].get<int>()].outputDustThreshold(script);
        if (dust != vector["dust"].get<int64_t>()) {
            munit_errorf("%s: %" PRId64, vector["name"].get<std::string>().c_str(), dust);
        }
    }
    return MUNIT_OK;
}

MunitResult test_fee_vector_ladders(const MunitParameter params[], void *data)
{
    for (const auto &vector : vectors()["ladders"]) {
        std::vector<FeeRule> ladder;
        bsx::matchFeeRules(ladder, vectorRules(vector), vector["coins"][0].get<int>(),
                           vector["coins"][1].get<int>());
        const json groups = ladderJson(ladder);
        if (groups != vector["groups"]) {
            munit_errorf("%s: %s", vector["name"].get<std::string>().c_str(),
                         groups.dump().c_str());
        }
    }
    return MUNIT_OK;
}

MunitResult test_fee_vector_outputs(const MunitParameter params[], void *data)
{
    const Interfaces cis;
    for (const auto &vector : vectors()["outputs"]) {
        const std::string name = vector["name"].get<std::string>();
        const bool app_a = vector["builders"]["a"] == "app";
        munit_assert(app_a || vector["builders"]["b"] == "app");
        const int coin_from = vector["coin_from"].get<int>(),
                  coin_to = vector["coin_to"].get<int>();
        const int coin_send = app_a ? coin_from : coin_to;
        const int64_t value = vector[app_a ? "amount_from" : "amount_to"].get<int64_t>();
        const bsx::CoinInterface &ci = cis[coin_send];
        FeeRule rule;
        std::vector<bsx::AppFee> fees;
        appFeesFor(rule, fees, ci, vector, coin_send, app_a ? coin_to : coin_from);
        std::vector<bsx::SwapFeeOutput> estimate;
        const int rv = bsx::appFeeOutputs(estimate, ci, rule, fees, value);
        if (vector.value("refused", false)) {
            if (rv == 0) {
                munit_errorf("%s: priced, not refused", name.c_str());
            }
            continue;
        }

        std::vector<FeeOutput> outputs, app_outputs;
        for (const auto &o : vector["outputs"]) {
            FeeOutput output;
            output.payer = o["payer"] == "app" ? APP : PROVIDER;
            output.lock = o["lock"] == "a" ? A : B;
            output.coin = o["coin"].get<int>();
            output.address = o["address"].get<std::string>();
            output.amount = o["amount"].get<int64_t>();
            output.desc = o["desc"].get<std::string>();
            if (output.payer == APP) {
                app_outputs.push_back(output);
            }
            outputs.push_back(std::move(output));
        }
        std::string error;
        if (0 != bsx::checkFeeOutputs(
                     error, outputs,
                     {feeTx(app_a ? A : B, coin_send, value, fees, bsx::feeBoundBps(rule, fees))},
                     10000)) {
            munit_errorf("%s: %s", name.c_str(), error.c_str());
        }
        // The module knows only its own lock, so a provider's fee in the other can preempt the
        // rule it prices
        if (vector.value("provider_pays", false)) {
            continue;
        }
        if (rv != 0 || estimate.size() != app_outputs.size()) {
            munit_errorf("%s: priced %zu outputs", name.c_str(), estimate.size());
        }
        // A collapse is priced without the turn, on its first recipient
        const bool same_recipient = vector["turn"].get<int>() == 0;
        for (size_t i = 0; i < estimate.size(); i++) {
            if (estimate[i].m_value != app_outputs[i].amount ||
                (same_recipient && (estimate[i].m_address != app_outputs[i].address ||
                                    estimate[i].m_desc != app_outputs[i].desc))) {
                munit_errorf("%s: priced %" PRId64 " to %s", name.c_str(), estimate[i].m_value,
                             estimate[i].m_address.c_str());
            }
        }
    }
    return MUNIT_OK;
}

MunitResult test_fee_vector_minimums(const MunitParameter params[], void *data)
{
    const Interfaces cis;
    for (const auto &vector : vectors()["minimums"]) {
        const int coin_from = vector["coin_from"].get<int>();
        const bsx::CoinInterface &ci = cis[coin_from];
        FeeRule rule;
        std::vector<bsx::AppFee> fees;
        appFeesFor(rule, fees, ci, vector, coin_from, vector["coin_to"].get<int>());
        std::vector<unsigned char> lock_script;
        munit_assert_int(0, ==,
                         bsx::decode_hex(lock_script, vector["lock_script"].get<std::string>()));
        const int64_t minimum = vector["minimum"].get<int64_t>();
        const int64_t found = bsx::feeMinimum(ci, rule, fees, lock_script);
        std::vector<bsx::SwapFeeOutput> estimate;
        if (found != minimum || 0 != bsx::appFeeOutputs(estimate, ci, rule, fees, minimum) ||
            0 == bsx::appFeeOutputs(estimate, ci, rule, fees, minimum - 1)) {
            munit_errorf("%s: minimum %" PRId64, vector["name"].get<std::string>().c_str(), found);
        }
    }
    return MUNIT_OK;
}

MunitResult test_fee_outputs_check(const MunitParameter params[], void *data)
{
    std::vector<bsx::AppFee> fees(2);
    fees[0].address = "ltc1qfirst";
    fees[1].address = "ltc1qsecond";
    auto output = [](int payer, int lock, int coin, const char *address, int64_t amount) {
        FeeOutput out;
        out.payer = payer;
        out.lock = lock;
        out.coin = coin;
        out.address = address;
        out.amount = amount;
        return out;
    };
    std::string error;
    auto check = [&](const std::vector<FeeOutput> &outputs, int64_t bound = 30, int64_t cap = 500) {
        error.clear();
        return bsx::checkFeeOutputs(error, outputs, {feeTx(A, LTC, 1000000, fees, bound)}, cap);
    };
    const std::vector<FeeOutput> good{output(APP, A, LTC, "ltc1qfirst", 1500),
                                      output(APP, A, LTC, "ltc1qsecond", 1500),
                                      output(PROVIDER, B, BTC, "bc1qanyone", 99999)};
    munit_assert_int(0, ==, check(good));
    munit_assert_int(0, ==, check({}));

    munit_assert_int(0, !=, check({output(APP, A, LTC, "ltc1qfirst", 3001)}));
    munit_assert_string_equal(error.c_str(), "The fees exceed the server's announced rules");
    munit_assert_int(0, !=, check({output(APP, A, LTC, "ltc1qother", 1)}));
    munit_assert_string_equal(error.c_str(),
                              "A fee pays an address the server's rules do not name");
    munit_assert_int(0, !=, check({output(APP, B, LTC, "ltc1qfirst", 1)}));
    munit_assert_string_equal(error.c_str(), "A fee the app pays is outside its own lock");
    munit_assert_int(0, !=, check({output(APP, A, BTC, "ltc1qfirst", 1)}));
    munit_assert_int(0, !=, check({output(APP, A, LTC, "ltc1qfirst", 50001)}, 600));
    munit_assert_string_equal(error.c_str(), "The fees exceed the app's fee limit");
    munit_assert_int(0, !=, check({output(APP, A, LTC, "ltc1qfirst", 1000001)}, 10000, 10000));
    munit_assert_string_equal(error.c_str(), "The fees exceed the swap amount");

    munit_assert_int(0, !=, check({output(APP, SPEND, LTC, "ltc1qfirst", 1500)}));
    munit_assert_string_equal(error.c_str(), "A fee the app pays is outside its own lock");
    auto follow = [&](const std::vector<FeeOutput> &outputs) {
        error.clear();
        return bsx::checkFeeOutputs(
            error, outputs,
            {feeTx(B, BTC, 500000, {}, 0), feeTx(SPEND, LTC, 1000000, fees, 30, true)}, 500);
    };
    munit_assert_int(0, ==,
                     follow({output(APP, SPEND, LTC, "ltc1qfirst", 1500),
                             output(APP, SPEND, LTC, "ltc1qsecond", 1500)}));
    munit_assert_int(0, !=, follow({output(APP, SPEND, LTC, "ltc1qfirst", 3001)}));
    munit_assert_string_equal(error.c_str(), "The fees exceed the server's announced rules");
    munit_assert_int(0, !=, follow({output(PROVIDER, SPEND, LTC, "ltc1qfirst", 1500)}));
    munit_assert_string_equal(error.c_str(),
                              "A fee on what the app receives is said to be paid by another party");
    munit_assert_int(0, !=, follow({output(PROVIDER, SPEND, BTC, "ltc1qfirst", 999000)}));
    munit_assert_string_equal(error.c_str(), "A fee's coin is not the coin of its lock");
    munit_assert_int(0, !=, follow({output(APP, B, BTC, "ltc1qfirst", 1)}));
    munit_assert_string_equal(error.c_str(),
                              "A fee pays an address the server's rules do not name");

    std::vector<bsx::AppFee> fees_b(1);
    fees_b[0].address = "bc1qfirst";
    auto both = [&](int64_t on_b, int64_t on_spend) {
        error.clear();
        return bsx::checkFeeOutputs(
            error,
            {output(APP, B, BTC, "bc1qfirst", on_b),
             output(APP, SPEND, LTC, "ltc1qfirst", on_spend)},
            {feeTx(B, BTC, 500000, fees_b, 300), feeTx(SPEND, LTC, 1000000, fees, 300, true)}, 500);
    };
    munit_assert_int(0, ==, both(12500, 25000));
    munit_assert_int(0, !=, both(12500, 25001));
    munit_assert_string_equal(error.c_str(), "The fees exceed the app's fee limit");
    munit_assert_int(0, !=, both(12501, 25000));
    munit_assert_string_equal(error.c_str(), "The fees exceed the app's fee limit");
    return MUNIT_OK;
}

MunitResult test_fee_outputs_referrer(const MunitParameter params[], void *data)
{
    const Interfaces cis;
    std::vector<unsigned char> script{0x00, 20};
    script.resize(22, 0x11);
    FeeSpec web;
    web.coin = LTC;
    web.bps = 100;
    web.payer = {APP};
    munit_assert_int(0, ==, cis[LTC].getAddressForScript(web.address, script));
    web.referrers = true;
    FeeRule group;
    group.coin_a = LTC;
    group.coin_b = BTC;
    group.fees = {web};
    std::vector<bsx::AppFee> app_fees;
    FeeRule rule;
    munit_assert_int(0, ==, bsx::appFees(app_fees, rule, cis[LTC], {group}, LTC, A));
    munit_assert_size(app_fees.size(), ==, 1);
    munit_assert(app_fees[0].referrers);

    std::vector<bsx::AppFee> allows(1), plain(1), plain_btc(1);
    allows[0].bps = 100;
    allows[0].address = "ltc1qweb";
    allows[0].referrers = true;
    plain[0].address = "ltc1qweb";
    plain_btc[0].address = "bc1qweb";
    auto output = [](int lock, int coin, const char *address, int64_t amount) {
        FeeOutput out;
        out.payer = APP;
        out.lock = lock;
        out.coin = coin;
        out.address = address;
        out.amount = amount;
        return out;
    };
    std::string error;
    auto check = [&](const std::vector<bsx::FeeTx> &txs, const std::vector<FeeOutput> &outputs,
                     bool referred) {
        error.clear();
        return bsx::checkFeeOutputs(error, outputs, txs, 500, referred);
    };
    const std::vector<bsx::FeeTx> one{feeTx(A, LTC, 1000000, allows, 100)};
    const std::vector<FeeOutput> split{output(A, LTC, "ltc1qweb", 5000),
                                       output(A, LTC, "ltc1qalice", 5000)};
    munit_assert_int(0, ==, check(one, split, true));
    munit_assert_int(0, ==, check(one, {output(A, LTC, "ltc1qalice", 10000)}, true));

    munit_assert_int(0, !=, check(one, split, false));
    munit_assert_string_equal(error.c_str(),
                              "A fee pays an address the server's rules do not name");
    munit_assert_int(0, !=, check({feeTx(A, LTC, 1000000, plain, 100)}, split, true));
    munit_assert_string_equal(error.c_str(),
                              "A fee pays an address the server's rules do not name");
    munit_assert_int(
        0, !=,
        check(one, {output(A, LTC, "ltc1qweb", 5000), output(A, LTC, "ltc1qalice", 5001)}, true));
    munit_assert_string_equal(error.c_str(), "The fees exceed the server's announced rules");

    const std::vector<bsx::FeeTx> two{feeTx(A, LTC, 1000000, allows, 100),
                                      feeTx(B, BTC, 1000000, plain_btc, 100)};
    munit_assert_int(
        0, ==,
        check(two, {output(A, LTC, "ltc1qalice", 10000), output(B, BTC, "bc1qweb", 10000)}, true));
    munit_assert_int(0, !=, check(two, {output(B, BTC, "bc1qalice", 10000)}, true));
    munit_assert_string_equal(error.c_str(),
                              "A fee pays an address the server's rules do not name");

    // A partner fee on the same tx keeps its address; a referrer takes at most its fee
    std::vector<bsx::AppFee> with_partner(2);
    with_partner[0] = allows[0];
    with_partner[0].bps = 50;
    with_partner[1].bps = 50;
    with_partner[1].address = "ltc1qpartner";
    const std::vector<bsx::FeeTx> shared{feeTx(A, LTC, 1000000, with_partner, 100)};
    munit_assert_int(0, ==,
                     check(shared,
                           {output(A, LTC, "ltc1qweb", 2500), output(A, LTC, "ltc1qalice", 2500),
                            output(A, LTC, "ltc1qpartner", 5000)},
                           true));
    munit_assert_int(0, !=,
                     check(shared,
                           {output(A, LTC, "ltc1qweb", 2500), output(A, LTC, "ltc1qalice", 2500),
                            output(A, LTC, "ltc1qmallory", 5000)},
                           true));
    munit_assert_string_equal(
        error.c_str(), "Fees to addresses the server's rules do not name exceed its referrer fees");
    munit_assert_int(
        0, !=,
        check(shared, {output(A, LTC, "ltc1qalice", 5001), output(A, LTC, "ltc1qpartner", 4999)},
              true));
    // A small fee raised to clear its address's dust may go wholly to the referrer
    with_partner[0].dust = 7000;
    const std::vector<bsx::FeeTx> raised{feeTx(A, LTC, 1000000, with_partner, 200)};
    munit_assert_int(
        0, ==,
        check(raised, {output(A, LTC, "ltc1qalice", 7000), output(A, LTC, "ltc1qpartner", 5000)},
              true));
    munit_assert_int(
        0, !=,
        check(raised, {output(A, LTC, "ltc1qalice", 7001), output(A, LTC, "ltc1qpartner", 5000)},
              true));
    return MUNIT_OK;
}

MunitResult test_fee_on_the_lock_a_spend(const MunitParameter params[], void *data)
{
    const Interfaces cis;
    auto address = [&](unsigned char fill) {
        std::vector<unsigned char> script{0x00, 20};
        script.resize(22, fill);
        std::string out;
        munit_assert_int(0, ==, cis[LTC].getAddressForScript(out, script));
        return out;
    };
    FeeSpec on_lock;
    on_lock.coin = LTC;
    on_lock.bps = 50;
    on_lock.payer = {APP};
    on_lock.address = address(0x11);
    FeeSpec on_spend = on_lock;
    on_spend.address = address(0x22);
    on_spend.tx = SPEND;
    FeeRule group;
    group.coin_a = LTC;
    group.coin_b = BTC;
    group.fees = {on_lock, on_spend};

    std::vector<bsx::AppFee> fees;
    FeeRule rule;
    munit_assert_int(0, ==, bsx::appFees(fees, rule, cis[LTC], {group}, LTC, SPEND));
    munit_assert_size(fees.size(), ==, 1);
    munit_assert_string_equal(fees[0].address.c_str(), on_spend.address.c_str());
    for (const int lock : {A, B}) {
        munit_assert_int(0, ==, bsx::appFees(fees, rule, cis[LTC], {group}, LTC, lock));
        munit_assert_size(fees.size(), ==, 1);
        munit_assert_string_equal(fees[0].address.c_str(), on_lock.address.c_str());
    }
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"fee_value", test_fee_value, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"fee_bound", test_fee_bound, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"fee_minimum_without_fees", test_fee_minimum_without_fees, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"fee_vector_dust", test_fee_vector_dust, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"fee_vector_ladders", test_fee_vector_ladders, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"fee_vector_outputs", test_fee_vector_outputs, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"fee_vector_minimums", test_fee_vector_minimums, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"fee_outputs_check", test_fee_outputs_check, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"fee_outputs_referrer", test_fee_outputs_referrer, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"fee_on_the_lock_a_spend", test_fee_on_the_lock_a_spend, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_fees_tests() { return tests; }
