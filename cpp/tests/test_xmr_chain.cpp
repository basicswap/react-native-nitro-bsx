/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "BSXContext.h"
#include "coins/xmr/xmr.h"
#include "util/str.h"
#include "wallet/xmr/chain.h"
#include "wallet/xmr/reserve_proof.h"

#include "fake_http_server.h"
#include "xmr_fake_chain.h"
#include "xmr_test_helpers.h"
#include "xmr_wallet_helpers.h"

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <thread>
#include <vector>

namespace {

constexpr uint64_t BASE_HEIGHT = 20000;
constexpr uint64_t PREFIX_OUTPUTS = 200000;
constexpr uint64_t LOCK_AMOUNT = 1500000000000;

class ChainPump {
  public:
    explicit ChainPump(bsx::xmr::Chain &chain) : m_chain(chain)
    {
        chain.m_info_refresh_seconds = 1;
        chain.m_info_retry_seconds = 1;
        chain.m_tx_refresh_seconds = 1;
        chain.scanner().m_tip_refresh_seconds = 1;
        chain.scanner().m_agreement_refresh_seconds = 1;
        chain.scanner().m_anchor_recheck_seconds = 1;
    }

    bool until(const std::function<bool()> &done, int millis = 30000)
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(millis);
        while (std::chrono::steady_clock::now() < deadline) {
            m_chain.update(m_now++);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    }

  private:
    bsx::xmr::Chain &m_chain;
    int64_t m_now{1000};
};

bool swept(bsx::xmr::Chain &chain, int64_t id)
{
    const int state = chain.sweep(id).m_state;
    return state == bsx::ViewKeySweepStates::BUILT || state == bsx::ViewKeySweepStates::FAILED;
}

} // namespace

MunitResult test_xmr_chain_sweeps_lock(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), lock = testWallet(ci), user = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    const auto paid = payLock(*fake, ci, lock, LOCK_AMOUNT);
    FakeDaemon first(fake), second(fake);
    bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
    ChainPump pump(chain);

    munit_assert_int(1, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    chain.watchLock(1, lockOf(lock, BASE_HEIGHT, LOCK_AMOUNT));
    munit_assert_true(pump.until(
        [&] { return chain.lockStatus(1).m_state == bsx::ViewKeyLockStates::CONFIRMED; }));
    const bsx::ViewKeyLockStatus status = chain.lockStatus(1);
    munit_assert_memory_equal(32, status.m_txid.data(), paid.data());
    munit_assert_uint64(status.m_value, ==, LOCK_AMOUNT);
    // The tx pruned, then its prunable hash, as the daemon served them
    munit_assert_size(status.m_tx_data.size(), >, 32);
    bsx::xmr::Tx lock_tx;
    std::vector<unsigned char> lock_txid;
    munit_assert_int(
        0, ==,
        ci.parsePrunedTx(lock_tx, std::span(status.m_tx_data.data(), status.m_tx_data.size() - 32),
                         std::span(status.m_tx_data.data() + status.m_tx_data.size() - 32, 32),
                         &lock_txid));
    munit_assert_memory_equal(32, lock_txid.data(), paid.data());

    munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_true(pump.until([&] { return swept(chain, 1); }));
    const bsx::ViewKeySweep sweep = chain.sweep(1);
    munit_assert_int(sweep.m_state, ==, bsx::ViewKeySweepStates::BUILT);
    munit_assert_true(fake->distributionFroms() == std::vector<uint64_t>{0});

    bsx::xmr::Tx tx;
    std::vector<unsigned char> txid;
    munit_assert_int(0, ==, ci.parseTx(tx, sweep.m_tx_data, &txid));
    munit_assert_true(txid == sweep.m_txid);
    munit_assert_size(tx.inputs.size(), ==, 1);
    uint64_t member = 0;
    bool has_real = false;
    for (const uint64_t offset : tx.inputs[0].key_offsets) {
        member += offset;
        has_real |= member == fake->globalIndexOf(paid, 0);
    }
    munit_assert_true(has_real);
    std::vector<bsx::xmr::OwnedOutput> owned;
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, user.a, user.spend_pubkeys));
    munit_assert_size(owned.size(), ==, 1);
    munit_assert_uint64(owned[0].amount + tx.fee, ==, LOCK_AMOUNT);

    std::vector<unsigned char> cache;
    munit_assert_true(chain.takeCache(cache));
    munit_assert_size(cache.size(), >, 0);
    std::vector<unsigned char> again;
    munit_assert_false(chain.takeCache(again));

    chain.sendTx(1, sweep.m_txid, sweep.m_tx_data);
    munit_assert_true(pump.until([&] { return fake->sent().size() == 2; }));
    munit_assert_true(pump.until([&] { return chain.txStatus(1).m_accepted; }));
    munit_assert_uint64(chain.txStatus(1).m_depth, ==, 0);
    fake->mineSent();
    fake->addBlock();
    fake->addBlock();
    munit_assert_true(pump.until([&] { return chain.txStatus(1).m_depth == 3; }));

    // A second chain starts from the cache, so only the tail above it is fetched.
    const uint64_t cached_tip = BASE_HEIGHT + 13;
    const TestWallet next = testWallet(ci);
    const auto next_paid = payLock(*fake, ci, next, LOCK_AMOUNT);
    FakeDaemon third(fake);
    bsx::xmr::Chain from_cache(ci, {third.m_client});
    ChainPump next_pump(from_cache);
    from_cache.loadCache(cache);
    from_cache.watchLock(7, lockOf(next, BASE_HEIGHT + 17, LOCK_AMOUNT));
    munit_assert_true(next_pump.until(
        [&] { return from_cache.lockStatus(7).m_state == bsx::ViewKeyLockStates::CONFIRMED; }));
    const bsx::ViewKeyLockStatus next_status = from_cache.lockStatus(7);
    munit_assert_memory_equal(32, next_status.m_txid.data(), next_paid.data());
    munit_assert_int(0, ==, from_cache.startLockSweep(7, next.b, user.std_dest));
    munit_assert_true(next_pump.until([&] { return swept(from_cache, 7); }));
    munit_assert_int(from_cache.sweep(7).m_state, ==, bsx::ViewKeySweepStates::BUILT);
    munit_assert_uint64(fake->distributionFroms().back(), ==, cached_tip - 720 + 1);

    chain.forget(1);
    munit_assert_int(chain.lockStatus(1).m_state, ==, bsx::ViewKeyLockStates::SCANNING);
    munit_assert_int(chain.sweep(1).m_state, ==, bsx::ViewKeySweepStates::NONE);
    munit_assert_false(chain.txStatus(1).m_accepted);
    chain.stop();
    from_cache.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_chain_lock_spend_key(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), lock = testWallet(ci), user = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    payLock(*fake, ci, lock, LOCK_AMOUNT);
    FakeDaemon first(fake), second(fake);
    bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
    ChainPump pump(chain);

    bsx::ViewKeyLock watched = lockOf(lock, BASE_HEIGHT, LOCK_AMOUNT);
    chain.watchLock(1, watched);
    munit_assert_true(pump.until(
        [&] { return chain.lockStatus(1).m_state == bsx::ViewKeyLockStates::CONFIRMED; }));
    const auto build = [&](uint32_t priority) {
        chain.dropSweep(1);
        munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest, priority));
        munit_assert_true(pump.until([&] { return swept(chain, 1); }));
        const bsx::ViewKeySweep sweep = chain.sweep(1);
        munit_assert_int(sweep.m_state, ==, bsx::ViewKeySweepStates::BUILT);
        return sweep;
    };
    const uint64_t priority_fee = build(4).m_fee;
    const bsx::ViewKeySweep sweep = build(0);
    munit_assert_uint64(priority_fee, >, sweep.m_fee);

    chain.sendTx(1, sweep.m_txid, sweep.m_tx_data);
    munit_assert_true(pump.until([&] { return chain.txStatus(1).m_accepted; }));
    fake->mineSent();
    fake->addBlock();
    munit_assert_true(pump.until([&] {
        return chain.txStatus(1).m_depth == 2 && chain.scannedHeight(1) >= chain.chainHeight();
    }));
    munit_assert_size(chain.spends(1).size(), ==, 0);

    watched.m_spend_key = lock.b;
    chain.watchLock(1, watched);
    munit_assert_true(pump.until([&] { return chain.spends(1).size() == 1; }));
    munit_assert_true(chain.spends(1)[0].m_txid == sweep.m_txid);
    munit_assert_size(chain.outputs(1).size(), ==, 1);
    chain.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_chain_refresh_tip(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), lock = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    FakeDaemon first(fake), second(fake);
    bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
    ChainPump pump(chain);

    chain.watchLock(1, lockOf(lock, BASE_HEIGHT, LOCK_AMOUNT));
    munit_assert_true(pump.until(
        [&] { return chain.chainHeight() >= 0 && chain.scannedHeight(1) == chain.chainHeight(); }));
    chain.m_info_refresh_seconds = 1000;
    chain.m_info_retry_seconds = 1000;
    chain.scanner().m_tip_refresh_seconds = 1000;
    pump.until([] { return false; }, 300);
    const int64_t height = chain.chainHeight();

    fake->addBlock();
    munit_assert_false(pump.until([&] { return chain.chainHeight() > height; }, 200));
    chain.refreshTip();
    munit_assert_true(pump.until(
        [&] { return chain.chainHeight() == height + 1 && chain.scannedHeight(1) == height + 1; },
        500));
    return MUNIT_OK;
}

MunitResult test_xmr_chain_restore_checks_its_block(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), lock = testWallet(ci), other = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    fake->addBlock();
    const uint64_t lock_height =
        fake->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    uint64_t tip = 0;
    for (int i = 0; i < 20; ++i) {
        tip = fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    // As the engine watches: no amount or depth
    const auto engine_watch = [&](uint64_t start) {
        bsx::ViewKeyLock watched;
        watched.m_view_key = lock.a;
        watched.m_spend_pubkey = lock.spend_pubkeys[0];
        watched.m_start_height = start;
        return watched;
    };
    const auto at_tip = [&](bsx::xmr::Chain &chain) {
        return chain.scannedHeight(1) == (int64_t)tip;
    };
    uint64_t resume = 0;
    std::string saved;
    {
        bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
        ChainPump pump(chain);
        chain.watchLock(1, engine_watch(BASE_HEIGHT));
        munit_assert_true(pump.until([&] { return at_tip(chain); }));
        resume = tip - 10;
        saved = chain.savedOutputs(1, resume);
    }
    const nlohmann::json j = nlohmann::json::parse(saved);
    munit_assert_size(j["outputs"].size(), ==, 1);
    munit_assert_uint64(j["block"]["height"].get<uint64_t>(), ==, resume - 1);
    const std::string anchor_id = j["block"]["id"].get<std::string>();
    const std::string block_id = bsx::hex_str(fake->blockId(resume - 1).data(), 32);
    munit_assert_string_equal(anchor_id.c_str(), block_id.c_str());

    const auto restart = [&](bsx::xmr::Chain &chain) {
        chain.watchLock(1, engine_watch(resume));
        munit_assert_int(0, ==, chain.restoreOutputs(1, saved, BASE_HEIGHT));
    };
    {
        const size_t served = fake->servedBatches().size();
        bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
        ChainPump pump(chain);
        restart(chain);
        munit_assert_true(pump.until([&] { return at_tip(chain); }));
        const auto batches = fake->servedBatches();
        for (size_t i = served; i < batches.size(); ++i) {
            munit_assert_uint64(batches[i].m_start, >=, resume);
        }
        const auto outputs = chain.outputs(1);
        munit_assert_size(outputs.size(), ==, 1);
        munit_assert_uint64(outputs[0].m_height, ==, lock_height);
    }

    // While the scan was stopped, a reorg deeper than its resume margin moved the lock a block on
    fake->truncate(lock_height);
    fake->addBlock({sendTx({toDest(other.std_dest, LOCK_AMOUNT)}, false)});
    const uint64_t moved_height =
        fake->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    for (int i = 0; i < 20; ++i) {
        tip = fake->addBlock();
    }
    {
        bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
        ChainPump pump(chain);
        restart(chain);
        munit_assert_true(pump.until([&] { return at_tip(chain); }));
        const auto outputs = chain.outputs(1);
        munit_assert_size(outputs.size(), ==, 1);
        munit_assert_uint64(outputs[0].m_height, ==, moved_height);
    }
    {
        bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
        chain.watchLock(1, engine_watch(resume + 1));
        munit_assert_int(1, ==, chain.restoreOutputs(1, saved, BASE_HEIGHT));
        munit_assert_size(chain.outputs(1).size(), ==, 0);
    }
    return MUNIT_OK;
}

MunitResult test_xmr_chain_sweep_takes_the_largest(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), lock = testWallet(ci), user = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    payLock(*fake, ci, lock, LOCK_AMOUNT);
    // As many more as one sweep carries; the smallest is left behind
    constexpr uint64_t EXTRA = LOCK_AMOUNT / 100;
    std::vector<bsx::xmr::Tx> extra;
    uint64_t swept_amount = LOCK_AMOUNT;
    for (size_t i = 0; i < bsx::xmr::Chain::MAX_LOCK_SWEEP_INPUTS; ++i) {
        extra.push_back(sendTx({toDest(lock.std_dest, EXTRA + i)}, false));
        swept_amount += i > 0 ? EXTRA + i : 0;
    }
    fake->addBlock(extra);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
    ChainPump pump(chain);

    chain.watchLock(1, lockOf(lock, BASE_HEIGHT, LOCK_AMOUNT));
    munit_assert_true(pump.until([&] {
        const auto outputs = chain.outputs(1);
        return outputs.size() == bsx::xmr::Chain::MAX_LOCK_SWEEP_INPUTS + 1 &&
               std::all_of(outputs.begin(), outputs.end(),
                           [](const bsx::ViewKeyOutput &o) { return o.m_spendable; });
    }));
    munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_true(pump.until([&] { return swept(chain, 1); }));
    const bsx::ViewKeySweep sweep = chain.sweep(1);
    munit_assert_int(sweep.m_state, ==, bsx::ViewKeySweepStates::BUILT);

    bsx::xmr::Tx tx;
    munit_assert_int(0, ==, ci.parseTx(tx, sweep.m_tx_data, nullptr));
    munit_assert_size(tx.inputs.size(), ==, bsx::xmr::Chain::MAX_LOCK_SWEEP_INPUTS);
    std::vector<bsx::xmr::OwnedOutput> owned;
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, user.a, user.spend_pubkeys));
    munit_assert_size(owned.size(), ==, 1);
    munit_assert_uint64(owned[0].amount + tx.fee, ==, swept_amount);
    return MUNIT_OK;
}

MunitResult test_xmr_chain_sweep_refusals(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), lock = testWallet(ci), user = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    fake->addBlock();
    fake->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    for (int i = 0; i < 8; ++i) {
        fake->addBlock();
    }
    FakeDaemon only(fake);
    bsx::xmr::Chain chain(ci, {only.m_client});
    ChainPump pump(chain);
    chain.watchLock(1, lockOf(lock, BASE_HEIGHT, LOCK_AMOUNT));
    munit_assert_int(1, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_true(pump.until(
        [&] { return chain.lockStatus(1).m_state == bsx::ViewKeyLockStates::CONFIRMED; }));
    munit_assert_true(pump.until([&] { return chain.chainHeight() == (int64_t)BASE_HEIGHT + 9; }));
    // Nine blocks deep, one short of spendable at get_info's height
    munit_assert_int(2, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_int(1, ==, chain.startLockSweep(2, lock.b, user.std_dest));
    fake->addBlock();
    munit_assert_true(pump.until([&] { return chain.chainHeight() == (int64_t)BASE_HEIGHT + 10; }));

    fake->m_spent_key_images = true;
    munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_true(pump.until([&] { return swept(chain, 1); }));
    const bsx::ViewKeySweep spent = chain.sweep(1);
    munit_assert_int(spent.m_state, ==, bsx::ViewKeySweepStates::FAILED);
    munit_assert_string_equal(spent.m_error.c_str(), "an input is already spent");
    fake->m_spent_key_images = false;

    fake->m_short_outs = true;
    munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_int(chain.sweep(1).m_state, ==, bsx::ViewKeySweepStates::BUILDING);
    munit_assert_true(pump.until([&] { return swept(chain, 1); }));
    const bsx::ViewKeySweep short_outs = chain.sweep(1);
    munit_assert_string_equal(short_outs.m_error.c_str(), "get_outs answered other outputs");
    fake->m_short_outs = false;

    fake->m_long_outs = true;
    munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_true(pump.until([&] { return swept(chain, 1); }));
    const bsx::ViewKeySweep long_outs = chain.sweep(1);
    munit_assert_string_equal(long_outs.m_error.c_str(), "get_outs answered other outputs");
    fake->m_long_outs = false;

    munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_true(pump.until([&] { return swept(chain, 1); }));
    const bsx::ViewKeySweep sweep = chain.sweep(1);
    munit_assert_int(sweep.m_state, ==, bsx::ViewKeySweepStates::BUILT);
    // Built is kept: asking again doesn't rebuild
    munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_true(chain.sweep(1).m_tx_data == sweep.m_tx_data);

    fake->m_refuse_sends = true;
    chain.sendTx(1, sweep.m_txid, sweep.m_tx_data);
    munit_assert_true(pump.until([&] { return !chain.txStatus(1).m_error.empty(); }));
    munit_assert_false(chain.txStatus(1).m_accepted);
    const bsx::ViewKeyTxStatus refused = chain.txStatus(1);
    munit_assert_not_null(strstr(refused.m_error.c_str(), "double spend"));
    fake->m_refuse_sends = false;
    chain.sendTx(1, sweep.m_txid, sweep.m_tx_data);
    munit_assert_true(pump.until([&] { return chain.txStatus(1).m_accepted; }));
    munit_assert_true(chain.txStatus(1).m_error.empty());

    // Each build fetches the distribution afresh
    munit_assert_size(fake->distributionFroms().size(), ==, 4);

    // A transfer pays its further outputs beside the amount; a sweep can't carry them
    const TestWallet fee_to = testWallet(ci);
    const std::vector<bsx::ViewKeyOutput> found = chain.outputs(1);
    munit_assert_size(found.size(), ==, 1);
    bsx::ViewKeySpend spend;
    spend.m_source = 1;
    spend.m_inputs = {{found[0].m_txid, found[0].m_index}};
    spend.m_spend_key = lock.b;
    spend.m_dest = user.std_dest;
    spend.m_outputs = {{fee_to.std_dest, 3000000000}, {fee_to.sub_dest, 2000000000}};
    munit_assert_int(1, ==, chain.startSpend(3, spend));
    spend.m_amount = LOCK_AMOUNT / 2;
    munit_assert_int(0, ==, chain.startSpend(3, spend));
    munit_assert_true(pump.until([&] { return swept(chain, 3); }));
    const bsx::ViewKeySweep paid = chain.sweep(3);
    munit_assert_int(paid.m_state, ==, bsx::ViewKeySweepStates::BUILT);
    bsx::xmr::Tx tx;
    munit_assert_int(0, ==, ci.parseTx(tx, paid.m_tx_data));
    munit_assert_size(tx.outputs.size(), ==, 4);
    std::vector<bsx::xmr::OwnedOutput> owned;
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, user.a, user.spend_pubkeys));
    munit_assert_size(owned.size(), ==, 1);
    munit_assert_uint64(owned[0].amount, ==, LOCK_AMOUNT / 2);
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, fee_to.a, fee_to.spend_pubkeys));
    munit_assert_size(owned.size(), ==, 2);
    munit_assert_uint64(owned[0].amount + owned[1].amount, ==, 5000000000);
    munit_assert_uint64(owned[0].spend_pubkey_index + owned[1].spend_pubkey_index, ==, 1);
    // Another output is another spend, built afresh
    munit_assert_int(0, ==, chain.startSpend(3, spend));
    munit_assert_int(chain.sweep(3).m_state, ==, bsx::ViewKeySweepStates::BUILT);
    spend.m_outputs[1].second += 1;
    munit_assert_int(0, ==, chain.startSpend(3, spend));
    munit_assert_int(chain.sweep(3).m_state, ==, bsx::ViewKeySweepStates::BUILDING);
    chain.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_chain_distribution_cache(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), lock = testWallet(ci), user = testWallet(ci);

    std::vector<unsigned char> cache;
    {
        auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
        payLock(*fake, ci, lock, LOCK_AMOUNT);
        FakeDaemon only(fake);
        bsx::xmr::Chain chain(ci, {only.m_client});
        ChainPump pump(chain);
        chain.m_cache_margin = 5;
        chain.watchLock(1, lockOf(lock, BASE_HEIGHT, LOCK_AMOUNT));
        munit_assert_true(pump.until(
            [&] { return chain.lockStatus(1).m_state == bsx::ViewKeyLockStates::CONFIRMED; }));
        munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest));
        munit_assert_true(pump.until([&] { return swept(chain, 1); }));
        munit_assert_int(chain.sweep(1).m_state, ==, bsx::ViewKeySweepStates::BUILT);
        munit_assert_true(chain.takeCache(cache));
        chain.stop();
    }

    // Another chain's counts don't continue the cache: it is dropped and fetched from 0.
    auto other = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS - 5000);
    payLock(*other, ci, lock, LOCK_AMOUNT);
    FakeDaemon only(other);
    bsx::xmr::Chain chain(ci, {only.m_client});
    ChainPump pump(chain);
    chain.loadCache(cache);
    chain.watchLock(1, lockOf(lock, BASE_HEIGHT, LOCK_AMOUNT));
    munit_assert_true(pump.until(
        [&] { return chain.lockStatus(1).m_state == bsx::ViewKeyLockStates::CONFIRMED; }));
    munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_true(pump.until([&] { return swept(chain, 1); }));
    munit_assert_int(chain.sweep(1).m_state, ==, bsx::ViewKeySweepStates::BUILT);
    const uint64_t cached_tip = BASE_HEIGHT + 13;
    munit_assert_true(other->distributionFroms() == std::vector<uint64_t>({cached_tip - 5 + 1, 0}));
    std::vector<unsigned char> rebuilt;
    munit_assert_true(chain.takeCache(rebuilt));
    munit_assert_size(rebuilt.size(), >, 0);
    munit_assert_false(rebuilt == cache);

    // An unreadable cache is ignored rather than trusted.
    FakeDaemon unread_daemon(other);
    bsx::xmr::Chain unread(ci, {unread_daemon.m_client});
    ChainPump unread_pump(unread);
    std::vector<unsigned char> garbage(cache.begin(), cache.begin() + cache.size() / 2);
    unread.loadCache(garbage);
    std::vector<unsigned char> none;
    munit_assert_false(unread.takeCache(none));
    unread.watchLock(1, lockOf(lock, BASE_HEIGHT, LOCK_AMOUNT));
    munit_assert_true(unread_pump.until(
        [&] { return unread.lockStatus(1).m_state == bsx::ViewKeyLockStates::CONFIRMED; }));
    munit_assert_int(0, ==, unread.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_true(unread_pump.until([&] { return swept(unread, 1); }));
    munit_assert_uint64(other->distributionFroms().back(), ==, 0);
    chain.stop();
    unread.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_chain_distribution_heights(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), lock = testWallet(ci), user = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    fake->addBlock();
    fake->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    for (int i = 0; i < 9; ++i) {
        fake->addBlock();
    }
    FakeDaemon only(fake);
    bsx::xmr::Chain chain(ci, {only.m_client});
    ChainPump pump(chain);
    chain.watchLock(1, lockOf(lock, BASE_HEIGHT, LOCK_AMOUNT));
    munit_assert_true(pump.until(
        [&] { return chain.lockStatus(1).m_state == bsx::ViewKeyLockStates::CONFIRMED; }));
    munit_assert_true(pump.until([&] { return chain.chainHeight() == (int64_t)BASE_HEIGHT + 10; }));

    fake->m_distribution_extra = 1;
    munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_true(pump.until([&] { return swept(chain, 1); }));
    const bsx::ViewKeySweep longer = chain.sweep(1);
    munit_assert_int(longer.m_state, ==, bsx::ViewKeySweepStates::FAILED);
    munit_assert_not_null(strstr(longer.m_error.c_str(), "unusable output distribution"));
    fake->m_distribution_extra = 0;

    fake->m_distribution_short = 1;
    munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_true(pump.until([&] { return swept(chain, 1); }));
    const bsx::ViewKeySweep shorter = chain.sweep(1);
    munit_assert_int(shorter.m_state, ==, bsx::ViewKeySweepStates::FAILED);
    munit_assert_not_null(
        strstr(shorter.m_error.c_str(), "output distribution outside the heights asked for"));
    fake->m_distribution_short = 0;

    munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_true(pump.until([&] { return swept(chain, 1); }));
    munit_assert_int(chain.sweep(1).m_state, ==, bsx::ViewKeySweepStates::BUILT);
    chain.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_chain_anchor(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::TESTNET);
    const TestWallet miner = testWallet(ci), lock = testWallet(ci), user = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    payLock(*fake, ci, lock, LOCK_AMOUNT);
    const uint64_t tip = BASE_HEIGHT + 13;
    FakeDaemon first(fake), second(fake);
    bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
    ChainPump pump(chain);
    constexpr int ahead = bsx::xmr::Scanner::ANCHOR_HEIGHT_AHEAD_TOLERANCE;
    // Later than every update's time, so the clock allows nothing past the tolerance
    const int64_t received = 1000000;
    std::array<unsigned char, 32> unknown;
    unknown.fill(0x07);

    chain.setAnchor(tip + 1, unknown, received);
    chain.watchLock(1, lockOf(lock, BASE_HEIGHT, LOCK_AMOUNT));
    int updates = 0;
    munit_assert_true(pump.until([&] {
        return chain.scannedHeight() == (int64_t)tip && chain.chainHeight() == (int64_t)tip &&
               ++updates > 50;
    }));
    munit_assert_int(chain.anchorState(), ==, bsx::ViewKeyAnchorStates::PENDING);
    munit_assert_int(chain.lockStatus(1).m_state, ==, bsx::ViewKeyLockStates::CONFIRMING);
    munit_assert_uint64(chain.lockStatus(1).m_depth, ==, 0);
    munit_assert_size(chain.outputs(1).size(), ==, 1);
    munit_assert_false(chain.outputs(1)[0].m_spendable);

    chain.setAnchor(BASE_HEIGHT, fake->blockId(BASE_HEIGHT), received);
    munit_assert_true(pump.until([&] {
        return chain.lockStatus(1).m_state == bsx::ViewKeyLockStates::CONFIRMED &&
               chain.outputs(1)[0].m_spendable;
    }));
    munit_assert_int(chain.anchorState(), ==, bsx::ViewKeyAnchorStates::VERIFIED);
    munit_assert_int(0, ==, chain.startLockSweep(1, lock.b, user.std_dest));
    munit_assert_true(pump.until([&] { return swept(chain, 1); }));
    const bsx::ViewKeySweep sweep = chain.sweep(1);
    munit_assert_int(sweep.m_state, ==, bsx::ViewKeySweepStates::BUILT);
    chain.sendTx(1, sweep.m_txid, sweep.m_tx_data);
    munit_assert_true(pump.until([&] { return chain.txStatus(1).m_accepted; }));
    const uint64_t mined = fake->mineSent();
    fake->addBlock();
    fake->addBlock();
    munit_assert_true(pump.until([&] { return chain.txStatus(1).m_depth == 3; }));

    while (fake->addBlock() < BASE_HEIGHT + ahead + 10) {
    }
    munit_assert_true(
        pump.until([&] { return chain.chainHeight() == (int64_t)BASE_HEIGHT + ahead; }));
    munit_assert_true(
        pump.until([&] { return chain.txStatus(1).m_depth == BASE_HEIGHT + ahead + 1 - mined; }));

    // No further tx checks, so only the anchor can take the depth back
    chain.m_tx_refresh_seconds = 1000000;
    updates = 0;
    munit_assert_true(pump.until([&] { return ++updates > 20; }));
    chain.setAnchor(BASE_HEIGHT, unknown, received);
    munit_assert_true(
        pump.until([&] { return chain.anchorState() == bsx::ViewKeyAnchorStates::DISPUTED; }));
    munit_assert_true(chain.txStatus(1).m_accepted);
    munit_assert_uint64(chain.txStatus(1).m_depth, ==, 0);
    munit_assert_uint64(chain.lockStatus(1).m_depth, ==, 0);
    munit_assert_false(chain.outputs(1)[0].m_spendable);
    chain.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_chain_tx_depth_needs_k(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    auto other = std::make_shared<FakeChain>(*fake);
    FakeDaemon first(fake), second(other);
    bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
    ChainPump pump(chain);
    const auto send = [&](int64_t id) {
        std::vector<unsigned char> bytes, txid;
        bsx::xmr::Tx tx;
        munit_assert_int(0, ==,
                         ci.serializeTx(bytes, sendTx({toDest(user.std_dest, 1000)}, false)));
        munit_assert_int(0, ==, ci.parseTx(tx, bytes, &txid));
        chain.sendTx(id, txid, bytes);
        munit_assert_true(pump.until([&] { return chain.txStatus(id).m_accepted; }));
    };
    // Until both daemons have been asked again, and answered
    const auto settle = [&] {
        const uint64_t first_asked = fake->m_get_transactions_requests;
        const uint64_t second_asked = other->m_get_transactions_requests;
        int updates = 0;
        munit_assert_true(pump.until([&] {
            return fake->m_get_transactions_requests >= first_asked + 2 &&
                   other->m_get_transactions_requests >= second_asked + 2 && ++updates > 20;
        }));
    };

    send(1);
    fake->mineSent();
    fake->addBlock();
    settle();
    munit_assert_uint64(chain.txStatus(1).m_depth, ==, 0);
    other->mineSent();
    other->addBlock();
    munit_assert_true(pump.until([&] { return chain.txStatus(1).m_depth == 2; }));

    send(2);
    fake->mineSent();
    other->addBlock();
    other->mineSent();
    fake->addBlock();
    settle();
    munit_assert_true(chain.txStatus(2).m_accepted);
    munit_assert_uint64(chain.txStatus(2).m_depth, ==, 0);
    munit_assert_uint64(chain.txStatus(1).m_depth, ==, 4);
    chain.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_chain_tx_missing_from_all(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    auto second = std::make_shared<FakeChain>(*fake), third = std::make_shared<FakeChain>(*fake);
    FakeDaemon first_daemon(fake), second_daemon(second), third_daemon(third);
    bsx::xmr::Chain chain(ci,
                          {first_daemon.m_client, second_daemon.m_client, third_daemon.m_client});
    ChainPump pump(chain);
    const auto build = [&](std::vector<unsigned char> &bytes, std::vector<unsigned char> &txid) {
        bsx::xmr::Tx tx;
        munit_assert_int(0, ==,
                         ci.serializeTx(bytes, sendTx({toDest(user.std_dest, 1000)}, false)));
        munit_assert_int(0, ==, ci.parseTx(tx, bytes, &txid));
    };
    const auto settle = [&] {
        const uint64_t asked[3] = {fake->m_get_transactions_requests,
                                   second->m_get_transactions_requests,
                                   third->m_get_transactions_requests};
        int updates = 0;
        munit_assert_true(pump.until([&] {
            return fake->m_get_transactions_requests >= asked[0] + 2 &&
                   second->m_get_transactions_requests >= asked[1] + 2 &&
                   third->m_get_transactions_requests >= asked[2] + 2 && ++updates > 20;
        }));
    };

    // Two of three answer without it, but the one with it in its pool keeps it from missing
    second->m_refuse_sends = true;
    third->m_refuse_sends = true;
    std::vector<unsigned char> pooled, pooled_txid;
    build(pooled, pooled_txid);
    chain.sendTx(1, pooled_txid, pooled);
    munit_assert_true(pump.until([&] { return chain.txStatus(1).m_accepted; }));
    settle();
    munit_assert_false(chain.txStatus(1).m_missing);

    // Tracked without a send, a tx none of them has is missing
    std::vector<unsigned char> unsent, unsent_txid;
    build(unsent, unsent_txid);
    chain.trackTx(2, unsent_txid);
    munit_assert_true(pump.until([&] { return chain.txStatus(2).m_missing; }));
    munit_assert_false(chain.txStatus(2).m_accepted);
    munit_assert_size(fake->sent().size(), ==, 1);
    chain.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_chain_fee_needs_k(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    auto other = std::make_shared<FakeChain>(*fake);
    fake->setFees({20000, 900000, 3200000, 40000000}, 100000);
    other->setFees({50000, 80000, 320000, 4000000}, 10000);
    const std::vector<uint64_t> capped = {40000, 160000, 640000, 8000000};
    FakeDaemon first(fake), second(other);
    bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
    ChainPump pump(chain);
    uint32_t tier = 0;
    uint64_t base_fee = 0, mask = 0;
    munit_assert_true(pump.until([&] { return 0 == chain.feeRate(tier, base_fee, mask); }));
    munit_assert_uint64(base_fee, ==, capped[tier - 1]);
    munit_assert_uint64(mask, ==, 100000);

    // The second daemon answers late and refuses, so the first's estimate stands alone
    auto refusing = std::make_shared<FakeChain>(*fake);
    refusing->m_refuse_fee_estimate = true;
    FakeDaemon lone(fake), refuser(refusing);
    bsx::xmr::Chain held(ci, {lone.m_client, refuser.m_client});
    ChainPump held_pump(held);
    int updates = 0;
    munit_assert_true(held_pump.until([&] { return held.chainHeight() >= 0 && ++updates > 100; }));
    munit_assert_int(held.feeRate(tier, base_fee, mask), !=, 0);
    chain.stop();
    held.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_chain_round_survives_a_bad_daemon(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    uint32_t tier = 0;
    uint64_t base_fee = 0, mask = 0;
    // A retry would never come, so what's answered came from the first round
    constexpr int64_t NO_RETRY = 1000000000;

    auto refusing_fee = std::make_shared<FakeChain>(*fake);
    refusing_fee->m_refuse_fee_estimate = true;
    FakeDaemon a(fake), b(refusing_fee), c(fake);
    bsx::xmr::Chain fee_chain(ci, {a.m_client, b.m_client, c.m_client});
    ChainPump fee_pump(fee_chain);
    fee_chain.m_info_retry_seconds = NO_RETRY;
    fee_chain.m_info_refresh_seconds = NO_RETRY;
    munit_assert_true(fee_pump.until([&] { return 0 == fee_chain.feeRate(tier, base_fee, mask); }));
    fee_chain.stop();

    auto refusing_info = std::make_shared<FakeChain>(*fake);
    refusing_info->m_refuse_info = true;
    FakeDaemon d(refusing_info), e(fake), f(fake);
    bsx::xmr::Chain info_chain(ci, {d.m_client, e.m_client, f.m_client});
    ChainPump info_pump(info_chain);
    info_chain.m_info_retry_seconds = NO_RETRY;
    info_chain.m_info_refresh_seconds = NO_RETRY;
    munit_assert_true(info_pump.until([&] {
        return info_chain.chainHeight() >= 0 && 0 == info_chain.feeRate(tier, base_fee, mask);
    }));
    info_chain.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_chain_spent_needs_k_in_chain(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), lock = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    payLock(*fake, ci, lock, LOCK_AMOUNT);
    auto other = std::make_shared<FakeChain>(*fake);
    FakeDaemon first(fake), second(other);
    bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
    ChainPump pump(chain);
    chain.watchLock(1, lockOf(lock, BASE_HEIGHT, LOCK_AMOUNT));
    munit_assert_true(pump.until([&] { return chain.outputs(1).size() == 1; }));
    const auto spent = [&] {
        chain.startSpentCheck(1, lock.b);
        munit_assert_true(pump.until(
            [&] { return chain.spentCheck(1).m_state != bsx::ViewKeySearchStates::SEARCHING; }));
        const bsx::ViewKeySpentCheck result = chain.spentCheck(1);
        munit_assert_true(result.m_state == bsx::ViewKeySearchStates::FOUND);
        munit_assert_size(result.m_spent.size() + result.m_unspent.size(), ==, 1);
        return result.m_spent.size();
    };

    // One daemon's word isn't enough, nor a spend both see only in the pool
    fake->m_spent_key_images = true;
    munit_assert_size(spent(), ==, 0);
    other->m_spent_key_images = true;
    fake->m_spent_status = other->m_spent_status = 2;
    munit_assert_size(spent(), ==, 0);
    fake->m_spent_status = other->m_spent_status = 1;
    munit_assert_size(spent(), ==, 1);
    return MUNIT_OK;
}

MunitResult test_xmr_chain_reserve_proof(const MunitParameter params[], void *data)
{
    constexpr uint64_t XMR = 1000000000000ULL;
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), w = testWallet(ci), other = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    fake->addBlock();
    const bsx::xmr::Tx to_main = sendTx({toDest(w.std_dest, 3 * XMR)}, false);
    const bsx::xmr::Tx to_sub = sendTx({toDest(w.sub_dest, 2 * XMR)}, false);
    fake->addBlock({to_main, to_sub});
    auto other_fake = std::make_shared<FakeChain>(*fake);
    FakeDaemon first(fake), second(other_fake);
    bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
    ChainPump pump(chain);

    std::vector<bsx::xmr::ScannedOutput> outputs;
    for (const bsx::xmr::Tx *tx : {&to_main, &to_sub}) {
        outputs.push_back(ownedOutput(ci, w, *tx));
        outputs.back().m_txid = txidOf(ci, *tx);
    }
    bsx::secure_bytes sub_b;
    munit_assert_int(0, ==, ci.subaddressSpendKey(sub_b, w.a, w.b, 0, 1));
    std::string both, main_only;
    munit_assert_int(0, ==, bsx::xmr::reserveProof(both, w.b, w.a, outputs, {w.b, sub_b}, "m"));
    munit_assert_int(0, ==, bsx::xmr::reserveProof(main_only, w.b, w.a, {outputs[0]}, "m"));

    using States = bsx::xmr::Chain::ProofCheckStates;
    const auto parsed = [](const std::string &text) {
        bsx::xmr::ReserveProof proof;
        std::string error;
        munit_assert_int(0, ==, bsx::xmr::parseReserveProof(proof, error, text));
        return proof;
    };
    const auto checkParsed = [&](const bsx::xmr::ReserveProof &proof, const TestWallet &address,
                                 const std::string &message) {
        std::array<unsigned char, 32> B, A;
        std::copy(address.std_dest.begin() + 1, address.std_dest.begin() + 33, B.begin());
        std::copy(address.std_dest.begin() + 33, address.std_dest.begin() + 65, A.begin());
        chain.startProofCheck(1, proof, B, A, message);
        munit_assert_true(
            pump.until([&] { return chain.proofCheck(1).m_state != States::CHECKING; }));
        return chain.proofCheck(1);
    };
    const auto check = [&](const std::string &text, const TestWallet &address,
                           const std::string &message) {
        return checkParsed(parsed(text), address, message);
    };

    auto status = check(both, w, "m");
    munit_assert_true(status.m_state == States::DONE);
    munit_assert_true(status.m_result.good);
    munit_assert_uint64(status.m_result.total, ==, 5 * XMR);
    munit_assert_uint64(status.m_result.spent, ==, 0);
    status = check(main_only, w, "m");
    munit_assert_true(status.m_state == States::DONE && status.m_result.good);
    munit_assert_uint64(status.m_result.total, ==, 3 * XMR);

    status = check(both, w, "another message");
    munit_assert_true(status.m_state == States::DONE);
    munit_assert_false(status.m_result.good);
    status = check(both, other, "m");
    munit_assert_true(status.m_state == States::FAILED);
    munit_assert_string_equal(status.m_error.c_str(), "The given address isn't found in the proof");

    // Each signature fails it alone
    for (const int field : {0, 1, 2}) {
        bsx::xmr::ReserveProof tampered = parsed(both);
        unsigned char &byte = field == 0   ? tampered.entries[1].shared_secret_sig[5]
                              : field == 1 ? tampered.entries[1].key_image_sig[5]
                                           : tampered.signers[1].second[5];
        byte ^= 1;
        status = checkParsed(tampered, w, "m");
        munit_assert_true(status.m_state == States::DONE);
        munit_assert_false(status.m_result.good);
    }
    bsx::xmr::ReserveProof unsigned_sub = parsed(both);
    unsigned_sub.signers.pop_back();
    status = checkParsed(unsigned_sub, w, "m");
    munit_assert_true(status.m_state == States::FAILED);
    munit_assert_string_equal(status.m_error.c_str(),
                              "The address doesn't seem to have received the fund");

    // Spent where either daemon has it spent, in a block or its pool, as wallet2 counts it
    other_fake->m_spent_key_images = true;
    other_fake->m_spent_status = 2;
    status = check(both, w, "m");
    munit_assert_true(status.m_state == States::DONE && status.m_result.good);
    munit_assert_uint64(status.m_result.spent, ==, 5 * XMR);
    other_fake->m_spent_key_images = false;

    const bsx::xmr::Tx unmined = sendTx({toDest(w.std_dest, XMR)}, false);
    bsx::xmr::ScannedOutput unmined_output = ownedOutput(ci, w, unmined);
    unmined_output.m_txid = txidOf(ci, unmined);
    std::string unknown;
    munit_assert_int(0, ==, bsx::xmr::reserveProof(unknown, w.b, w.a, {unmined_output}, "m"));
    status = check(unknown, w, "m");
    munit_assert_true(status.m_state == States::FAILED);
    munit_assert_true(status.m_error.find("Failed to get transaction from daemon") !=
                      std::string::npos);

    std::vector<unsigned char> unmined_bytes;
    munit_assert_int(0, ==, ci.serializeTx(unmined_bytes, unmined));
    chain.sendTx(9, {unmined_output.m_txid.begin(), unmined_output.m_txid.end()}, unmined_bytes);
    munit_assert_true(pump.until([&] { return chain.txStatus(9).m_accepted; }));
    status = check(unknown, w, "m");
    munit_assert_true(status.m_state == States::FAILED);
    munit_assert_string_equal(status.m_error.c_str(), "Tx is unconfirmed");

    fake->m_serve_wrong_txs = true;
    status = check(main_only, w, "m");
    munit_assert_true(status.m_state == States::FAILED);
    munit_assert_string_equal(status.m_error.c_str(),
                              "Failed to get the right transaction from daemon");

    bsx::xmr::ReserveProof proof;
    std::string error;
    munit_assert_int(1, ==, bsx::xmr::parseReserveProof(proof, error, "ReserveProofV1abc"));
    munit_assert_string_equal(error.c_str(), "Only V2 reserve proofs are read");
    munit_assert_int(1, ==,
                     bsx::xmr::parseReserveProof(proof, error, both.substr(0, both.size() - 11)));
    munit_assert_int(1, ==, bsx::xmr::parseReserveProof(proof, error, both + "1"));
    std::string twice;
    munit_assert_int(0, ==, bsx::xmr::reserveProof(twice, w.b, w.a, {outputs[0], outputs[0]}, "m"));
    munit_assert_int(1, ==, bsx::xmr::parseReserveProof(proof, error, twice));
    munit_assert_string_equal(error.c_str(), "Duplicate key image in reserve proof");
    return MUNIT_OK;
}

MunitResult test_xmr_chain_tx_match(const MunitParameter params[], void *data)
{
    constexpr uint64_t XMR = 1000000000000ULL;
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), fee = testWallet(ci), lock = testWallet(ci),
                     other = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    fake->addBlock();
    const bsx::xmr::Tx paid =
        sendTx({toDest(lock.std_dest, 5 * XMR), toDest(fee.std_dest, XMR / 10)}, false);
    fake->addBlock({paid});
    auto other_fake = std::make_shared<FakeChain>(*fake);
    FakeDaemon first(fake), second(other_fake);
    bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
    ChainPump pump(chain);

    using States = bsx::xmr::Chain::TxMatchStates;
    const auto key = [](unsigned char tag, const TestWallet &w) {
        bsx::xmr::Chain::TxMatchKey k;
        k.m_key = {tag};
        k.m_view_key = w.a;
        std::copy(w.std_dest.begin() + 1, w.std_dest.begin() + 33, k.m_spend_pubkey.begin());
        return k;
    };
    const auto match = [&](const std::array<unsigned char, 32> &txid,
                           std::vector<bsx::xmr::Chain::TxMatchKey> keys) {
        chain.startTxMatch(1, txid, std::move(keys));
        munit_assert_true(pump.until([&] { return chain.txMatch(1).m_state != States::CHECKING; }));
        return chain.txMatch(1);
    };

    auto status = match(txidOf(ci, paid), {key(1, other), key(2, lock), key(3, fee)});
    munit_assert_true(status.m_state == States::DONE);
    munit_assert_size(status.m_outputs.size(), ==, 2);
    std::map<unsigned char, uint64_t> amounts;
    std::set<size_t> indexes;
    for (const auto &output : status.m_outputs) {
        amounts[output.m_key.at(0)] = output.m_amount;
        indexes.insert(output.m_index);
    }
    munit_assert_true((amounts == std::map<unsigned char, uint64_t>{{2, 5 * XMR}, {3, XMR / 10}}));
    munit_assert_size(indexes.size(), ==, 2);
    status = match(txidOf(ci, paid), {key(1, other)});
    munit_assert_true(status.m_state == States::DONE && status.m_outputs.empty());

    const bsx::xmr::Tx unmined = sendTx({toDest(lock.std_dest, XMR)}, false);
    const auto unmined_txid = txidOf(ci, unmined);
    status = match(unmined_txid, {key(2, lock)});
    munit_assert_true(status.m_state == States::FAILED);
    munit_assert_true(status.m_error.find("Failed to get transaction from daemon") !=
                      std::string::npos);

    std::vector<unsigned char> unmined_bytes;
    munit_assert_int(0, ==, ci.serializeTx(unmined_bytes, unmined));
    chain.sendTx(9, {unmined_txid.begin(), unmined_txid.end()}, unmined_bytes);
    munit_assert_true(pump.until([&] { return chain.txStatus(9).m_accepted; }));
    status = match(unmined_txid, {key(2, lock)});
    munit_assert_true(status.m_state == States::FAILED);
    munit_assert_string_equal(status.m_error.c_str(), "Tx is unconfirmed");

    fake->m_serve_wrong_txs = true;
    status = match(txidOf(ci, paid), {key(2, lock)});
    munit_assert_true(status.m_state == States::FAILED);
    munit_assert_string_equal(status.m_error.c_str(),
                              "Failed to get the right transaction from daemon");
    fake->m_serve_wrong_txs = false;
    // Both daemons answer before a match settles
    other_fake->m_serve_wrong_txs = true;
    status = match(txidOf(ci, paid), {key(2, lock)});
    munit_assert_true(status.m_state == States::FAILED);
    other_fake->m_serve_wrong_txs = false;

    chain.dropTxMatch(1);
    status = chain.txMatch(1);
    munit_assert_true(status.m_state == States::FAILED);
    munit_assert_string_equal(status.m_error.c_str(), "Unknown tx match");
    return MUNIT_OK;
}

MunitResult test_xmr_chain_wallet(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), w = testWallet(ci), other = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    fake->addBlock({sendTx({toDest(w.sub_dest, 500000000000)}, false)});
    FakeDaemon first(fake), second(fake);
    bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
    ChainPump pump(chain);
    bsx::secure_bytes b1, b2;
    munit_assert_int(0, ==, ci.subaddressSpendKey(b1, w.a, w.b, 0, 1));
    munit_assert_int(0, ==, ci.subaddressSpendKey(b2, w.a, w.b, 0, 2));
    std::vector<unsigned char> B, sub2_dest;
    munit_assert_int(0, ==, ci.getPubkey(B, w.b));
    munit_assert_int(0, ==, ci.subaddressDest(sub2_dest, w.a, B, 0, 2));

    bsx::ViewKeyWallet wallet;
    wallet.m_view_key = w.a;
    wallet.m_spend_pubkeys = w.spend_pubkeys;
    wallet.m_spend_keys = {w.b, b1};
    wallet.m_start_height = BASE_HEIGHT;
    chain.watchWallet(1, wallet);
    munit_assert_true(pump.until([&] { return chain.outputs(1).size() == 1; }));
    const bsx::ViewKeyOutput paid = chain.outputs(1)[0];
    munit_assert_uint32(paid.m_address, ==, 1);
    munit_assert_size(paid.m_key_image.size(), ==, 32);

    bsx::xmr::Tx spend = sendTx({toDest(other.std_dest, 1000)}, false);
    memcpy(spend.inputs[0].key_image.data(), paid.m_key_image.data(), 32);
    const uint64_t spent_height = fake->addBlock({spend});
    munit_assert_true(pump.until([&] { return chain.spends(1).size() == 1; }));
    const bsx::ViewKeySeenSpend seen = chain.spends(1)[0];
    munit_assert_true(seen.m_key_image == paid.m_key_image);
    const std::array<unsigned char, 32> spend_txid = txidOf(ci, spend);
    munit_assert_memory_equal(32, seen.m_txid.data(), spend_txid.data());
    munit_assert_uint64(seen.m_height, ==, spent_height);

    // Gaining an address keeps what was found, and finds what pays the new one
    wallet.m_spend_pubkeys.emplace_back(sub2_dest.begin() + 1, sub2_dest.begin() + 33);
    wallet.m_spend_keys.push_back(b2);
    chain.watchWallet(1, wallet);
    munit_assert_size(chain.outputs(1).size(), ==, 1);
    munit_assert_size(chain.spends(1).size(), ==, 1);
    const uint64_t last = fake->addBlock({sendTx({toDest(sub2_dest, 100000000000)}, false)});
    munit_assert_true(pump.until([&] { return chain.outputs(1).size() == 2; }));
    munit_assert_uint32(chain.outputs(1)[1].m_address, ==, 2);

    // An address without its spend key is refused
    bsx::ViewKeyWallet keyless = wallet;
    keyless.m_spend_keys.pop_back();
    chain.watchWallet(2, keyless);
    munit_assert_true(pump.until([&] { return chain.scannedHeight() >= (int64_t)last; }));
    munit_assert_true(chain.outputs(2).empty());

    chain.forget(1);
    munit_assert_true(chain.outputs(1).empty());
    munit_assert_true(chain.spends(1).empty());
    // Watched again after forget, it scans again
    chain.watchWallet(1, wallet);
    munit_assert_true(pump.until([&] { return chain.outputs(1).size() == 2; }));
    return MUNIT_OK;
}

MunitResult test_xmr_chain_wallet_catch_up(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), w = testWallet(ci), other = testWallet(ci);
    bsx::secure_bytes b1;
    munit_assert_int(0, ==, ci.subaddressSpendKey(b1, w.a, w.b, 0, 1));
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    const bsx::xmr::Tx pay = sendTx({toDest(w.sub_dest, 500000000000)}, false);
    fake->addBlock({pay});
    bsx::xmr::Tx spend = sendTx({toDest(other.std_dest, 1000)}, false);
    spend.inputs[0].key_image = keyImageOf(b1, ownedOutput(ci, w, pay));
    const uint64_t spent_height = fake->addBlock({spend});
    fake->addBlock();
    FakeDaemon first(fake), second(fake);
    bsx::xmr::Chain chain(ci, {first.m_client, second.m_client});
    ChainPump pump(chain);

    // The watch starts above both; only the catch-up sees them
    bsx::ViewKeyWallet wallet;
    wallet.m_view_key = w.a;
    wallet.m_spend_pubkeys = w.spend_pubkeys;
    wallet.m_spend_keys = {w.b, b1};
    wallet.m_start_height = spent_height + 1;
    chain.watchWallet(1, wallet);
    chain.startCatchUp(BASE_HEIGHT, spent_height, {{1, spent_height + 1}});
    munit_assert_true(
        pump.until([&] { return chain.catchUpState() == bsx::ViewKeyCatchUpStates::DONE; }));
    chain.finishCatchUp();
    munit_assert_size(chain.outputs(1).size(), ==, 1);
    const auto spends = chain.spends(1);
    munit_assert_size(spends.size(), ==, 1);
    munit_assert_uint64(spends[0].m_height, ==, spent_height);
    return MUNIT_OK;
}

// A payment that left the pool counts until the scan is past the blocks it can be in
MunitResult test_xmr_chain_pool_payment_leaves(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), lock = testWallet(ci), other = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, BASE_HEIGHT, PREFIX_OUTPUTS);
    const auto paid = payLock(*fake, ci, lock, LOCK_AMOUNT);
    std::mutex mtx;
    nlohmann::json pooled = {{"status", "OK"}, {"tx_hashes", {bsx::hex_str(paid.data(), 32)}}};
    // A tx the daemon sends unasked, beside what it was asked for or in its place
    const auto unasked = payLock(*fake, ci, other, LOCK_AMOUNT);
    enum class Sends { ASKED, MORE, INSTEAD } sends{Sends::ASKED};
    FakeHttpServer server([&](const Received &request) {
        std::lock_guard<std::mutex> lock(mtx);
        if (request.path != "/get_transaction_pool_hashes") {
            Received altered = request;
            nlohmann::json body = nlohmann::json::parse(request.body);
            if (sends == Sends::INSTEAD) {
                body["txs_hashes"] = nlohmann::json::array();
            }
            if (sends != Sends::ASKED) {
                body["txs_hashes"].push_back(bsx::hex_str(unasked.data(), 32));
            }
            altered.body = body.dump();
            return fake->handle(altered);
        }
        return reply(pooled.dump());
    });
    auto daemon = std::make_shared<bsx::xmr::DaemonClient>();
    munit_assert_int(0, ==, daemon->initialise(server.url(), 1));
    munit_assert_int(0, ==, daemon->start());
    bsx::xmr::Pool pool(ci, {daemon});
    int64_t now{1000}, tip{100}, scanned{100};
    const auto paidTo = [&](const TestWallet &w, int64_t id) {
        uint64_t total{0};
        for (const auto &o : pool.payments(id, w.a, w.spend_pubkeys, scanned)) {
            munit_assert_memory_equal(32, o.m_txid.data(), paid.data());
            total += o.m_amount;
        }
        return total;
    };
    const auto read = [&] {
        const uint64_t reads = pool.reads();
        pool.refresh();
        for (int i = 0; i < 2000 && pool.reads() == reads; ++i) {
            pool.update(now, tip, scanned);
            for (const auto &response : daemon->takeResponses()) {
                pool.handleResponse(response, now, tip);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        munit_assert_uint64(pool.reads(), >, reads);
        ++now;
    };
    munit_assert_uint64(paidTo(lock, 1), ==, 0);
    for (const Sends bad : {Sends::MORE, Sends::INSTEAD}) {
        {
            std::lock_guard<std::mutex> lock(mtx);
            sends = bad;
        }
        const size_t asked = server.received().size();
        pool.refresh();
        for (int i = 0; i < 100; ++i) {
            pool.update(now, tip, scanned);
            for (const auto &response : daemon->takeResponses()) {
                pool.handleResponse(response, now, tip);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        munit_assert_size(server.received().size(), ==, asked + 2);
        munit_assert_uint64(pool.reads(), ==, 0);
        munit_assert_uint64(paidTo(other, 2), ==, 0);
        ++now;
    }
    {
        std::lock_guard<std::mutex> lock(mtx);
        sends = Sends::ASKED;
    }
    read();
    munit_assert_uint64(paidTo(lock, 1), ==, LOCK_AMOUNT);
    munit_assert_uint64(paidTo(other, 2), ==, 0);

    {
        std::lock_guard<std::mutex> lock(mtx);
        pooled.erase("tx_hashes");
    }
    read();
    munit_assert_uint64(paidTo(lock, 1), ==, LOCK_AMOUNT);
    tip = 101;
    read();
    munit_assert_uint64(paidTo(lock, 1), ==, LOCK_AMOUNT);
    // Its daemon can be two blocks ahead of the height it was missed at
    scanned = 102;
    munit_assert_uint64(paidTo(lock, 1), ==, LOCK_AMOUNT);
    scanned = 103;
    munit_assert_uint64(paidTo(lock, 1), ==, 0);

    // Back in the pool, as after a reorg, it counts again
    {
        std::lock_guard<std::mutex> lock(mtx);
        pooled["tx_hashes"] = {bsx::hex_str(paid.data(), 32)};
    }
    read();
    munit_assert_uint64(paidTo(lock, 1), ==, LOCK_AMOUNT);

    // With more in the pool than it keeps, what it knows stays, and the reading isn't a whole one
    {
        std::lock_guard<std::mutex> lock(mtx);
        pooled["tx_hashes"] = nlohmann::json::array();
        for (int i = 0; i < 5; ++i) {
            pooled["tx_hashes"].push_back(std::string(62, '0') + "0" + std::to_string(i));
        }
        pooled["tx_hashes"].push_back(bsx::hex_str(paid.data(), 32));
    }
    pool.m_max_txs = 3;
    const uint64_t reads = pool.reads();
    const size_t asked = server.received().size();
    pool.refresh();
    for (int i = 0; i < 2000 && server.received().size() < asked + 2; ++i) {
        pool.update(now, tip, scanned);
        for (const auto &response : daemon->takeResponses()) {
            pool.handleResponse(response, now, tip);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    munit_assert_size(server.received().size(), ==, asked + 2);
    for (int i = 0; i < 20; ++i) {
        for (const auto &response : daemon->takeResponses()) {
            pool.handleResponse(response, now, tip);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    munit_assert_uint64(pool.reads(), ==, reads);
    scanned = 200;
    munit_assert_uint64(paidTo(lock, 1), ==, LOCK_AMOUNT);
    daemon->stop();
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"xmr_chain_pool_payment_leaves", test_xmr_chain_pool_payment_leaves, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_wallet_catch_up", test_xmr_chain_wallet_catch_up, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_wallet", test_xmr_chain_wallet, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_reserve_proof", test_xmr_chain_reserve_proof, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_tx_match", test_xmr_chain_tx_match, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_chain_sweeps_lock", test_xmr_chain_sweeps_lock, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_lock_spend_key", test_xmr_chain_lock_spend_key, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_refresh_tip", test_xmr_chain_refresh_tip, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_restore_checks_its_block", test_xmr_chain_restore_checks_its_block, NULL,
     NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_sweep_takes_the_largest", test_xmr_chain_sweep_takes_the_largest, NULL,
     NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_sweep_refusals", test_xmr_chain_sweep_refusals, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_spent_needs_k_in_chain", test_xmr_chain_spent_needs_k_in_chain, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_distribution_cache", test_xmr_chain_distribution_cache, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_distribution_heights", test_xmr_chain_distribution_heights, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_anchor", test_xmr_chain_anchor, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_tx_depth_needs_k", test_xmr_chain_tx_depth_needs_k, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_tx_missing_from_all", test_xmr_chain_tx_missing_from_all, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_fee_needs_k", test_xmr_chain_fee_needs_k, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_round_survives_a_bad_daemon", test_xmr_chain_round_survives_a_bad_daemon,
     NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_xmr_chain_tests() { return tests; }
