/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "BSXContext.h"
#include "coins/xmr/xmr.h"
#include "util/str.h"
#include "wallet/xmr/daemon.h"
#include "wallet/xmr/scanner.h"

#include "fake_http_server.h"
#include "xmr_fake_chain.h"
#include "xmr_scanner_helpers.h"
#include "xmr_test_helpers.h"
#include "xmr_wallet_helpers.h"

#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr uint64_t LOCK_AMOUNT = 1500000000000;

bool waitFor(const std::function<bool()> &done)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (std::chrono::steady_clock::now() < deadline) {
        if (done()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return false;
}

std::vector<bsx::xmr::DaemonResponse> takeResponses(bsx::xmr::DaemonClient &client, size_t count)
{
    std::vector<bsx::xmr::DaemonResponse> got;
    munit_assert_true(waitFor([&] {
        for (auto &response : client.takeResponses()) {
            got.push_back(std::move(response));
        }
        return got.size() >= count;
    }));
    munit_assert_size(got.size(), ==, count);
    return got;
}

} // namespace

MunitResult test_xmr_scanner_lock_b(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), deposit = testWallet(ci), miner = testWallet(ci);

    auto chain = std::make_shared<FakeChain>(ci, miner, 100);
    for (int i = 0; i < 6; ++i) {
        chain->addBlock();
    }
    const bsx::xmr::Tx dust = sendTx({toDest(lock.std_dest, 1000)}, false);
    const bsx::xmr::Tx paid_in = sendTx({toDest(deposit.sub_dest, 70000000000)}, false);
    chain->addBlock({dust, paid_in});
    const bsx::xmr::Tx lock_tx = sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false);
    const uint64_t lock_height = chain->addBlock({lock_tx});
    chain->addBlock();
    FakeDaemon first(chain), second(chain);

    bsx::xmr::Scanner scanner(ci, {first.m_client, second.m_client});
    Pump pump(scanner, {first.m_client, second.m_client});
    scanner.addWatch(lockWatch(lock, 1, 100, LOCK_AMOUNT));
    bsx::xmr::ScanWatch deposit_watch;
    deposit_watch.m_id = 2;
    deposit_watch.m_view_key = deposit.a;
    deposit_watch.m_spend_pubkeys = deposit.spend_pubkeys;
    deposit_watch.m_start_height = 100;
    scanner.addWatch(deposit_watch);
    munit_assert_true(scanner.lockB(1).m_state == bsx::xmr::LockBStates::SCANNING);

    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    bsx::xmr::LockBStatus status = scanner.lockB(1);
    munit_assert_true(status.m_state == bsx::xmr::LockBStates::CONFIRMING);
    munit_assert_uint64(status.m_depth, ==, 2);
    pump.steps(50);
    munit_assert_true(scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMING);

    chain->addBlock();
    munit_assert_true(
        pump.until([&] { return scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED; }));
    status = scanner.lockB(1);
    munit_assert_false(status.m_invalid_seen);
    munit_assert_false(status.m_disputed);
    munit_assert_uint64(status.m_depth, ==, 3);
    munit_assert_true(status.m_lock.has_value());
    const std::array<unsigned char, 32> lock_txid = txidOf(ci, lock_tx);
    munit_assert_memory_equal(32, status.m_lock->m_txid.data(), lock_txid.data());
    munit_assert_uint64(status.m_lock->m_height, ==, lock_height);
    munit_assert_uint64(status.m_lock->m_output.amount, ==, LOCK_AMOUNT);
    munit_assert_uint64(status.m_lock->m_global_index, ==, chain->globalIndexOf(lock_txid, 0));
    munit_assert_uint64(status.m_lock->m_unlock_time, ==, 0);

    const auto lock_outputs = scanner.outputs(1);
    munit_assert_size(lock_outputs.size(), ==, 2);
    munit_assert_uint64(lock_outputs[0].m_output.amount, ==, 1000);
    const auto deposits = scanner.outputs(2);
    munit_assert_size(deposits.size(), ==, 1);
    munit_assert_uint64(deposits[0].m_output.amount, ==, 70000000000);
    munit_assert_size(deposits[0].m_output.spend_pubkey_index, ==, 1);
    munit_assert_true(scanner.lockB(2).m_state == bsx::xmr::LockBStates::SCANNING);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_watch_from_genesis(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);

    auto chain = std::make_shared<FakeChain>(ci, miner, 0);
    for (int i = 0; i < 6; ++i) {
        chain->addBlock();
    }
    chain->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    chain->addBlock();
    FakeDaemon first(chain), second(chain);

    bsx::xmr::Scanner scanner(ci, {first.m_client, second.m_client});
    Pump pump(scanner, {first.m_client, second.m_client});
    scanner.addWatch(lockWatch(lock, 1, 0, LOCK_AMOUNT));
    munit_assert_true(pump.until([&] { return scanner.atTip(1); }, 3000));
    munit_assert_int64(scanner.scannedHeight(1), ==, scanner.scannedHeight());
    munit_assert_true(scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMING);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_keeps_looking(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);

    auto chain = std::make_shared<FakeChain>(ci, miner, 200);
    for (uint64_t i = 0;
         i < 40 + bsx::xmr::Scanner::BATCHES_IN_FLIGHT * bsx::xmr::Scanner::BATCH_BLOCKS; ++i) {
        chain->addBlock();
    }
    FakeDaemon first(chain), second(chain);
    bsx::xmr::Scanner scanner(ci, {first.m_client, second.m_client});
    Pump pump(scanner, {first.m_client, second.m_client});
    scanner.addWatch(lockWatch(lock, 1, 200, LOCK_AMOUNT));

    munit_assert_true(pump.until([&] { return scanner.scannedHeight() >= 210; }));
    munit_assert_false(scanner.atTip());
    munit_assert_true(scanner.lockB(1).m_state == bsx::xmr::LockBStates::SCANNING);
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    munit_assert_true(scanner.lockB(1).m_state == bsx::xmr::LockBStates::MISSING);

    bsx::xmr::Tx locked = sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false);
    locked.unlock_time = 10;
    const bsx::xmr::Tx other_amount = sendTx({toDest(lock.std_dest, LOCK_AMOUNT - 1)}, false);
    chain->addBlock({locked, other_amount});
    chain->addBlock();
    chain->addBlock();
    munit_assert_true(pump.until([&] { return scanner.lockB(1).m_invalid_seen; }));
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    pump.steps(30);
    munit_assert_true(scanner.lockB(1).m_state == bsx::xmr::LockBStates::MISSING);
    munit_assert_size(scanner.outputs(1).size(), ==, 2);

    const bsx::xmr::Tx lock_tx = sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false);
    chain->addBlock({lock_tx});
    chain->addBlock();
    chain->addBlock();
    munit_assert_true(
        pump.until([&] { return scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED; }));
    const bsx::xmr::LockBStatus status = scanner.lockB(1);
    munit_assert_true(status.m_invalid_seen);
    const std::array<unsigned char, 32> lock_txid = txidOf(ci, lock_tx);
    munit_assert_memory_equal(32, status.m_lock->m_txid.data(), lock_txid.data());
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_scans_ahead(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);
    constexpr uint64_t batch = bsx::xmr::Scanner::BATCH_BLOCKS;
    constexpr size_t in_flight = bsx::xmr::Scanner::BATCHES_IN_FLIGHT;
    munit_assert_uint64(batch, >, 1);

    auto chain = std::make_shared<FakeChain>(ci, miner, 200);
    while (chain->addBlock() < 200 + in_flight * batch + 10) {
    }
    FakeDaemon daemon(chain);
    bsx::xmr::Scanner scanner(ci, {daemon.m_client});
    scanner.addWatch(lockWatch(lock, 1, 200, LOCK_AMOUNT));
    const int64_t now = 1000;

    scanner.update(now);
    for (const auto &response : takeResponses(*daemon.m_client, 1)) {
        scanner.handleResponse(response, now);
    }
    // A batch is asked for once, however many updates pass before it comes
    scanner.update(now);
    scanner.update(now);
    for (const auto &response : takeResponses(*daemon.m_client, in_flight)) {
        scanner.handleResponse(response, now);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    munit_assert_uint64(chain->m_get_blocks_bin_requests, ==, in_flight);
    munit_assert_uint64(chain->m_get_block_requests, ==, in_flight * batch);
    munit_assert_uint64(chain->m_get_transactions_requests, ==, 0);

    Pump pump(scanner, {daemon.m_client});
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    munit_assert_true(scanner.lockB(1).m_state == bsx::xmr::LockBStates::MISSING);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_late_watch(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet first = testWallet(ci), late = testWallet(ci), miner = testWallet(ci);
    constexpr uint64_t batch = bsx::xmr::Scanner::BATCH_BLOCKS;

    auto chain = std::make_shared<FakeChain>(ci, miner, 200);
    while (chain->addBlock() < 205) {
    }
    const uint64_t late_height =
        chain->addBlock({sendTx({toDest(late.std_dest, LOCK_AMOUNT)}, false)});
    while (chain->addBlock() < 200 + batch + 5) {
    }
    FakeDaemon daemon(chain);
    bsx::xmr::Scanner scanner(ci, {daemon.m_client});
    scanner.addWatch(lockWatch(first, 1, 200, LOCK_AMOUNT));
    const int64_t now = 1000;

    scanner.update(now);
    for (const auto &response : takeResponses(*daemon.m_client, 1)) {
        scanner.handleResponse(response, now);
    }
    // Every batch scanned but the lowest, so nothing is committed yet
    scanner.update(now);
    const auto batches = takeResponses(*daemon.m_client, bsx::xmr::Scanner::BATCHES_IN_FLIGHT);
    for (size_t i = 1; i < batches.size(); ++i) {
        scanner.handleResponse(batches[i], now);
    }
    munit_assert_int64(scanner.scannedHeight(), ==, 199);

    scanner.addWatch(lockWatch(late, 2, 202, LOCK_AMOUNT));
    scanner.handleResponse(batches[0], now);
    Pump pump(scanner, {daemon.m_client});
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    const auto found = scanner.outputs(2);
    munit_assert_size(found.size(), ==, 1);
    munit_assert_uint64(found[0].m_height, ==, late_height);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_new_watch_keeps_others(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet paid = testWallet(ci), unpaid = testWallet(ci), late = testWallet(ci),
                     miner = testWallet(ci);

    auto chain = std::make_shared<FakeChain>(ci, miner, 100);
    for (int i = 0; i < 4; ++i) {
        chain->addBlock();
    }
    const uint64_t late_height =
        chain->addBlock({sendTx({toDest(late.std_dest, LOCK_AMOUNT)}, false)});
    for (int i = 0; i < 4; ++i) {
        chain->addBlock();
    }
    const uint64_t lock_height =
        chain->addBlock({sendTx({toDest(paid.std_dest, LOCK_AMOUNT)}, false)});
    chain->addBlock();
    FakeDaemon first(chain), second(chain);
    bsx::xmr::Scanner scanner(ci, {first.m_client, second.m_client});
    Pump pump(scanner, {first.m_client, second.m_client});
    scanner.addWatch(lockWatch(paid, 1, lock_height - 1, LOCK_AMOUNT));
    scanner.addWatch(lockWatch(unpaid, 2, lock_height - 1, LOCK_AMOUNT));
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    const bsx::xmr::LockBStatus before = scanner.lockB(1);
    munit_assert_true(before.m_state == bsx::xmr::LockBStates::CONFIRMING);
    munit_assert_true(scanner.lockB(2).m_state == bsx::xmr::LockBStates::MISSING);

    scanner.addWatch(lockWatch(late, 3, 100, LOCK_AMOUNT));
    munit_assert_false(scanner.atTip());
    munit_assert_int64(scanner.scannedHeight(3), ==, 99);
    munit_assert_size(scanner.outputs(1).size(), ==, 1);
    const bsx::xmr::LockBStatus during = scanner.lockB(1);
    munit_assert_true(during.m_state == before.m_state);
    munit_assert_uint64(during.m_depth, ==, before.m_depth);
    munit_assert_true(scanner.lockB(2).m_state == bsx::xmr::LockBStates::MISSING);
    munit_assert_true(scanner.lockB(3).m_state == bsx::xmr::LockBStates::SCANNING);

    munit_assert_true(pump.until([&] { return scanner.atTip(3); }));
    const auto found = scanner.outputs(3);
    munit_assert_size(found.size(), ==, 1);
    munit_assert_uint64(found[0].m_height, ==, late_height);
    munit_assert_size(scanner.outputs(1).size(), ==, 1);
    munit_assert_size(scanner.outputs(2).size(), ==, 0);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_rescan_meets_replaced_block(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), late = testWallet(ci), other = testWallet(ci),
                     miner = testWallet(ci);

    auto chain = std::make_shared<FakeChain>(ci, miner, 100);
    for (int i = 0; i < 4; ++i) {
        chain->addBlock();
    }
    const uint64_t lock_height =
        chain->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    const uint64_t tip = chain->addBlock();
    FakeDaemon first(chain), second(chain);
    bsx::xmr::Scanner scanner(ci, {first.m_client, second.m_client});
    Pump pump(scanner, {first.m_client, second.m_client});
    scanner.addWatch(lockWatch(lock, 1, 100, LOCK_AMOUNT));
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    munit_assert_true(scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMING);

    chain->truncate(lock_height);
    chain->addBlock({sendTx({toDest(other.std_dest, LOCK_AMOUNT)}, false)});
    munit_assert_uint64(chain->addBlock(), ==, tip);
    scanner.addWatch(lockWatch(late, 2, 100, LOCK_AMOUNT));
    munit_assert_true(pump.until([&] { return scanner.atTip(2); }));
    munit_assert_true(scanner.lockB(1).m_state == bsx::xmr::LockBStates::MISSING);
    munit_assert_size(scanner.outputs(1).size(), ==, 0);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_fork_version(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::MAINNET);
    const TestWallet miner = testWallet(ci);
    auto scanned = [&](uint64_t base, uint8_t version) {
        auto chain = std::make_shared<FakeChain>(ci, miner, base);
        chain->m_major_version = version;
        uint64_t tip = 0;
        while ((tip = chain->addBlock()) < base + 2) {
        }
        FakeDaemon daemon(chain);
        bsx::xmr::Scanner scanner(ci, {daemon.m_client});
        bsx::xmr::ScanWatch watch;
        watch.m_id = 1;
        watch.m_view_key = miner.a;
        watch.m_spend_pubkeys = {miner.spend_pubkeys[0]};
        watch.m_start_height = base;
        scanner.addWatch(watch);
        Pump pump(scanner, {daemon.m_client});
        // The scanner asks again only after refusing what it was served
        pump.until([&] {
            return scanner.scannedHeight() == (int64_t)tip || chain->m_get_blocks_bin_requests >= 2;
        });
        pump.steps(20);
        return scanner.scannedHeight() == (int64_t)tip;
    };
    munit_assert_true(scanned(2689608, 16));
    munit_assert_true(scanned(2688888, 15));
    munit_assert_false(scanned(2689608, 15));
    munit_assert_false(scanned(2688888, 14));
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_rewind_keeps_restored(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci);
    auto chain = std::make_shared<FakeChain>(ci, miner, 200);
    chain->addBlock();
    FakeDaemon daemon(chain);
    bsx::xmr::Scanner scanner(ci, {daemon.m_client});
    bsx::xmr::ScanWatch wallet;
    wallet.m_id = 1;
    wallet.m_view_key = miner.a;
    wallet.m_spend_pubkeys = {miner.spend_pubkeys[0]};
    wallet.m_start_height = 210;
    scanner.addWatch(wallet);
    bsx::xmr::ScannedOutput below, above;
    below.m_watch_id = above.m_watch_id = 1;
    below.m_height = 205;
    above.m_height = 212;
    above.m_txid.fill(0x02);
    above.m_key.fill(0x02);
    scanner.restoreOutputs({below, above});
    munit_assert_size(scanner.outputs(1).size(), ==, 2);

    bsx::xmr::ScanWatch pay_in = wallet;
    pay_in.m_id = 2;
    pay_in.m_start_height = 200;
    scanner.addWatch(pay_in);
    const auto kept = scanner.outputs(1);
    munit_assert_size(kept.size(), ==, 1);
    munit_assert_uint64(kept[0].m_height, ==, 205);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_restored_lock_below_the_scan(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);
    auto chain = std::make_shared<FakeChain>(ci, miner, 100);
    chain->addBlock();
    const uint64_t lock_height =
        chain->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    uint64_t tip = 0;
    for (int i = 0; i < 20; ++i) {
        tip = chain->addBlock();
    }
    FakeDaemon first(chain), second(chain);
    std::vector<bsx::xmr::ScannedOutput> saved;
    {
        bsx::xmr::Scanner scanner(ci, {first.m_client, second.m_client});
        Pump pump(scanner, {first.m_client, second.m_client});
        scanner.addWatch(lockWatch(lock, 1, 100, LOCK_AMOUNT));
        munit_assert_true(pump.until(
            [&] { return scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED; }));
        saved = scanner.outputs(1);
    }
    bsx::xmr::Scanner restarted(ci, {first.m_client, second.m_client});
    Pump pump(restarted, {first.m_client, second.m_client});
    restarted.addWatch(lockWatch(lock, 1, tip - 10, LOCK_AMOUNT));
    restarted.restoreOutputs(saved);
    munit_assert_true(pump.until([&] { return restarted.atTip(1); }));
    pump.steps(20);
    const bsx::xmr::LockBStatus status = restarted.lockB(1);
    munit_assert_true(status.m_state == bsx::xmr::LockBStates::CONFIRMING);
    munit_assert_uint64(status.m_lock->m_height, ==, lock_height);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_coinbase_outputs(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci);

    auto chain = std::make_shared<FakeChain>(ci, miner, 200);
    uint64_t tip = 0;
    while ((tip = chain->addBlock()) < 202) {
    }
    FakeDaemon daemon(chain);
    bsx::xmr::Scanner scanner(ci, {daemon.m_client});
    bsx::xmr::ScanWatch watch;
    watch.m_id = 1;
    watch.m_view_key = miner.a;
    watch.m_spend_pubkeys = {miner.spend_pubkeys[0]};
    watch.m_start_height = 200;
    scanner.addWatch(watch);

    Pump pump(scanner, {daemon.m_client});
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    const auto found = scanner.outputs(1);
    munit_assert_size(found.size(), ==, tip - 200 + 1);
    for (const auto &o : found) {
        const rct::key commitment = rct::zeroCommit(o.m_output.amount);
        munit_assert_memory_equal(32, o.m_commitment.data(), commitment.bytes);
    }
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_coinbase_not_a_block_tx(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);

    auto chain = std::make_shared<FakeChain>(ci, miner, 200);
    chain->addBlock();
    chain->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, true)});
    while (chain->addBlock() < 210) {
    }
    FakeDaemon daemon(chain);
    bsx::xmr::Scanner scanner(ci, {daemon.m_client});
    scanner.addWatch(lockWatch(lock, 1, 200, LOCK_AMOUNT));

    Pump pump(scanner, {daemon.m_client});
    munit_assert_false(
        pump.until([&] { return scanner.atTip() || !scanner.outputs(1).empty(); }, 3000));
    munit_assert_size(scanner.outputs(1).size(), ==, 0);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_disagreement(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);

    auto honest = std::make_shared<FakeChain>(ci, miner, 300);
    for (int i = 0; i < 6; ++i) {
        honest->addBlock();
    }
    auto forged = std::make_shared<FakeChain>(*honest);
    forged->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    forged->addBlock();
    forged->addBlock();
    for (int i = 0; i < 3; ++i) {
        honest->addBlock();
    }
    FakeDaemon liar(forged), second_liar(forged), other(honest);

    const std::vector<std::vector<std::shared_ptr<bsx::xmr::DaemonClient>>> configs = {
        {liar.m_client, other.m_client},
        {liar.m_client, second_liar.m_client, other.m_client},
    };
    for (const auto &clients : configs) {
        bsx::xmr::Scanner scanner(ci, clients);
        Pump pump(scanner, clients);
        scanner.addWatch(lockWatch(lock, 1, 300, LOCK_AMOUNT));
        munit_assert_true(pump.until([&] { return scanner.lockB(1).m_disputed; }));
        pump.steps(100);
        const bsx::xmr::LockBStatus status = scanner.lockB(1);
        munit_assert_true(status.m_state == bsx::xmr::LockBStates::CONFIRMING);
        munit_assert_true(status.m_disputed);
        munit_assert_uint64(status.m_depth, ==, 3);
    }
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_short_daemon_holds_lock_b(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);

    auto honest = std::make_shared<FakeChain>(ci, miner, 300);
    for (int i = 0; i < 6; ++i) {
        honest->addBlock();
    }
    auto forged = std::make_shared<FakeChain>(*honest);
    forged->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    forged->addBlock();
    forged->addBlock();
    FakeDaemon liar(forged), second_liar(forged), other(honest);
    const std::vector<std::shared_ptr<bsx::xmr::DaemonClient>> clients = {
        liar.m_client, second_liar.m_client, other.m_client};
    bsx::xmr::Scanner scanner(ci, clients);
    Pump pump(scanner, clients);
    scanner.m_not_yet_hold_blocks = 1;
    const int64_t hold = std::max<int64_t>(1, ci.targetSpacing());
    scanner.addWatch(lockWatch(lock, 1, 300, LOCK_AMOUNT));

    munit_assert_true(pump.until([&] { return scanner.lockB(1).m_depth == 3; }));
    pump.steps((int)std::min<int64_t>(hold / 2, 50));
    bsx::xmr::LockBStatus status = scanner.lockB(1);
    munit_assert_true(status.m_state == bsx::xmr::LockBStates::CONFIRMING);
    munit_assert_false(status.m_disputed);

    munit_assert_true(
        pump.until([&] { return scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED; }));
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_agreement_after_reorg(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);

    auto chain = std::make_shared<FakeChain>(ci, miner, 600);
    const uint64_t lock_height =
        chain->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    chain->addBlock();
    const uint64_t release_height = chain->addBlock();
    FakeDaemon first(chain), second(std::make_shared<FakeChain>(*chain));
    bsx::xmr::Scanner scanner(ci, {first.m_client, second.m_client});
    Pump pump(scanner, {first.m_client, second.m_client});
    scanner.addWatch(lockWatch(lock, 1, 600, LOCK_AMOUNT));
    munit_assert_true(
        pump.until([&] { return scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED; }));

    chain->truncate(release_height);
    chain->addBlock();
    chain->addBlock();
    bool rewound = false;
    munit_assert_true(pump.until([&] {
        rewound = rewound || scanner.scannedHeight() < (int64_t)release_height;
        const bsx::xmr::LockBStatus status = scanner.lockB(1);
        if (rewound) {
            munit_assert_true(status.m_state != bsx::xmr::LockBStates::CONFIRMED);
        }
        return rewound && scanner.scannedHeight() > (int64_t)release_height && status.m_disputed;
    }));
    munit_assert_uint64(scanner.lockB(1).m_lock->m_height, ==, lock_height);

    auto followed = std::make_shared<FakeChain>(ci, miner, 700);
    followed->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    followed->addBlock();
    const uint64_t followed_release = followed->addBlock();
    FakeDaemon third(followed), fourth(followed);
    bsx::xmr::Scanner both(ci, {third.m_client, fourth.m_client});
    Pump both_pump(both, {third.m_client, fourth.m_client});
    both.m_agreement_refresh_seconds = 1000000;
    both.addWatch(lockWatch(lock, 1, 700, LOCK_AMOUNT));
    munit_assert_true(
        both_pump.until([&] { return both.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED; }));

    followed->truncate(followed_release);
    followed->addBlock();
    followed->addBlock();
    bool both_rewound = false, checked = false;
    munit_assert_true(both_pump.until([&] {
        both_rewound = both_rewound || both.scannedHeight() < (int64_t)followed_release;
        const bsx::xmr::LockBStatus status = both.lockB(1);
        if (both_rewound && !checked && both.scannedHeight() >= (int64_t)followed_release) {
            checked = true;
            munit_assert_true(status.m_state != bsx::xmr::LockBStates::CONFIRMED);
        }
        return checked && status.m_state == bsx::xmr::LockBStates::CONFIRMED;
    }));
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_daemon_counts(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);

    auto chain = std::make_shared<FakeChain>(ci, miner, 400);
    chain->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    chain->addBlock();
    chain->addBlock();
    FakeDaemon only(chain);
    {
        bsx::xmr::Scanner scanner(ci, {only.m_client});
        Pump pump(scanner, {only.m_client});
        scanner.addWatch(lockWatch(lock, 1, 400, LOCK_AMOUNT));
        munit_assert_true(pump.until(
            [&] { return scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED; }));
    }

    const auto down = unreachableDaemon();
    bsx::xmr::Scanner scanner(ci, {only.m_client, down});
    Pump pump(scanner, {only.m_client, down});
    scanner.addWatch(lockWatch(lock, 1, 400, LOCK_AMOUNT));
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    pump.steps(200);
    const bsx::xmr::LockBStatus status = scanner.lockB(1);
    munit_assert_true(status.m_state == bsx::xmr::LockBStates::CONFIRMING);
    munit_assert_false(status.m_disputed);
    munit_assert_uint64(status.m_depth, ==, 3);
    down->stop();
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_reorg_and_failover(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);

    auto chain = std::make_shared<FakeChain>(ci, miner, 500);
    for (int i = 0; i < 4; ++i) {
        chain->addBlock();
    }
    const uint64_t first_height =
        chain->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    chain->addBlock();
    FakeDaemon first(chain), second(chain);
    bsx::xmr::Scanner scanner(ci, {first.m_client, second.m_client});
    Pump pump(scanner, {first.m_client, second.m_client});
    scanner.addWatch(lockWatch(lock, 1, 500, LOCK_AMOUNT));
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    munit_assert_true(scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMING);
    munit_assert_uint64(scanner.lockB(1).m_lock->m_height, ==, first_height);

    const bsx::xmr::Tx lock_tx = sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false);
    chain->truncate(first_height);
    chain->addBlock();
    chain->addBlock();
    const uint64_t moved_height = chain->addBlock({lock_tx});
    chain->addBlock();
    chain->addBlock();
    munit_assert_true(pump.until([&] {
        const bsx::xmr::LockBStatus status = scanner.lockB(1);
        return status.m_state == bsx::xmr::LockBStates::CONFIRMED &&
               status.m_lock->m_height == moved_height;
    }));
    munit_assert_size(scanner.outputs(1).size(), ==, 1);

    FakeDaemon wrong(std::make_shared<FakeChain>(*chain));
    wrong.m_chain->m_serve_wrong_txs = true;
    bsx::xmr::Scanner fresh(ci, {wrong.m_client, second.m_client});
    Pump fresh_pump(fresh, {wrong.m_client, second.m_client});
    fresh.addWatch(lockWatch(lock, 1, 500, LOCK_AMOUNT));
    munit_assert_true(fresh_pump.until(
        [&] { return fresh.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED; }));
    const std::array<unsigned char, 32> lock_txid = txidOf(ci, lock_tx);
    const auto fresh_lock = fresh.lockB(1);
    munit_assert_memory_equal(32, fresh_lock.m_lock->m_txid.data(), lock_txid.data());

    FakeDaemon shifted(std::make_shared<FakeChain>(*chain));
    shifted.m_chain->m_serve_next_block = true;
    bsx::xmr::Scanner shifted_scanner(ci, {shifted.m_client, second.m_client});
    Pump shifted_pump(shifted_scanner, {shifted.m_client, second.m_client});
    shifted_scanner.addWatch(lockWatch(lock, 1, 500, LOCK_AMOUNT));
    munit_assert_true(shifted_pump.until(
        [&] { return shifted_scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED; }));
    munit_assert_uint64(shifted_scanner.lockB(1).m_lock->m_height, ==, moved_height);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_anchor(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), other = testWallet(ci), miner = testWallet(ci);

    auto honest = std::make_shared<FakeChain>(ci, miner, 400);
    honest->addBlock();
    auto forked = std::make_shared<FakeChain>(*honest);
    auto behind = std::make_shared<FakeChain>(*honest);
    const uint64_t anchor_height = honest->addBlock();
    forked->addBlock({sendTx({toDest(other.std_dest, 1000)}, false)});
    const uint64_t lock_height =
        honest->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    honest->addBlock();
    const uint64_t tip = honest->addBlock();
    while (forked->addBlock() < tip) {
    }
    const std::array<unsigned char, 32> anchor_id = honest->blockId(anchor_height);
    std::array<unsigned char, 32> unknown;
    unknown.fill(0x07);
    FakeDaemon first(honest), second(honest), liar(forked), lagging(behind);

    bsx::xmr::Scanner pending(ci, {first.m_client, second.m_client});
    Pump pending_pump(pending, {first.m_client, second.m_client});
    pending.setAnchor(tip + 1, unknown, 1000);
    pending.addWatch(lockWatch(lock, 1, 400, LOCK_AMOUNT));
    munit_assert_true(pending_pump.until([&] { return pending.scannedHeight() == (int64_t)tip; }));
    pending_pump.steps(50);
    munit_assert_true(pending.anchorState() == bsx::xmr::AnchorStates::PENDING);
    munit_assert_true(pending.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMING);
    munit_assert_uint64(pending.lockB(1).m_depth, ==, 0);
    pending.setAnchor(anchor_height, anchor_id, 1000);
    munit_assert_true(pending_pump.until(
        [&] { return pending.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED; }));
    munit_assert_true(pending.anchorState() == bsx::xmr::AnchorStates::VERIFIED);
    munit_assert_uint64(pending.lockB(1).m_depth, ==, tip + 1 - lock_height);

    bsx::xmr::Scanner alone(ci, {first.m_client, lagging.m_client});
    Pump alone_pump(alone, {first.m_client, lagging.m_client});
    alone.setAnchor(anchor_height, anchor_id, 1000);
    alone.addWatch(lockWatch(lock, 1, 400, LOCK_AMOUNT));
    munit_assert_true(alone_pump.until([&] { return alone.scannedHeight() == (int64_t)tip; }));
    alone_pump.steps(50);
    munit_assert_true(alone.anchorState() == bsx::xmr::AnchorStates::PENDING);
    munit_assert_uint64(alone.lockB(1).m_depth, ==, 0);

    bsx::xmr::Scanner disputed(ci, {first.m_client, second.m_client});
    Pump disputed_pump(disputed, {first.m_client, second.m_client});
    disputed.setAnchor(anchor_height, unknown, 1000);
    disputed.addWatch(lockWatch(lock, 1, 400, LOCK_AMOUNT));
    munit_assert_true(disputed_pump.until([&] {
        return disputed.anchorState() == bsx::xmr::AnchorStates::DISPUTED &&
               disputed.scannedHeight() == (int64_t)tip;
    }));
    disputed_pump.steps(50);
    munit_assert_true(disputed.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMING);
    munit_assert_uint64(disputed.lockB(1).m_depth, ==, 0);

    const std::vector<std::shared_ptr<bsx::xmr::DaemonClient>> with_liar = {
        first.m_client, second.m_client, liar.m_client};
    bsx::xmr::Scanner outvoted(ci, with_liar);
    Pump outvoted_pump(outvoted, with_liar);
    outvoted.setAnchor(anchor_height, anchor_id, 1000);
    outvoted.addWatch(lockWatch(lock, 1, 400, LOCK_AMOUNT));
    munit_assert_true(outvoted_pump.until([&] {
        return outvoted.anchorState() == bsx::xmr::AnchorStates::VERIFIED &&
               outvoted.scannedHeight() == (int64_t)tip;
    }));
    outvoted_pump.steps(50);
    munit_assert_true(outvoted.anchorState() == bsx::xmr::AnchorStates::VERIFIED);
    munit_assert_uint64(outvoted.lockB(1).m_depth, ==, tip + 1 - lock_height);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_anchor_clock(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::TESTNET);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);
    constexpr int ahead = bsx::xmr::Scanner::ANCHOR_HEIGHT_AHEAD_TOLERANCE;

    auto chain = std::make_shared<FakeChain>(ci, miner, 500);
    const uint64_t anchor_height = chain->addBlock();
    const uint64_t lock_height =
        chain->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    uint64_t tip = lock_height;
    while (tip < anchor_height + ahead + 10) {
        tip = chain->addBlock();
    }
    FakeDaemon first(chain), second(chain);
    // Later than every step's time, so the clock allows nothing past the tolerance
    const int64_t received = 1000000;

    bsx::xmr::Scanner scanner(ci, {first.m_client, second.m_client});
    Pump pump(scanner, {first.m_client, second.m_client});
    scanner.addWatch(lockWatch(lock, 1, 500, LOCK_AMOUNT));
    munit_assert_true(pump.until([&] { return scanner.scannedHeight() == (int64_t)tip; }));
    munit_assert_int64(scanner.maxHeight(), ==, -1);
    munit_assert_uint64(scanner.lockB(1).m_depth, ==, tip + 1 - lock_height);
    scanner.setAnchor(anchor_height, chain->blockId(anchor_height), received);
    munit_assert_int64(scanner.maxHeight(), ==, (int64_t)anchor_height + ahead);
    // The anchor's and the lock's agreement answers come back in either order
    munit_assert_true(
        pump.until([&] { return scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED; }));
    munit_assert_true(scanner.anchorState() == bsx::xmr::AnchorStates::VERIFIED);
    munit_assert_uint64(scanner.lockB(1).m_depth, ==, anchor_height + ahead + 1 - lock_height);

    bsx::xmr::Scanner refused(ci, {first.m_client, second.m_client});
    Pump refused_pump(refused, {first.m_client, second.m_client});
    refused.setAnchor(anchor_height, chain->blockId(anchor_height), received);
    refused.addWatch(lockWatch(lock, 1, 500, LOCK_AMOUNT));
    munit_assert_true(refused_pump.until(
        [&] { return refused.anchorState() == bsx::xmr::AnchorStates::VERIFIED; }));
    refused_pump.steps(100);
    munit_assert_int64(refused.scannedHeight(), ==, (int64_t)anchor_height - 1);
    munit_assert_true(refused.lockB(1).m_state == bsx::xmr::LockBStates::SCANNING);

    bsx::xmr::Interface regtest_ci(&context, bsx::ChainParams::REGTEST);
    bsx::xmr::Scanner regtest(regtest_ci, {first.m_client, second.m_client});
    regtest.setAnchor(anchor_height, chain->blockId(anchor_height), received);
    munit_assert_int64(regtest.maxHeight(), ==, -1);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_one_output_per_key(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);

    auto chain = std::make_shared<FakeChain>(ci, miner, 100);
    for (int i = 0; i < 6; ++i) {
        chain->addBlock();
    }
    const bsx::xmr::Tx lock_tx = sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false);
    bsx::xmr::Tx same_key = lock_tx;
    same_key.fee += 1;
    memcpy(same_key.inputs[0].key_image.data(), rct::pkGen().bytes, 32);
    chain->addBlock({lock_tx});
    chain->addBlock({same_key});
    chain->addBlock();
    FakeDaemon first(chain), second(chain);

    bsx::xmr::Scanner scanner(ci, {first.m_client, second.m_client});
    Pump pump(scanner, {first.m_client, second.m_client});
    scanner.addWatch(lockWatch(lock, 1, 100, LOCK_AMOUNT));
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));

    const auto outputs = scanner.outputs(1);
    munit_assert_size(outputs.size(), ==, 1);
    munit_assert_uint64(outputs[0].m_output.amount, ==, LOCK_AMOUNT);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_hold(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet held = testWallet(ci), other = testWallet(ci), miner = testWallet(ci);

    auto chain = std::make_shared<FakeChain>(ci, miner, 200);
    chain->addBlock();
    const uint64_t first = chain->addBlock({sendTx({toDest(held.std_dest, 1000)}, false)});
    const uint64_t second = chain->addBlock({sendTx({toDest(held.std_dest, 2000)}, false),
                                             sendTx({toDest(other.std_dest, 3000)}, false)});
    while (chain->addBlock() < second + 5) {
    }
    FakeDaemon daemon(chain);
    bsx::xmr::Scanner scanner(ci, {daemon.m_client});
    Pump pump(scanner, {daemon.m_client});
    bsx::xmr::ScanWatch hold = lockWatch(held, 1, 200, 0), plain = lockWatch(other, 2, 200, 0);
    hold.m_lock_depth = plain.m_lock_depth = 0;
    hold.m_hold = true;
    scanner.addWatch(hold);
    scanner.addWatch(plain);

    // Nothing above the block that paid the held watch is committed, however long it's pumped
    munit_assert_true(pump.until([&] { return scanner.held(); }));
    pump.steps(30);
    munit_assert_int64(scanner.scannedHeight(), ==, (int64_t)first);
    munit_assert_size(scanner.outputs(1).size(), ==, 1);
    munit_assert_size(scanner.outputs(2).size(), ==, 0);

    scanner.releaseHold();
    munit_assert_true(pump.until([&] { return scanner.held(); }));
    munit_assert_int64(scanner.scannedHeight(), ==, (int64_t)second);
    munit_assert_size(scanner.outputs(1).size(), ==, 2);
    munit_assert_size(scanner.outputs(2).size(), ==, 1);

    // With no held watch left, the scan goes on to the tip
    scanner.removeWatch(1);
    munit_assert_false(scanner.held());
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_trusts_only_rescan_blocks(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet rescan = testWallet(ci), lock = testWallet(ci), miner = testWallet(ci);

    auto chain = std::make_shared<FakeChain>(ci, miner, 200);
    chain->addBlock();
    const uint64_t paid = chain->addBlock({sendTx({toDest(rescan.std_dest, 1000)}, false)});
    while (chain->addBlock() < 219) {
    }
    const bsx::xmr::Tx lock_tx = sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false);
    chain->addBlock({lock_tx});
    while (chain->addBlock() < 226) {
    }
    FakeDaemon daemon(chain);
    bsx::xmr::Scanner scanner(ci, {daemon.m_client});
    Pump pump(scanner, {daemon.m_client});
    bsx::xmr::ScanWatch held = lockWatch(rescan, 1, 200, 0);
    held.m_lock_depth = 0;
    held.m_hold = true;
    scanner.addWatch(held);
    scanner.addWatch(lockWatch(lock, 2, 220, LOCK_AMOUNT));
    munit_assert_true(pump.until([&] {
        scanner.releaseHold();
        return scanner.atTip() && scanner.lockB(2).m_state == bsx::xmr::LockBStates::CONFIRMED;
    }));

    // Pruned and unchecked only below the lock's start, where only the rescan's watch looks
    bool pruned{false}, full{false};
    for (const auto &batch : chain->servedBatches()) {
        if (batch.m_pruned) {
            munit_assert_uint64(batch.m_end, <=, 220);
        }
        pruned |= batch.m_pruned;
        full |= !batch.m_pruned;
    }
    munit_assert_true(pruned && full);
    const auto found = scanner.outputs(1);
    munit_assert_size(found.size(), ==, 1);
    munit_assert_uint64(found[0].m_height, ==, paid);

    // A lock's tx comes whole and is kept in the pruned form, with its prunable hash
    std::vector<unsigned char> bytes, prunable_hash;
    munit_assert_int(0, ==, ci.serializeTx(bytes, lock_tx));
    ci.prunableHash(prunable_hash, lock_tx);
    std::vector<unsigned char> expected(bytes.begin(), bytes.end() - lock_tx.prunable.size());
    expected.insert(expected.end(), prunable_hash.begin(), prunable_hash.end());
    munit_assert_true(scanner.lockB(2).m_lock->m_tx_data == expected);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_wallet_spends(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    TestWallet w = testWallet(ci);
    const TestWallet miner = testWallet(ci), other = testWallet(ci);
    std::vector<unsigned char> B;
    munit_assert_int(0, ==, ci.getPubkey(B, w.b));
    bsx::secure_bytes b1, b2;
    munit_assert_int(0, ==, ci.subaddressSpendKey(b1, w.a, w.b, 0, 1));
    munit_assert_int(0, ==, ci.subaddressSpendKey(b2, w.a, w.b, 0, 2));
    std::vector<unsigned char> sub2_dest;
    munit_assert_int(0, ==, ci.subaddressDest(sub2_dest, w.a, B, 0, 2));

    auto chain = std::make_shared<FakeChain>(ci, miner, 100);
    chain->addBlock();
    const bsx::xmr::Tx to_sub = sendTx({toDest(w.sub_dest, 500000000000)}, false);
    const bsx::xmr::Tx to_std = sendTx({toDest(w.std_dest, 200000000000)}, false);
    const uint64_t paid_height = chain->addBlock({to_sub, to_std});
    FakeDaemon first(chain), second(chain);
    bsx::xmr::Scanner scanner(ci, {first.m_client, second.m_client});
    Pump pump(scanner, {first.m_client, second.m_client});

    bsx::xmr::ScanWatch watch;
    watch.m_id = 1;
    watch.m_view_key = w.a;
    watch.m_spend_pubkeys = w.spend_pubkeys;
    watch.m_spend_keys = {w.b, b1};
    watch.m_start_height = 100;
    scanner.addWatch(watch);
    bsx::xmr::ScanWatch deposit = watch;
    deposit.m_id = 2;
    deposit.m_spend_keys.clear();
    scanner.addWatch(deposit);
    munit_assert_true(pump.until([&] { return scanner.outputs(1).size() == 2; }));

    // Each output's key image is the one its spend will carry
    const bsx::xmr::ScannedOutput sub_output = ownedOutput(ci, w, to_sub);
    const std::array<unsigned char, 32> sub_image = keyImageOf(b1, sub_output);
    const std::array<unsigned char, 32> std_image = keyImageOf(w.b, ownedOutput(ci, w, to_std));
    for (const auto &o : scanner.outputs(1)) {
        munit_assert_true(o.m_key_image.has_value());
        munit_assert_true(*o.m_key_image ==
                          (o.m_output.spend_pubkey_index == 1 ? sub_image : std_image));
    }
    for (const auto &o : scanner.outputs(2)) {
        munit_assert_false(o.m_key_image.has_value());
    }

    bsx::xmr::Tx spend = sendTx({toDest(other.std_dest, 1000)}, false);
    spend.inputs[0].key_image = sub_image;
    const bsx::xmr::Tx decoy = sendTx({toDest(other.std_dest, 1000)}, false);
    const uint64_t spent_height = chain->addBlock({spend, decoy});
    {
        // A restarted scan that resumes above the payment still knows its key image
        bsx::xmr::Scanner restarted(ci, {first.m_client, second.m_client});
        Pump restarted_pump(restarted, {first.m_client, second.m_client});
        bsx::xmr::ScanWatch resumed = watch;
        resumed.m_start_height = paid_height + 1;
        restarted.addWatch(resumed);
        std::vector<bsx::xmr::ScannedOutput> saved = scanner.outputs(1);
        for (auto &o : saved) {
            o.m_key_image.reset();
        }
        restarted.restoreOutputs(saved);
        munit_assert_true(restarted_pump.until([&] { return restarted.spends(1).size() == 1; }));
        munit_assert_true(restarted.spends(1)[0].m_key_image == sub_image);
    }
    // Paid and spent in one block
    const bsx::xmr::Tx again = sendTx({toDest(w.sub_dest, 300000000000)}, false);
    bsx::xmr::Tx spend_again = sendTx({toDest(other.std_dest, 1000)}, false);
    spend_again.inputs[0].key_image = keyImageOf(b1, ownedOutput(ci, w, again));
    const uint64_t same_height = chain->addBlock({again, spend_again});
    munit_assert_true(pump.until([&] { return scanner.spends(1).size() == 2; }));
    pump.steps(20);
    const auto spends = scanner.spends(1);
    munit_assert_size(spends.size(), ==, 2);
    munit_assert_true(spends[0].m_key_image == sub_image);
    munit_assert_true(spends[0].m_txid == txidOf(ci, spend));
    munit_assert_uint64(spends[0].m_height, ==, spent_height);
    munit_assert_true(spends[1].m_txid == txidOf(ci, spend_again));
    munit_assert_uint64(spends[1].m_height, ==, same_height);
    munit_assert_size(scanner.spends(2).size(), ==, 0);

    // A reorg takes the spends above it with it
    chain->truncate(same_height);
    chain->addBlock();
    chain->addBlock();
    munit_assert_true(pump.until([&] { return scanner.spends(1).size() == 1; }));
    munit_assert_uint64(scanner.spends(1)[0].m_height, ==, spent_height);

    // A further address: what was found stays, and its payments carry their key images
    const size_t found = scanner.outputs(1).size();
    std::vector<unsigned char> D2(sub2_dest.begin() + 1, sub2_dest.begin() + 33);
    scanner.addWatchKeys(1, {D2}, {b2});
    munit_assert_size(scanner.outputs(1).size(), ==, found);
    munit_assert_size(scanner.spends(1).size(), ==, 1);
    const bsx::xmr::Tx to_sub2 = sendTx({toDest(sub2_dest, 100000000000)}, false);
    chain->addBlock({to_sub2});
    munit_assert_true(pump.until([&] { return scanner.outputs(1).size() == found + 1; }));
    w.spend_pubkeys.push_back(D2);
    const auto outputs = scanner.outputs(1);
    munit_assert_size(outputs.back().m_output.spend_pubkey_index, ==, 2);
    munit_assert_true(*outputs.back().m_key_image == keyImageOf(b2, ownedOutput(ci, w, to_sub2)));
    munit_assert_uint64(outputs.front().m_height, ==, paid_height);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_wallet_keys_scan_ahead(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet held = testWallet(ci), w = testWallet(ci), miner = testWallet(ci);
    std::vector<unsigned char> B, sub2_dest;
    munit_assert_int(0, ==, ci.getPubkey(B, w.b));
    munit_assert_int(0, ==, ci.subaddressDest(sub2_dest, w.a, B, 0, 2));
    bsx::secure_bytes b1, b2;
    munit_assert_int(0, ==, ci.subaddressSpendKey(b1, w.a, w.b, 0, 1));
    munit_assert_int(0, ==, ci.subaddressSpendKey(b2, w.a, w.b, 0, 2));

    auto chain = std::make_shared<FakeChain>(ci, miner, 300);
    chain->addBlock();
    const uint64_t first = chain->addBlock({sendTx({toDest(held.std_dest, 1000)}, false)});
    chain->addBlock({sendTx({toDest(sub2_dest, 100000000000)}, false)});
    while (chain->addBlock() < first + 5) {
    }
    FakeDaemon daemon(chain);
    bsx::xmr::Scanner scanner(ci, {daemon.m_client});
    Pump pump(scanner, {daemon.m_client});
    bsx::xmr::ScanWatch hold = lockWatch(held, 1, 300, 0);
    hold.m_lock_depth = 0;
    hold.m_hold = true;
    scanner.addWatch(hold);
    bsx::xmr::ScanWatch wallet;
    wallet.m_id = 2;
    wallet.m_view_key = w.a;
    wallet.m_spend_pubkeys = w.spend_pubkeys;
    wallet.m_spend_keys = {w.b, b1};
    wallet.m_start_height = 300;
    scanner.addWatch(wallet);

    // The blocks above the hold were fetched and scanned before the address was added
    munit_assert_true(pump.until([&] { return scanner.held(); }));
    pump.steps(30);
    scanner.addWatchKeys(
        2, {std::vector<unsigned char>(sub2_dest.begin() + 1, sub2_dest.begin() + 33)}, {b2});
    scanner.releaseHold();
    munit_assert_true(pump.until([&] { return scanner.outputs(2).size() == 1; }));
    munit_assert_size(scanner.outputs(2)[0].m_output.spend_pubkey_index, ==, 2);
    return MUNIT_OK;
}

MunitResult test_xmr_scanner_keys_added_ahead_of_the_scan(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci), late = testWallet(ci), miner = testWallet(ci);
    std::vector<unsigned char> B, sub2_dest;
    munit_assert_int(0, ==, ci.getPubkey(B, w.b));
    munit_assert_int(0, ==, ci.subaddressDest(sub2_dest, w.a, B, 0, 2));
    bsx::secure_bytes b1, b2;
    munit_assert_int(0, ==, ci.subaddressSpendKey(b1, w.a, w.b, 0, 1));
    munit_assert_int(0, ==, ci.subaddressSpendKey(b2, w.a, w.b, 0, 2));

    auto chain = std::make_shared<FakeChain>(ci, miner, 100);
    for (int i = 0; i < 4; ++i) {
        chain->addBlock();
    }
    const uint64_t paid_height =
        chain->addBlock({sendTx({toDest(sub2_dest, 100000000000)}, false)});
    for (int i = 0; i < 4; ++i) {
        chain->addBlock();
    }
    FakeDaemon daemon(chain);
    bsx::xmr::Scanner scanner(ci, {daemon.m_client});
    Pump pump(scanner, {daemon.m_client});
    bsx::xmr::ScanWatch wallet;
    wallet.m_id = 1;
    wallet.m_view_key = w.a;
    wallet.m_spend_pubkeys = w.spend_pubkeys;
    wallet.m_spend_keys = {w.b, b1};
    wallet.m_start_height = 100;
    scanner.addWatch(wallet);
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    munit_assert_size(scanner.outputs(1).size(), ==, 0);

    // A new watch takes the scan back below the payment while the wallet stays at the tip
    scanner.addWatch(lockWatch(late, 2, 100, LOCK_AMOUNT));
    scanner.addWatchKeys(
        1, {std::vector<unsigned char>(sub2_dest.begin() + 1, sub2_dest.begin() + 33)}, {b2},
        paid_height);
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    const auto found = scanner.outputs(1);
    munit_assert_size(found.size(), ==, 1);
    munit_assert_uint64(found[0].m_height, ==, paid_height);
    munit_assert_size(found[0].m_output.spend_pubkey_index, ==, 2);
    return MUNIT_OK;
}

// The ids behind the scan are dropped, but for the one a lock's depth is counted from
MunitResult test_xmr_scanner_drops_old_block_ids(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);
    auto chain = std::make_shared<FakeChain>(ci, miner, 200);
    chain->addBlock();
    const uint64_t lock_height =
        chain->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    uint64_t top = 0;
    for (int i = 0; i < 150; ++i) {
        top = chain->addBlock();
    }
    FakeDaemon daemon(chain);
    bsx::xmr::Scanner scanner(ci, {daemon.m_client});
    scanner.m_keep_block_ids = 20;
    bsx::xmr::ScanWatch watch = lockWatch(lock, 1, 200, LOCK_AMOUNT);
    scanner.addWatch(watch);
    Pump pump(scanner, {daemon.m_client});
    munit_assert_true(pump.until([&] { return scanner.atTip(); }));
    munit_assert_true(
        pump.until([&] { return scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED; }));

    const uint64_t depth_height = lock_height + watch.m_lock_depth - 1;
    munit_assert_uint64(scanner.savedAnchor(1, 201)->m_height, ==, depth_height);
    munit_assert_uint64(scanner.savedAnchor(1, depth_height + 2)->m_height, ==, top - 19);

    // A later watch passes the dropped heights again
    const TestWallet other = testWallet(ci);
    scanner.addWatch(lockWatch(other, 2, 200, LOCK_AMOUNT));
    munit_assert_true(pump.until([&] { return scanner.atTip(2); }));
    munit_assert_true(scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED);
    munit_assert_uint64(scanner.savedAnchor(1, depth_height + 2)->m_height, ==, top - 19);
    return MUNIT_OK;
}

// A batch too large for this device's memory is asked for again, smaller, from the same daemon
MunitResult test_xmr_scanner_out_of_memory(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci), miner = testWallet(ci);
    auto chain = std::make_shared<FakeChain>(ci, miner, 200);
    chain->addBlock();
    chain->addBlock({sendTx({toDest(lock.std_dest, LOCK_AMOUNT)}, false)});
    while (chain->addBlock() < 700) {
    }
    FakeDaemon first(chain), second(chain);
    bsx::xmr::Scanner scanner(ci, {first.m_client, second.m_client});
    scanner.m_grow_after_batches = 4;
    scanner.addWatch(lockWatch(lock, 1, 200, LOCK_AMOUNT));

    int64_t now = 1000;
    scanner.update(now);
    for (const auto &response : takeResponses(*first.m_client, 1)) {
        scanner.handleResponse(response, now);
    }
    scanner.update(now);
    auto batches = takeResponses(*first.m_client, bsx::xmr::Scanner::BATCHES_IN_FLIGHT);
    for (auto &response : batches) {
        response.m_result = nlohmann::json::object();
        response.m_error = "out of memory";
        response.m_out_of_memory = true;
        munit_assert_true(scanner.handleResponse(response, now));
    }
    munit_assert_int64(scanner.scannedHeight(), ==, 199);

    const uint64_t asked = chain->m_get_block_requests;
    now += bsx::xmr::Scanner::MEMORY_RETRY_SECONDS - 1;
    scanner.m_tip_refresh_seconds = 1000;
    scanner.update(now);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    munit_assert_uint64(chain->m_get_block_requests, ==, asked);

    scanner.update(++now);
    batches = takeResponses(*first.m_client, bsx::xmr::Scanner::BATCHES_IN_FLIGHT);
    munit_assert_size(batches[0].m_result["blocks"].size(), ==,
                      bsx::xmr::Scanner::BATCH_BLOCKS / 2);
    for (const auto &response : batches) {
        scanner.handleResponse(response, now);
    }
    munit_assert_int64(scanner.scannedHeight(), ==, 199 + (int64_t)bsx::xmr::Scanner::BATCH_BLOCKS);
    munit_assert_size(scanner.outputs(1).size(), ==, 1);

    // Nor is a tip that didn't fit the daemon's fault. The lock's block is asked for here too.
    now += scanner.m_tip_refresh_seconds;
    scanner.update(now);
    for (auto &response :
         takeResponses(*first.m_client, 2 + bsx::xmr::Scanner::BATCHES_IN_FLIGHT)) {
        if (response.m_request == bsx::xmr::DaemonRequests::GET_INFO) {
            response.m_result = nlohmann::json::object();
            response.m_error = "out of memory";
            response.m_out_of_memory = true;
        } else if (response.m_request == bsx::xmr::DaemonRequests::GET_BLOCKS_BIN) {
            munit_assert_size(response.m_result["blocks"].size(), ==,
                              bsx::xmr::Scanner::BATCH_BLOCKS / 2);
        }
        scanner.handleResponse(response, now);
    }
    munit_assert_int64(scanner.scannedHeight(), ==,
                       199 + 2 * (int64_t)bsx::xmr::Scanner::BATCH_BLOCKS);

    // Enough batches have fitted to ask for full ones again
    scanner.update(++now);
    batches = takeResponses(*first.m_client, 1 + bsx::xmr::Scanner::BATCHES_IN_FLIGHT);
    munit_assert_true(std::any_of(batches.begin(), batches.end(), [](const auto &response) {
        return response.m_request == bsx::xmr::DaemonRequests::GET_BLOCKS_BIN &&
               response.m_result["blocks"].size() == bsx::xmr::Scanner::BATCH_BLOCKS;
    }));
    return MUNIT_OK;
}

// Blocks only a removed watch needed aren't scanned for the watches left, or for a later one
MunitResult test_xmr_scanner_skips_unwatched(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet removed = testWallet(ci), kept = testWallet(ci), miner = testWallet(ci);
    auto chain = std::make_shared<FakeChain>(ci, miner, 200);
    while (chain->addBlock() < 204) {
    }
    chain->addBlock({sendTx({toDest(removed.std_dest, LOCK_AMOUNT)}, false)});
    while (chain->addBlock() < 999) {
    }
    const uint64_t paid = chain->addBlock({sendTx({toDest(kept.std_dest, LOCK_AMOUNT)}, false)});
    while (chain->addBlock() < 1010) {
    }
    for (int i = 0; i < 4; ++i) {
        const bool added_later = i & 1, held = i & 2;
        FakeDaemon daemon(chain);
        bsx::xmr::Scanner scanner(ci, {daemon.m_client});
        scanner.m_keep_block_ids = 20;
        Pump pump(scanner, {daemon.m_client});
        const auto watch = lockWatch(kept, 2, paid - 5, LOCK_AMOUNT);
        if (!added_later) {
            scanner.addWatch(watch);
        }
        auto removed_watch = lockWatch(removed, 1, 200, LOCK_AMOUNT);
        removed_watch.m_hold = held;
        scanner.addWatch(removed_watch);
        munit_assert_true(
            pump.until([&] { return scanner.scannedHeight() >= (held ? 205 : 250); }));
        if (held) {
            pump.steps(20);
            munit_assert_int64(scanner.scannedHeight(), ==, 205);
        }
        scanner.removeWatch(1);
        if (added_later) {
            scanner.addWatch(watch);
        }
        munit_assert_int64(scanner.scannedHeight(), ==, (int64_t)paid - 6);
        munit_assert_true(pump.until([&] { return scanner.atTip(); }));
        munit_assert_size(scanner.outputs(2).size(), ==, 1);
        munit_assert_uint64(scanner.outputs(2)[0].m_height, ==, paid);

        munit_assert_uint64(scanner.savedAnchor(2, 201)->m_height, ==, watch.m_start_height);

        // One from below is still scanned from its own start
        scanner.addWatch(lockWatch(removed, 3, paid - 20, LOCK_AMOUNT));
        munit_assert_int64(scanner.scannedHeight(), ==, (int64_t)paid - 21);
        munit_assert_true(pump.until([&] { return scanner.atTip(3); }));
        munit_assert_size(scanner.outputs(2).size(), ==, 1);
    }
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"xmr_scanner_skips_unwatched", test_xmr_scanner_skips_unwatched, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_drops_old_block_ids", test_xmr_scanner_drops_old_block_ids, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_out_of_memory", test_xmr_scanner_out_of_memory, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_keys_added_ahead_of_the_scan",
     test_xmr_scanner_keys_added_ahead_of_the_scan, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_wallet_keys_scan_ahead", test_xmr_scanner_wallet_keys_scan_ahead, NULL,
     NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_wallet_spends", test_xmr_scanner_wallet_spends, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_lock_b", test_xmr_scanner_lock_b, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_scanner_watch_from_genesis", test_xmr_scanner_watch_from_genesis, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_keeps_looking", test_xmr_scanner_keeps_looking, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_scans_ahead", test_xmr_scanner_scans_ahead, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_late_watch", test_xmr_scanner_late_watch, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_new_watch_keeps_others", test_xmr_scanner_new_watch_keeps_others, NULL,
     NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_rescan_meets_replaced_block",
     test_xmr_scanner_rescan_meets_replaced_block, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_hold", test_xmr_scanner_hold, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_trusts_only_rescan_blocks", test_xmr_scanner_trusts_only_rescan_blocks,
     NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_fork_version", test_xmr_scanner_fork_version, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_rewind_keeps_restored", test_xmr_scanner_rewind_keeps_restored, NULL,
     NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_restored_lock_below_the_scan",
     test_xmr_scanner_restored_lock_below_the_scan, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_coinbase_outputs", test_xmr_scanner_coinbase_outputs, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_coinbase_not_a_block_tx", test_xmr_scanner_coinbase_not_a_block_tx, NULL,
     NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_short_daemon_holds_lock_b", test_xmr_scanner_short_daemon_holds_lock_b,
     NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_disagreement", test_xmr_scanner_disagreement, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_daemon_counts", test_xmr_scanner_daemon_counts, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_reorg_and_failover", test_xmr_scanner_reorg_and_failover, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_agreement_after_reorg", test_xmr_scanner_agreement_after_reorg, NULL,
     NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_anchor", test_xmr_scanner_anchor, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_scanner_anchor_clock", test_xmr_scanner_anchor_clock, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scanner_one_output_per_key", test_xmr_scanner_one_output_per_key, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_xmr_scanner_tests() { return tests; }
