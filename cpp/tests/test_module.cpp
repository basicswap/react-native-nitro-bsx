/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "glue_config.h"
#include "munit.h"
#include "sent_messages.h"

#include "BSXModule.h"
#include "bsx/types.h"
#include "crypto/extkey.h"
#include "crypto/util.h"
#include "electrum.h"
#include "fake_http_server.h"
#include "fake_nostr_relay.h"
#include "messages_npb.h"
#include "network/ca_roots.h"
#include "network/nostr_transport.h"
#include "node_client.h"
#include "smsg.h"
#include "util/int.h"
#include "util/log.h"
#include "util/random.h"
#include "util/str.h"
#include "version.h"
#include "wallet/debug_wallet.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <secp256k1.h>
#include <string>
#include <thread>

static bsx::BSXModule module;

static bsx::Bridge &wsBridge(bsx::BSXModule &m)
{
    auto *bridge = dynamic_cast<bsx::Bridge *>(m.m_bridge.get());
    munit_assert_not_null(bridge);
    return *bridge;
}

static void *setup_module_in(const char *datadir)
{
    module.setDataDir(datadir);
    module.setDataChainType(bsx::ChainParams::REGTEST);
    module.m_bridge_enabled = false;
    writeGlueKey(datadir);

    munit_assert(0 == module.initialise(/* start_thread */ false));
    return nullptr;
}

void *setup_test_module(const MunitParameter params[], void *user_data)
{
    return setup_module_in("/tmp/mbsx_unittests");
}

// A db of its own: test_module leaves a swap in progress behind.
void *setup_test_lifecycle(const MunitParameter params[], void *user_data)
{
    std::filesystem::remove_all("/tmp/mbsx_unittests_lifecycle");
    return setup_module_in("/tmp/mbsx_unittests_lifecycle");
}

void teardown_test_module(void *fixture) { module.finalise(); }

static const std::vector<unsigned char> TEST_DEST_PKH(20, 0xd5);

static int saveTestRequest(const bsx::RequestId &request_id, int state, int64_t expire_at,
                           int64_t min_amount_to = 1000000,
                           const std::vector<bsx::SwapInput> &inputs = {},
                           int coin_to = bsx::Coins::BTC, bool spend_all = false,
                           int64_t fee_rate_from = 0, int coin_from = bsx::Coins::LTC)
{
    std::vector<unsigned char> smsg_id(request_id);
    bsx::db::SwapRequestData data;
    data.m_protocol_version = MBSX_PROTOCOL_VERSION;
    data.m_created_at = 1700000000;
    data.m_state = state;
    data.m_request_id = smsg_id.data();
    if (coin_to == bsx::Coins::FIRO) {
        data.m_script_to = {0x76, 0xa9, 0x14};
        data.m_script_to.insert(data.m_script_to.end(), TEST_DEST_PKH.begin(), TEST_DEST_PKH.end());
        data.m_script_to.insert(data.m_script_to.end(), {0x88, 0xac});
    } else {
        data.m_script_to = {0x00, 0x14};
        data.m_script_to.insert(data.m_script_to.end(), TEST_DEST_PKH.begin(), TEST_DEST_PKH.end());
    }
    bsx::npb::SwapRequest sr;
    sr.expire_at = expire_at;
    sr.coin_type_from = coin_from;
    sr.coin_type_to = coin_to;
    sr.amount_from = 100000000;
    sr.min_amount_to = min_amount_to;
    sr.spend_all = spend_all;
    sr.fee_rate_from = fee_rate_from;
    int64_t rowid;
    return module.saveSwapRequest(rowid, data, sr, inputs);
}

static int requestState(const bsx::RequestId &request_id)
{
    bsx::db::SwapRequestData data;
    std::vector<std::string> fields = {"state"};
    munit_assert(0 == module.loadSwapRequest(data, request_id, &fields));
    return data.m_state;
}

MunitResult test_request_lifecycle(const MunitParameter params[], void *data)
{
    const int64_t now = module.getTime();
    const bsx::RequestId r_open(28, 0x21), r_waiting(28, 0x22), r_accepted(28, 0x23),
        r_unanswered(28, 0x25), r_rejected(28, 0x26);

    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveTestRequest(r_open, bsx::SwapRequestStates::SENT, now + 3600));
        munit_assert(0 ==
                     saveTestRequest(r_waiting, bsx::SwapRequestStates::OFFER_RECEIVED, now - 1));
        munit_assert(0 ==
                     saveTestRequest(r_accepted, bsx::SwapRequestStates::ACCEPT_SENT, now - 1));
        munit_assert(0 ==
                     saveTestRequest(r_unanswered, bsx::SwapRequestStates::ACCEPT_SENT, now - 1));
        munit_assert(0 ==
                     saveTestRequest(r_rejected, bsx::SwapRequestStates::ACCEPT_SENT, now - 1));
        bsx::SwapInfo swap_info;
        swap_info.m_swap_id.assign(28, 0x32);
        swap_info.m_request_id = r_accepted;
        swap_info.m_state = bsx::SwapStates::COMPLETED;
        int64_t rowid;
        munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
        // Never signed, so it holds nothing past the request's expiry
        swap_info.m_swap_id.assign(28, 0x33);
        swap_info.m_request_id = r_rejected;
        swap_info.m_state = bsx::SwapStates::REJECTED;
        munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
        munit_assert(0 == module.closeDB());
    }

    // Requests alone are not work: no swap is in progress and no coin is leased
    bool has_work{true};
    munit_assert(0 == module.hasActiveSwaps(has_work));
    munit_assert(!has_work);

    bsx::WalletLock lock_in;
    lock_in.m_coin = bsx::Coins::LTC;
    lock_in.m_txid.assign(32, 0x41);
    lock_in.m_vout = 0;
    lock_in.m_handle.assign(4, 0x42);
    lock_in.m_request_id = r_open;
    lock_in.m_value = 100000000;
    lock_in.m_locked_at = now;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.saveWalletLock(lock_in));
        munit_assert(0 == module.closeDB());
    }
    munit_assert(0 == module.hasActiveSwaps(has_work));
    munit_assert(has_work);

    // Expiry flips the waiting requests only; update() checks nothing unless running.
    module.m_running.store(true);
    module.update();
    module.m_running.store(false);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert_int(requestState(r_waiting), ==, bsx::SwapRequestStates::EXPIRED);
        munit_assert_int(requestState(r_unanswered), ==, bsx::SwapRequestStates::EXPIRED);
        munit_assert_int(requestState(r_rejected), ==, bsx::SwapRequestStates::EXPIRED);
        munit_assert_int(requestState(r_accepted), ==, bsx::SwapRequestStates::ACCEPT_SENT);
        munit_assert_int(requestState(r_open), ==, bsx::SwapRequestStates::SENT);

        std::vector<bsx::Event> events;
        std::vector<bsx::FilterData> filters = {bsx::FilterData("swap_id", r_waiting)};
        munit_assert(0 == module.getEvents(events, filters));
        munit_assert_size(events.size(), ==, 1);
        munit_assert_int(events[0].m_event_type, ==, bsx::EventLogTypes::REQUEST_STATE_CHANGED);
        munit_assert_int(events[0].m_event_sub_type, ==, bsx::SwapRequestStates::EXPIRED);
        munit_assert_int(events[0].m_linked_type, ==, bsx::Concepts::SWAP_REQUEST);
        munit_assert(events[0].m_linked_id == r_waiting);
        munit_assert(events[0].m_visible);

        filters = {bsx::FilterData("swap_id", r_accepted)};
        events.clear();
        munit_assert(0 == module.getEvents(events, filters));
        munit_assert_size(events.size(), ==, 0);
        munit_assert(0 == module.closeDB());
    }

    // Revoke takes the open request and refuses the accepted
    nlohmann::json js;
    munit_assert(0 == module.revokeOpenRequests(js));
    munit_assert_size(js["revoked"].size(), ==, 1);
    munit_assert(js["revoked"][0].get<std::string>() == bsx::hex_str(r_open));
    munit_assert_int(2, ==, module.revokeSwapRequest(r_open));
    munit_assert_int(2, ==, module.revokeSwapRequest(r_accepted));
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert_int(requestState(r_open), ==, bsx::SwapRequestStates::REVOKED);

        std::vector<bsx::Event> events;
        std::vector<bsx::FilterData> filters = {bsx::FilterData("swap_id", r_open)};
        munit_assert(0 == module.getEvents(events, filters));
        munit_assert_size(events.size(), ==, 1);
        munit_assert_int(events[0].m_event_type, ==, bsx::EventLogTypes::REQUEST_STATE_CHANGED);
        munit_assert_int(events[0].m_event_sub_type, ==, bsx::SwapRequestStates::REVOKED);

        // A silent event is logged but kept out of the visible view
        munit_assert(0 == module.logEvent(r_open, bsx::EventLogTypes::SENT_MESSAGE,
                                          bsx::npb::GLUE_REQUEST_REVOKE));
        int64_t num_events{0};
        munit_assert(0 == module.countEvents(num_events, filters));
        munit_assert_int64(num_events, ==, 2);
        filters.emplace_back("visible", 1);
        munit_assert(0 == module.countEvents(num_events, filters));
        munit_assert_int64(num_events, ==, 1);
        filters.pop_back();
        events.clear();
        munit_assert(0 == module.getEvents(events, filters));
        munit_assert_size(events.size(), ==, 2);
        munit_assert(events[0].m_visible);
        munit_assert(!events[1].m_visible);
        munit_assert(0 == module.closeDB());
    }

    // Revoked, the request can produce no swap: its leased coin is no longer work
    munit_assert(0 == module.hasActiveSwaps(has_work));
    munit_assert(!has_work);

    return MUNIT_OK;
}

MunitResult test_module(const MunitParameter params[], void *data)
{
    // Random
    {
        for (size_t i = 0; i < 12; ++i) {
            int r = module.m_random_context.randomInt(-2, 5);
            munit_assert(r >= -2);
            munit_assert(r <= 5);
        }
        int64_t r = module.m_random_context.randomInt64(0x7FFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF);
        munit_assert(r == 0x7FFFFFFFFFFFFFFF);
    }

    // Module DB
    std::vector<unsigned char> vk0, key_id, vkr;
    munit_assert(0 == bsx::decode_hex(
                          vk0, "002a54c05d802210d63d0a1f9fd04eb9520e65d5db4eaabd8fcb47ddd144afe7"));
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.getKeyId(key_id, vk0));
    munit_assert(0 == module.saveKey(vk0, key_id));
    munit_assert(0 == module.loadKey(vkr, key_id));
    munit_assert(0 == module.closeDB());
    munit_assert(vk0 == vkr);

    // Event log and state history
    bsx::SwapInfo swap_info;
    munit_assert(0 == bsx::decode_hex(swap_info.m_swap_id,
                                      "0000000069752848d110e8e9914b90d877654323846667b9e325766a"));

    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(1 == module.setSwapState(swap_info, bsx::SwapStates::ACCEPTED)); // DB not open
    munit_assert(0 == module.openDB());
    int64_t record_id;
    munit_assert(0 == module.saveSwapInfo(record_id, swap_info));
    swap_info.m_coin_from = bsx::Coins::BTC;
    munit_assert(0 == module.saveSwapInfo(record_id, swap_info)); // Update
    munit_assert(0 == module.setSwapState(swap_info, bsx::SwapStates::ACCEPTED));
    munit_assert(swap_info.m_state == bsx::SwapStates::ACCEPTED);
    bsx::SwapInfo swap_info_2;

    munit_assert(0 == module.loadSwapInfo(swap_info_2, swap_info.m_swap_id));
    munit_assert(swap_info_2.m_state == bsx::SwapStates::ACCEPTED);
    munit_assert(swap_info_2.m_coin_from == bsx::Coins::BTC);
    std::vector<bsx::Event> events;
    std::vector<bsx::FilterData> filters = {bsx::FilterData("swap_id", swap_info.m_swap_id)};
    munit_assert(0 == module.getEvents(events, filters));
    munit_assert(1 == events.size());
    munit_assert(events[0].m_event_type == bsx::EventLogTypes::STATE_CHANGED);

    // countEvents
    int64_t num_events{0};
    munit_assert(0 == module.countEvents(num_events, filters));
    munit_assert(1 == num_events);
    munit_assert(0 == module.logEvent(swap_info.m_swap_id, bsx::EventLogTypes::SENT_MESSAGE,
                                      bsx::npb::GLUE_SWAP_RELEASE));
    munit_assert(0 == module.countEvents(num_events, filters));
    munit_assert(2 == num_events);
    filters.emplace_back("event_type", bsx::EventLogTypes::SENT_MESSAGE);
    munit_assert(0 == module.countEvents(num_events, filters));
    munit_assert(1 == num_events);
    filters.back() = bsx::FilterData("event_type", bsx::EventLogTypes::ERROR);
    munit_assert(0 == module.countEvents(num_events, filters));
    munit_assert(0 == num_events);

    // NOT_EQUAL, IN and NOT_IN
    filters.back() = bsx::FilterData("event_type", bsx::ComparisonTypes::NOT_EQUAL,
                                     (int64_t)bsx::EventLogTypes::SENT_MESSAGE);
    munit_assert(0 == module.countEvents(num_events, filters));
    munit_assert(1 == num_events);

    filters.back() = bsx::FilterData(
        "event_type", bsx::ComparisonTypes::IN,
        std::vector<int64_t>{bsx::EventLogTypes::STATE_CHANGED, bsx::EventLogTypes::SENT_MESSAGE});
    munit_assert(0 == module.countEvents(num_events, filters));
    munit_assert(2 == num_events);

    filters.back() = bsx::FilterData("event_type", bsx::ComparisonTypes::IN,
                                     std::vector<int64_t>{bsx::EventLogTypes::ERROR});
    munit_assert(0 == module.countEvents(num_events, filters));
    munit_assert(0 == num_events);

    filters.back() = bsx::FilterData(
        "event_type", bsx::ComparisonTypes::NOT_IN,
        std::vector<int64_t>{bsx::EventLogTypes::SENT_MESSAGE, bsx::EventLogTypes::ACK_RECEIVED});
    munit_assert(0 == module.countEvents(num_events, filters));
    munit_assert(1 == num_events);

    // An empty set matches nothing and excludes nothing.
    filters.back() =
        bsx::FilterData("event_type", bsx::ComparisonTypes::IN, std::vector<int64_t>{});
    munit_assert(0 == module.countEvents(num_events, filters));
    munit_assert(0 == num_events);

    filters.back() =
        bsx::FilterData("event_type", bsx::ComparisonTypes::NOT_IN, std::vector<int64_t>{});
    munit_assert(0 == module.countEvents(num_events, filters));
    munit_assert(2 == num_events);

    // Wallet locks
    bsx::WalletLock lock_in;
    lock_in.m_coin = bsx::Coins::LTC;
    munit_assert(0 == bsx::decode_hex(lock_in.m_txid,
                                      "0000000069752848d110e8e9914b90d877654323846667b9e325766a"));
    lock_in.m_vout = 1;
    munit_assert(0 == bsx::decode_hex(lock_in.m_handle, "0102030405"));
    lock_in.m_request_id = swap_info.m_swap_id;
    lock_in.m_value = 150000000;
    lock_in.m_locked_at = 1700000000;
    munit_assert(0 == module.saveWalletLock(lock_in));

    std::vector<bsx::WalletLock> locks;
    munit_assert(0 == module.loadWalletLocks(locks, nullptr, true));
    munit_assert_size(locks.size(), ==, 1);
    munit_assert_int(locks[0].m_coin, ==, bsx::Coins::LTC);
    munit_assert_int(locks[0].m_vout, ==, 1);
    munit_assert_int64(locks[0].m_value, ==, 150000000);
    munit_assert(locks[0].m_released == false);

    // The same coin locked again replaces the row rather than adding one
    lock_in.m_value = 160000000;
    munit_assert(0 == module.saveWalletLock(lock_in));
    munit_assert(0 == module.loadWalletLocks(locks, nullptr, true));
    munit_assert_size(locks.size(), ==, 1);
    munit_assert_int64(locks[0].m_value, ==, 160000000);

    // A coin relocked by another request is no longer this one's to release
    const bsx::RequestId other_request_id(lock_in.m_request_id.size(), 0x11);
    munit_assert(
        2 == module.setWalletLockReleased(bsx::Coins::LTC, lock_in.m_txid, 1, other_request_id));
    munit_assert(0 == module.loadWalletLocks(locks, nullptr, true));
    munit_assert_size(locks.size(), ==, 1);
    munit_assert(locks[0].m_released == false);

    // Released rows leave the unreleased view but stay in the table
    munit_assert(0 == module.setWalletLockReleased(bsx::Coins::LTC, lock_in.m_txid, 1,
                                                   lock_in.m_request_id));
    munit_assert(0 == module.loadWalletLocks(locks, nullptr, true));
    munit_assert_size(locks.size(), ==, 0);
    munit_assert(0 == module.loadWalletLocks(locks, nullptr, false));
    munit_assert_size(locks.size(), ==, 1);
    munit_assert(locks[0].m_released == true);

    munit_assert(0 == module.closeDB());

    return MUNIT_OK;
}

MunitResult test_pinned_certs(const MunitParameter params[], void *data)
{
    const std::vector<unsigned char> cert_a(32, 0xa1);
    const std::vector<unsigned char> cert_b(32, 0xb2);
    const std::string host = "electrum.example";
    const uint16_t port = 50002;

    // Nothing pinned yet, so the first certificate seen becomes the pin.
    munit_assert(true == module.verifyServerCert(host, port, cert_a, false));
    munit_assert(true == module.verifyServerCert(host, port, cert_a, false));

    // A different certificate from a self signed server is refused rather than
    // re-pinned: this is the whole point of pinning.
    munit_assert(false == module.verifyServerCert(host, port, cert_b, false));

    // Still the original, so the refusal did not overwrite anything.
    munit_assert(true == module.verifyServerCert(host, port, cert_a, false));

    // A certificate that arrived with no chain to vouch for it is frozen, so
    // presenting a valid chain later must not unfreeze it.
    munit_assert(false == module.verifyServerCert(host, port, cert_b, true));

    // A ca signed server rotates legitimately, so can_change accepts the new one
    // and replaces the pin.
    {
        // Scoped: verifyServerCert below takes m_mtx_db itself
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.savePinnedCert(host, port, cert_a, 1, true));
        munit_assert(0 == module.closeDB());
    }
    munit_assert(true == module.verifyServerCert(host, port, cert_b, true));
    munit_assert(true == module.verifyServerCert(host, port, cert_b, true));

    // The rotation is only legitimate while the chain still vouches for it:
    // without that, a rotating server is a way to swap in any certificate.
    munit_assert(false == module.verifyServerCert(host, port, cert_a, false));

    // Ports are part of the identity, so another port on the same host is a
    // separate pin rather than a mismatch.
    munit_assert(true == module.verifyServerCert(host, 50003, cert_a, false));

    // A first sighting with a valid chain records that it may rotate.
    const std::string ca_host = "ca.example";
    munit_assert(true == module.verifyServerCert(ca_host, port, cert_a, true));
    munit_assert(true == module.verifyServerCert(ca_host, port, cert_b, true));

    return MUNIT_OK;
}

MunitResult test_interrupted_query_fails(const MunitParameter params[],
                                         void *data) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    std::vector<std::vector<unsigned char>> swap_ids;
    munit_assert(0 == module.getActiveSwapIds(swap_ids));

    sqlite3_progress_handler(module.m_db, 1, [](void *) { return 1; }, nullptr);
    const std::vector<unsigned char> request_id(28, 0x01);
    std::vector<bsx::SwapInput> inputs;
    std::string pem;
    munit_assert(1 == module.getActiveSwapIds(swap_ids));
    munit_assert(1 == module.loadSwapRequestSwaps(swap_ids, request_id));
    munit_assert(1 == module.loadSwapRequestOutputs(inputs, request_id));
    munit_assert(1 == module.loadCaCerts(pem, "a.example", 50002));
    sqlite3_progress_handler(module.m_db, 0, nullptr, nullptr);
    module.closeDB();
    return MUNIT_OK;
}

/**
 * A certificate supplied for one server must not vouch for another.
 *
 * openssl req -x509 sets CA:TRUE, so a self-signed server certificate is a ca
 * its operator controls: shared across every server it could vouch for all of
 * them, which is the opposite of what supplying one is for.
 */
MunitResult test_ca_certs(const MunitParameter params[], void *data)
{
    // Real certificates, because addCaCert refuses anything that is not one.
    // Two different roots, so which came back is distinguishable.
    const std::string roots = bsx::isrgRoots();
    auto nth_cert = [&roots](size_t n) {
        const std::string head = "-----BEGIN CERTIFICATE-----";
        const std::string tail = "-----END CERTIFICATE-----";
        size_t at = 0;
        for (size_t i = 0; i < n; ++i) {
            at = roots.find(head, at) + 1;
        }
        const size_t begin = roots.find(head, at);
        const size_t end = roots.find(tail, begin) + tail.size();
        munit_assert(begin != std::string::npos && end != std::string::npos);
        return roots.substr(begin, end - begin) + "\n";
    };
    const std::string scoped_pem = nth_cert(0);
    const std::string global_pem = nth_cert(1);
    munit_assert(scoped_pem != global_pem);
    // A distinctive run of each body, to tell one from the other in a result.
    const std::string scoped_mark = scoped_pem.substr(40, 32);
    const std::string global_mark = global_pem.substr(40, 32);
    munit_assert(scoped_mark != global_mark);

    munit_assert(0 == module.addCaCert("scoped", "a.example", 50002, scoped_pem));
    munit_assert(0 == module.addCaCert("global", "", 0, global_pem));

    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());

    std::string pem;
    munit_assert(0 == module.loadCaCerts(pem, "a.example", 50002));
    munit_assert(pem.find(scoped_mark) != std::string::npos);
    // The general anchor is left out rather than added: the scoped one narrows.
    munit_assert(pem.find(global_mark) == std::string::npos);

    // A server with nothing of its own falls back to the general anchors.
    pem.clear();
    munit_assert(0 == module.loadCaCerts(pem, "b.example", 50002));
    munit_assert(pem.find(global_mark) != std::string::npos);

    // The port is part of the identity, as it is for a pin.
    pem.clear();
    munit_assert(0 == module.loadCaCerts(pem, "a.example", 50003));
    munit_assert(pem.find(scoped_mark) == std::string::npos);

    // Removal is by id: several anchors can share a host, and every general one
    // shares the empty host, so a delete keyed on that would take the lot.
    std::vector<bsx::CaCertInfo> listed;
    munit_assert(0 == module.BSXDB::listCaCerts(listed));
    munit_assert(2 == listed.size());

    int64_t scoped_id{0}, global_id{0};
    for (const auto &row : listed) {
        munit_assert(!row.m_label.empty());
        if (row.m_label == "scoped") {
            scoped_id = row.m_id;
            munit_assert(row.m_host == "a.example");
            munit_assert(row.m_port == 50002);
        } else {
            global_id = row.m_id;
            munit_assert(row.m_host.empty());
        }
    }
    munit_assert(scoped_id != global_id);

    munit_assert(0 == module.BSXDB::deleteCaCert(scoped_id));
    pem.clear();
    munit_assert(0 == module.loadCaCerts(pem, "a.example", 50002));
    munit_assert(pem.find(global_mark) != std::string::npos);

    // An id that is not there reports it rather than passing silently.
    munit_assert(2 == module.BSXDB::deleteCaCert(scoped_id));

    munit_assert(0 == module.BSXDB::deleteCaCert(global_id));
    pem.clear();
    // Nothing at all is 2, so the caller can fall back to the built in roots
    // rather than reading it as a failure.
    munit_assert(2 == module.loadCaCerts(pem, "a.example", 50002));

    munit_assert(0 == module.closeDB());
    return MUNIT_OK;
}

MunitResult test_server_fee_rules(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    munit_assert(0 == module.addCi(bsx::Coins::BTC));
    auto ltc = module.ci(bsx::Coins::LTC);
    std::string ltc_address, btc_address;
    munit_assert(0 ==
                 ltc->encodeSegwitAddress(ltc_address, 0, std::vector<unsigned char>(20, 0x11)));
    munit_assert(0 ==
                 module.ci(bsx::Coins::BTC)
                     ->encodeSegwitAddress(btc_address, 0, std::vector<unsigned char>(20, 0x22)));

    bsx::npb::FeeSpec fee;
    fee.coin = bsx::Coins::LTC;
    fee.bps = 15;
    fee.desc = "Platform fee";
    fee.address = ltc_address;
    bsx::npb::FeeRule rule;
    rule.coin_a = bsx::Coins::LTC;
    rule.payer = {bsx::npb::FEE_PARTY_APP};
    rule.fees = {fee};

    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    auto settings = [](const std::vector<bsx::npb::FeeRule> &rules) {
        bsx::npb::ServerSettings out;
        munit_assert(0 == bsx::npb::ServerSettings::packFeeRules(out.fee_rules, rules));
        std::vector<unsigned char> bytes;
        out.to_bytes(bytes);
        return bytes;
    };
    std::vector<bsx::npb::FeeRule> loaded;
    munit_assert(0 == module.loadFeeRules(loaded));
    munit_assert(loaded.empty());

    munit_assert(0 == module.storeServerSettings(settings({rule})));
    munit_assert(0 == module.loadFeeRules(loaded));
    munit_assert_size(loaded.size(), ==, 1);
    munit_assert_int(loaded[0].coin_b, ==, bsx::Coins::LTC);
    munit_assert_string_equal(loaded[0].fees[0].address.c_str(), ltc_address.c_str());

    // The hash sent at the next handshake names the rules too
    bsx::npb::ServerSettings expect;
    munit_assert(0 == bsx::npb::ServerSettings::packFeeRules(expect.fee_rules, {rule}));
    std::vector<unsigned char> hash, expect_hash;
    munit_assert(0 == module.serverSettingsHash(hash));
    munit_assert(0 == expect.hash(expect_hash));
    munit_assert(hash == expect_hash);

    bsx::npb::FeeRule bad = rule;
    bad.coin_b = bsx::Coins::PART;
    munit_assert(0 != module.storeServerSettings(settings({bad})));
    bad = rule;
    bad.fees[0].coin = bsx::Coins::BTC;
    munit_assert(0 != module.storeServerSettings(settings({bad})));
    bad = rule;
    bad.fees[0].address = btc_address;
    munit_assert(0 != module.storeServerSettings(settings({bad})));
    munit_assert(0 == module.loadFeeRules(loaded));
    munit_assert_size(loaded.size(), ==, 1);

    bsx::npb::ServerSettings with_tx;
    with_tx.version = bsx::npb::SETTINGS_VERSION_FEE_TX;
    bsx::npb::FeeRule named = rule;
    named.fees[0].tx = bsx::npb::FEE_LOCK_A_SPEND;
    munit_assert(
        0 == bsx::npb::ServerSettings::packFeeRules(with_tx.fee_rules, {named}, with_tx.version));
    std::vector<unsigned char> with_tx_bytes;
    with_tx.to_bytes(with_tx_bytes);
    munit_assert(0 == module.storeServerSettings(with_tx_bytes));
    munit_assert(0 == module.loadFeeRules(loaded));
    munit_assert_size(loaded.size(), ==, 1);
    munit_assert_int(loaded[0].fees[0].tx, ==, bsx::npb::FEE_LOCK_A_SPEND);
    munit_assert(0 == module.serverSettingsHash(hash));
    munit_assert(0 == with_tx.hash(expect_hash));
    munit_assert(hash == expect_hash);

    bsx::npb::ServerSettings with_referrers;
    with_referrers.version = bsx::npb::SETTINGS_VERSION_REFERRERS;
    bsx::npb::FeeRule referred = rule;
    referred.fees[0].referrers = true;
    munit_assert(0 == bsx::npb::ServerSettings::packFeeRules(with_referrers.fee_rules, {referred},
                                                             with_referrers.version));
    std::vector<unsigned char> with_referrers_bytes;
    with_referrers.to_bytes(with_referrers_bytes);
    munit_assert(0 == module.storeServerSettings(with_referrers_bytes));
    munit_assert(0 == module.loadFeeRules(loaded));
    munit_assert_size(loaded.size(), ==, 1);
    munit_assert(loaded[0].fees[0].referrers);
    munit_assert(0 == module.serverSettingsHash(hash));
    munit_assert(0 == with_referrers.hash(expect_hash));
    munit_assert(hash == expect_hash);
    munit_assert(0 == module.storeServerSettings(with_tx_bytes));
    munit_assert(0 == module.loadFeeRules(loaded));
    munit_assert(!loaded[0].fees[0].referrers);
    munit_assert(0 == module.serverSettingsHash(hash));
    munit_assert(0 == with_tx.hash(expect_hash));
    munit_assert(hash == expect_hash);

    bsx::npb::FeeRule by_lock = rule;
    by_lock.fees = {fee, fee};
    by_lock.fees[0].tx = bsx::npb::FEE_LOCK_A;
    by_lock.fees[1].tx = bsx::npb::FEE_LOCK_B;
    by_lock.fees[1].bps = 25;
    auto store_with_tx = [&](const bsx::npb::FeeRule &stored) NO_THREAD_SAFETY_ANALYSIS {
        munit_assert(0 == bsx::npb::ServerSettings::packFeeRules(with_tx.fee_rules, {stored},
                                                                 with_tx.version));
        with_tx.to_bytes(with_tx_bytes);
        munit_assert(0 == module.storeServerSettings(with_tx_bytes));
    };
    auto applied_bps = [&](int app_lock) NO_THREAD_SAFETY_ANALYSIS {
        bsx::npb::FeeRule applied;
        std::vector<bsx::AppFee> app_fees;
        int64_t bound_bps{0};
        munit_assert(0 == module.appFeesFor(applied, app_fees, bound_bps, bsx::Coins::LTC,
                                            bsx::Coins::BTC, app_lock));
        std::vector<int64_t> bps;
        for (const auto &app_fee : app_fees) {
            bps.push_back(app_fee.bps);
        }
        return bps;
    };
    store_with_tx(by_lock);
    munit_assert(applied_bps(bsx::npb::FEE_LOCK_A) == std::vector<int64_t>({15}));
    munit_assert(applied_bps(bsx::npb::FEE_LOCK_B) == std::vector<int64_t>({25}));
    munit_assert(applied_bps(0) == std::vector<int64_t>({25}));
    by_lock.fees.pop_back();
    store_with_tx(by_lock);
    munit_assert(applied_bps(bsx::npb::FEE_LOCK_B).empty());
    munit_assert(applied_bps(0) == std::vector<int64_t>({15}));

    munit_assert(0 == module.storeServerSettings(settings({})));
    munit_assert(0 == module.loadFeeRules(loaded));
    munit_assert(loaded.empty());
    module.closeDB();
    return MUNIT_OK;
}

MunitResult test_swap_funding_outputs(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    munit_assert(0 == module.addCi(bsx::Coins::BTC));
    auto ci = module.ci(bsx::Coins::LTC);
    munit_assert(ci != nullptr);

    std::string fee_address;
    munit_assert(0 ==
                 ci->encodeSegwitAddress(fee_address, 0, std::vector<unsigned char>(20, 0x11)));
    int address_type{0};
    std::vector<unsigned char> address_data;
    munit_assert(0 == ci->decodeAddress(address_type, address_data, fee_address));
    munit_assert(address_data.size() == 21 && address_data[0] == 0 && address_data[1] == 0x11);

    bsx::npb::FeeSpec fee;
    fee.coin = bsx::Coins::LTC;
    fee.bps = 50;
    fee.desc = "test";
    fee.address = fee_address;
    bsx::npb::FeeRule rule;
    rule.coin_a = bsx::Coins::LTC;
    rule.coin_b = bsx::Coins::BTC;
    rule.payer = {bsx::npb::FEE_PARTY_APP};
    rule.raise_max_bps = 100;
    rule.fees = {fee};
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        bsx::npb::ServerSettings expect;
        munit_assert(0 == bsx::npb::ServerSettings::packFeeRules(expect.fee_rules, {rule}));

        expect.max_margin_bps = 150;
        std::vector<unsigned char> settings_bytes, margin_hash, expect_margin_hash;
        expect.to_bytes(settings_bytes);
        munit_assert(0 == module.storeServerSettings(settings_bytes));
        munit_assert(0 == module.serverSettingsHash(margin_hash));
        munit_assert(0 == expect.hash(expect_margin_hash));
        munit_assert(margin_hash == expect_margin_hash);

        expect.max_margin_bps = 10001;
        expect.to_bytes(settings_bytes);
        munit_assert(0 != module.storeServerSettings(settings_bytes));
        module.closeDB();
    }
    nlohmann::json ji;
    munit_assert(0 == module.getInfo(ji));
    munit_assert(ji["max_margin_bps"] == 150);

    nlohmann::json j;
    munit_assert(0 == module.getSwapFundingOutputs(j, bsx::Coins::LTC, bsx::Coins::BTC, 1000000));
    munit_assert(j["outputs"].size() == 2);
    munit_assert(j["outputs"][0]["value"] == 1000000);
    munit_assert(0 == ci->decodeAddress(address_type, address_data,
                                        j["outputs"][0]["address"].get<std::string>()));
    munit_assert(address_data.size() == 33);
    munit_assert(j["outputs"][1]["address"] == fee_address);
    munit_assert(j["outputs"][1]["value"] == 5000);
    munit_assert(j["fee_bps"] == 50);
    munit_assert(j["nominal_fee_bps"] == 50);
    munit_assert(j["fees_raised"] == false);

    // 50 bps of 400000 is under the 2940 sat dust, so raised to 74 bps
    nlohmann::json small;
    munit_assert(0 ==
                 module.getSwapFundingOutputs(small, bsx::Coins::LTC, bsx::Coins::BTC, 400000));
    munit_assert(small["outputs"][1]["value"] == 2960);
    munit_assert(small["fee_bps"] == 74);
    munit_assert(small["nominal_fee_bps"] == 50);
    munit_assert(small["fees_raised"] == true);

    std::string btc_address;
    munit_assert(0 ==
                 module.ci(bsx::Coins::BTC)
                     ->encodeSegwitAddress(btc_address, 0, std::vector<unsigned char>(20, 0x22)));
    bsx::npb::FeeSpec spend_fee = fee;
    spend_fee.coin = bsx::Coins::BTC;
    spend_fee.address = btc_address;
    spend_fee.tx = bsx::npb::FEE_LOCK_A_SPEND;
    rule.fees = {fee, spend_fee};
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        bsx::npb::ServerSettings with_tx;
        with_tx.version = bsx::npb::SETTINGS_VERSION_FEE_TX;
        munit_assert(0 == bsx::npb::ServerSettings::packFeeRules(with_tx.fee_rules, {rule},
                                                                 with_tx.version));
        std::vector<unsigned char> with_tx_bytes;
        with_tx.to_bytes(with_tx_bytes);
        munit_assert(0 == module.storeServerSettings(with_tx_bytes));
        // 294 sat of BTC dust at the 100 bps raise cap
        std::string str_error;
        munit_assert_int(
            2, ==, module.checkReceiveDust(bsx::Coins::LTC, bsx::Coins::BTC, 29399, str_error));
        const std::string too_small = "Too small for the swap server's fees: receive at least " +
                                      module.formatAmount(bsx::Coins::BTC, 29400) + " BTC";
        munit_assert_string_equal(str_error.c_str(), too_small.c_str());
        str_error.clear();
        munit_assert_int(
            0, ==, module.checkReceiveDust(bsx::Coins::LTC, bsx::Coins::BTC, 29400, str_error));
        module.closeDB();
    }
    nlohmann::json spend;
    munit_assert(0 ==
                 module.getSwapFundingOutputs(spend, bsx::Coins::LTC, bsx::Coins::BTC, 1000000));
    munit_assert(spend["outputs"].size() == 2);
    munit_assert(spend["outputs"][1]["value"] == 5000);
    munit_assert(spend["receive_fee_bps"] == 50);
    munit_assert(spend["min_amount_receive"] == module.formatAmount(bsx::Coins::BTC, 29400));
    // Leading pays at most 100 bps; following, 100 on lock tx b and 100 on the spend
    munit_assert(spend["total_fee_bps"] == 200);
    return MUNIT_OK;
}

MunitResult test_swap_fee_snapshot(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    munit_assert(0 == module.addCi(bsx::Coins::BTC));
    auto ci = module.ci(bsx::Coins::LTC);
    std::string fee_address;
    const std::vector<unsigned char> fee_pkh(20, 0x11);
    munit_assert(0 == ci->encodeSegwitAddress(fee_address, 0, fee_pkh));
    std::vector<unsigned char> fee_script;
    munit_assert(0 == ci->getScriptForPubkeyHash(fee_script, fee_pkh));

    bsx::npb::FeeOutput paid, provider_paid;
    paid.payer = bsx::npb::FEE_PARTY_APP;
    paid.lock = bsx::npb::FEE_LOCK_B;
    paid.coin = bsx::Coins::LTC;
    paid.address = fee_address;
    paid.amount = 5000;
    paid.desc = "test";
    provider_paid = paid;
    provider_paid.payer = bsx::npb::FEE_PARTY_PROVIDER;
    provider_paid.lock = bsx::npb::FEE_LOCK_A;
    provider_paid.coin = bsx::Coins::BTC;
    bsx::OfferData offer;
    offer.m_offer_id.assign(28, 0x52);
    offer.m_request_id.assign(28, 0x53);
    munit_assert(0 == bsx::npb::packFeeOutputs(offer.m_fee_outputs, {paid, provider_paid}));
    bsx::npb::CoreTokenFee token_fee;
    token_fee.fee = paid;
    token_fee.fee.amount = 3000;
    token_fee.fee.desc = "platform";
    token_fee.tokens = 1500000;
    munit_assert(0 == bsx::npb::packCoreTokenFees(offer.m_core_token_fees, {token_fee}));

    bsx::SwapInfo swap_info;
    swap_info.m_swap_id.assign(28, 0x51);
    swap_info.m_offer_id = offer.m_offer_id;
    swap_info.m_participating = true;
    const std::string address_to = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    munit_assert(
        0 == module.ci(bsx::Coins::BTC)->getScriptForAddress(swap_info.m_script_to, address_to));
    swap_info.m_coin_from = bsx::Coins::BTC;
    swap_info.m_coin_to = bsx::Coins::LTC;
    swap_info.m_amount_from = 50000000;
    swap_info.m_amount_to = 1000000;

    bsx::npb::FeeSpec fee;
    fee.coin = bsx::Coins::LTC;
    fee.bps = 50;
    fee.address = fee_address;
    bsx::npb::FeeRule rule;
    rule.coin_a = bsx::Coins::LTC;
    rule.payer = {bsx::npb::FEE_PARTY_APP};
    rule.fees = {fee};
    bsx::npb::ServerSettings settings;
    munit_assert(0 == bsx::npb::ServerSettings::packFeeRules(settings.fee_rules, {rule}));
    std::vector<unsigned char> settings_bytes;
    settings.to_bytes(settings_bytes);

    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.storeServerSettings(settings_bytes));
        std::string str_error;
        bsx::SwapInfo sized_down = swap_info;
        sized_down.m_amount_to = swap_info.m_amount_to / 2;
        munit_assert_int(3, ==, module.snapshotSwapFees(sized_down, offer, str_error));
        munit_assert_string_equal(str_error.c_str(),
                                  "The fees exceed the server's announced rules");
        munit_assert(0 == module.snapshotSwapFees(swap_info, offer, str_error));
        munit_assert(0 == module.saveOffer(offer));
        int64_t rowid;
        munit_assert(0 == module.saveSwapInfo(rowid, swap_info));

        bsx::SwapInfo loaded;
        munit_assert(0 == module.loadSwapInfo(loaded, swap_info.m_swap_id));
        std::vector<bsx::SwapFeeOutput> fee_outputs;
        munit_assert(0 == module.loadSwapFees(fee_outputs, loaded));
        munit_assert_size(fee_outputs.size(), ==, 1);
        munit_assert_int64(fee_outputs[0].m_value, ==, 5000);
        munit_assert(fee_outputs[0].m_script == fee_script);

        bsx::SwapInfo no_snapshot = swap_info;
        no_snapshot.m_fee_outputs.clear();
        munit_assert(0 != module.loadSwapFees(fee_outputs, no_snapshot));

        bsx::SwapInfo fee_free = swap_info;
        munit_assert(0 == module.snapshotSwapFees(fee_free, bsx::OfferData(), str_error));
        munit_assert(0 == module.loadSwapFees(fee_outputs, fee_free));
        munit_assert_size(fee_outputs.size(), ==, 0);
        module.closeDB();
    }

    nlohmann::json si;
    munit_assert(0 == module.getSwapInfo(si, swap_info.m_swap_id, false));
    munit_assert(si["fees_coin"] == "LTC");
    munit_assert(si["address_to"] == address_to);
    munit_assert(si["fees_total"] == module.formatAmount(bsx::Coins::LTC, 5000));
    munit_assert_int64(si["fees_bps"].get<int64_t>(), ==, 50);
    munit_assert_size(si["fees"].size(), ==, 1);
    munit_assert(si["fees"][0]["paid_by"] == "APP");
    munit_assert(si["fees_paid_in_tokens"] ==
                 nlohmann::json::array({{{"desc", "platform"},
                                         {"coin", bsx::Coins::to_str(paid.coin)},
                                         {"amount", module.formatAmount(paid.coin, 3000)},
                                         {"tokens", "0.01500000"}}}));
    return MUNIT_OK;
}

MunitResult test_expire_header_requests(const MunitParameter params[], void *data)
{
    const std::vector<unsigned char> old_hash(32, 0x01), new_hash(32, 0x02);
    std::map<std::vector<unsigned char>, int64_t> requested = {{old_hash, 1000}, {new_hash, 1100}};
    bsx::BSXModule::expireHeaderRequests(requested, 1120);
    munit_assert_size(requested.size(), ==, 2);
    bsx::BSXModule::expireHeaderRequests(requested, 1121);
    munit_assert_size(requested.size(), ==, 1);
    munit_assert_size(requested.count(new_hash), ==, 1);
    return MUNIT_OK;
}

MunitResult test_swipe_only_with_lock_b_config(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_swipe_config";
    const auto setting = [&](const std::string &entry) {
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        std::ofstream f(dir + "/config.json");
        f << "{\"chain\":\"regtest\",\"client\":\"test\"" << entry << "}";
        f.close();
        bsx::BSXModule m;
        m.setDataDir(dir);
        m.setDataChainType(bsx::ChainParams::REGTEST);
        m.m_bridge_enabled = false;
        writeGlueKey(dir);
        munit_assert_int(0, ==, m.initialise(/* start_thread */ false));
        const bool on = m.m_settings.m_swipe_only_with_lock_b;
        m.finalise();
        return on;
    };
    munit_assert_true(setting(""));
    munit_assert_false(setting(",\"swipe_only_with_lock_b\":false"));
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_proxy_config(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_proxy";
    bsx::ProxyOptions got;
    auto initialise_with = [&](const char *proxy_json) {
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        std::ofstream f(dir + "/config.json");
        f << "{\"chain\":\"regtest\",\"client\":\"test\",\"proxy\":" << proxy_json << "}";
        f.close();

        bsx::BSXModule m;
        m.setDataDir(dir);
        m.setDataChainType(bsx::ChainParams::REGTEST);
        m.m_bridge_enabled = false;
        writeGlueKey(dir);
        const int rv = m.initialise(/* start_thread */ false);
        got = m.m_settings.m_proxy;
        if (0 == rv) {
            m.finalise();
        }
        return rv;
    };

    munit_assert(0 == initialise_with("{\"host\":\"127.0.0.1\",\"port\":9150}"));
    munit_assert(got.inUse());
    munit_assert(9150 == got.port);
    // A circuit is built inside the handshake, so this cannot be a few seconds.
    munit_assert(60000 == got.connect_timeout_millis);
    munit_assert(10000 == got.greeting_timeout_millis);

    munit_assert(0 ==
                 initialise_with("{\"host\":\"127.0.0.1\",\"port\":9150,\"timeout_seconds\":25}"));
    munit_assert(25000 == got.connect_timeout_millis);
    // The greeting is the proxy answering for itself, so the setting leaves it.
    munit_assert(10000 == got.greeting_timeout_millis);

    // Refused rather than clamped: a timeout nobody meant is worse silently.
    munit_assert(0 !=
                 initialise_with("{\"host\":\"127.0.0.1\",\"port\":9150,\"timeout_seconds\":0}"));
    munit_assert(0 !=
                 initialise_with("{\"host\":\"127.0.0.1\",\"port\":9150,\"timeout_seconds\":601}"));
    munit_assert(0 != initialise_with("{\"host\":\"127.0.0.1\"}"));
    munit_assert(0 == initialise_with("{\"host\":\"localhost\",\"port\":9150}"));
    munit_assert(got.host == "localhost");
    munit_assert(0 == initialise_with("{\"host\":\"::1\",\"port\":9150}"));
    // An empty host reads as no proxy, so it is refused rather than dialled direct.
    munit_assert(0 != initialise_with("{\"host\":\"\",\"port\":9150}"));
    munit_assert(0 != initialise_with("{\"host\":\"127.0.0.1\",\"port\":0}"));

    // No proxy at all stays a direct connection.
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    std::ofstream f(dir + "/config.json");
    f << "{\"chain\":\"regtest\",\"client\":\"test\"}";
    f.close();
    bsx::BSXModule m;
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::REGTEST);
    m.m_bridge_enabled = false;
    writeGlueKey(dir);
    munit_assert(0 == m.initialise(/* start_thread */ false));
    munit_assert(false == m.m_settings.m_proxy.inUse());
    m.finalise();

    const int64_t default_max_fee_bps = bsx::BSXSettings().m_max_fee_bps;
    f.open(dir + "/config.json");
    f << "{\"chain\":\"regtest\",\"client\":\"test\",\"max_fee_bps\":" << default_max_fee_bps + 1
      << ",\"proxy\":{\"host\":\"127.0.0.1\",\"port\":9150},"
         "\"bridge_host\":\"wss://glue.example:9443\",\"bridge_verify_certs_mode\":\"strict\"}";
    f.close();
    writeGlueKey(dir);
    munit_assert(0 == m.initialise(/* start_thread */ false));
    munit_assert(m.m_settings.m_proxy.inUse());
    munit_assert_int64(m.m_settings.m_max_fee_bps, ==, default_max_fee_bps + 1);
    munit_assert_string_equal(wsBridge(m).m_host.c_str(), "glue.example");
    munit_assert_int(wsBridge(m).m_port, ==, 9443);
    munit_assert_true(wsBridge(m).m_use_ssl);
    munit_assert(bsx::VerifyCertsMode::STRICT == wsBridge(m).m_tls_options.mode);
    m.finalise();
    f.open(dir + "/config.json");
    f << "{\"chain\":\"regtest\",\"client\":\"test\"}";
    f.close();
    writeGlueKey(dir);
    munit_assert(0 == m.initialise(/* start_thread */ false));
    munit_assert(false == m.m_settings.m_proxy.inUse());
    munit_assert_int64(m.m_settings.m_max_fee_bps, ==, default_max_fee_bps);
    munit_assert_string_equal(wsBridge(m).m_host.c_str(), "127.0.0.1");
    munit_assert_int(wsBridge(m).m_port, ==, 9002);
    munit_assert_false(wsBridge(m).m_use_ssl);
    munit_assert(bsx::VerifyCertsMode::PINNED == wsBridge(m).m_tls_options.mode);
    munit_assert_string_equal(m.m_settings.m_datadir.c_str(), dir.c_str());
    munit_assert_int(m.m_settings.m_chain_type, ==, bsx::ChainParams::REGTEST);
    m.finalise();
    f.open(dir + "/config.json");
    f << "{\"chain\":\"regtest\",\"client\":\"test\"}";
    f.close();
    munit_assert(0 != m.initialise(/* start_thread */ false));
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_disabled_electrum_server(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_disabled_server";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    std::ofstream f(dir + "/config.json");
    f << "{\"chain\":\"regtest\",\"client\":\"test\","
         "\"coins\":{\"part\":{\"enabled\":true,\"electrumx\":["
         "{\"url\":\"tcp://127.0.0.1:1\",\"disabled\":true},{\"url\":\"tcp://127.0.0.1:2\"},"
         "{\"url\":\"tcp://127.0.0.1:3\",\"disabled\":false}]}}}";
    f.close();

    bsx::BSXModule m;
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::REGTEST);
    m.m_bridge_enabled = false;
    writeGlueKey(dir);
    munit_assert(0 == m.initialise(/* start_thread */ false));
    auto servers = m.ci(bsx::Coins::PART)->electrumServers();
    munit_assert_size(servers.size(), ==, 2);
    munit_assert_string_equal(servers[0]->m_url.c_str(), "tcp://127.0.0.1:2");
    munit_assert_string_equal(servers[1]->m_url.c_str(), "tcp://127.0.0.1:3");
    m.finalise();
    return MUNIT_OK;
}

static bool waitFor(const std::function<bool()> &done)
{
    for (int i = 0; i < 400; ++i) {
        if (done()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    return false;
}

MunitResult test_node_scan_kept(const MunitParameter params[], void *data)
{
    bsx::NodeScan scan;
    scan.m_block_hashes = {{120, std::string(64, 'a')}, {121, std::string(64, 'b')}};
    scan.m_watches[{0x00, 0x14, 0x01}] = bsx::NodeScan::Watch{1700000000, 118};
    scan.m_outputs.push_back(bsx::NodeScan::Output{
        std::string(64, 'c'), 1, {0x00, 0x14, 0x01}, 5000, 120, std::string(64, 'd'), 121});
    scan.m_outputs.push_back(
        bsx::NodeScan::Output{std::string(64, 'e'), 0, {0x00, 0x14, 0x01}, 700, 0, "", -1});
    const auto same = [](const bsx::NodeScan &a, const bsx::NodeScan &b) {
        if (a.m_block_hashes != b.m_block_hashes || a.m_watches.size() != b.m_watches.size() ||
            a.m_outputs.size() != b.m_outputs.size()) {
            return false;
        }
        for (const auto &[script, watch] : a.m_watches) {
            const auto it = b.m_watches.find(script);
            if (it == b.m_watches.end() || it->second.m_since != watch.m_since ||
                it->second.m_from != watch.m_from) {
                return false;
            }
        }
        for (const auto &x : a.m_outputs) {
            if (std::none_of(b.m_outputs.begin(), b.m_outputs.end(), [&](const auto &y) {
                    return y.m_txid == x.m_txid && y.m_n == x.m_n && y.m_script == x.m_script &&
                           y.m_value == x.m_value && y.m_height == x.m_height &&
                           y.m_spent_by == x.m_spent_by && y.m_spent_height == x.m_spent_height;
                })) {
                return false;
            }
        }
        return true;
    };
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    bsx::NodeScan loaded;
    munit_assert(0 == module.saveNodeScan(bsx::Coins::LTC, scan));
    munit_assert(0 == module.loadNodeScan(loaded, bsx::Coins::LTC));
    munit_assert(same(scan, loaded));
    munit_assert(0 == module.loadNodeScan(loaded, bsx::Coins::BTC));
    munit_assert(loaded.m_block_hashes.empty() && loaded.m_outputs.empty());

    // A later save replaces it
    scan.m_outputs.pop_back();
    scan.m_block_hashes.erase(120);
    munit_assert(0 == module.saveNodeScan(bsx::Coins::LTC, scan));
    munit_assert(0 == module.loadNodeScan(loaded, bsx::Coins::LTC));
    munit_assert(same(scan, loaded));
    munit_assert(0 == module.saveNodeScan(bsx::Coins::LTC, bsx::NodeScan()));
    munit_assert(0 == module.closeDB());
    return MUNIT_OK;
}

MunitResult test_node_rpc_entry(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_node_rpc";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    std::string genesis;
    FakeHttpServer node([&](const Received &request) {
        auto auth = request.headers.find("authorization");
        if (auth == request.headers.end() || auth->second != "Basic YWxpY2U6c2VjcmV0") {
            return reply("", 401);
        }
        const nlohmann::json call = nlohmann::json::parse(request.body);
        nlohmann::json body{{"result", nullptr}, {"error", nullptr}, {"id", call["id"]}};
        if (call["method"] == "getblockhash") {
            body["result"] = genesis;
        } else if (call["method"] == "getblockchaininfo") {
            body["result"] = {
                {"blocks", 1}, {"bestblockhash", "none"}, {"initialblockdownload", false}};
        } else {
            body["error"] = {{"code", -5}, {"message", "Block not found"}};
        }
        return reply(body.dump());
    });
    std::ofstream f(dir + "/config.json");
    f << "{\"chain\":\"regtest\",\"client\":\"test\",\"coins\":{\"part\":{\"enabled\":true,"
         "\"rpc\":{\"url\":\""
      << node.url() << "\"},\"electrumx\":[{\"url\":\"tcp://127.0.0.1:2\"}]}}}";
    f.close();

    bsx::BSXModule m;
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::REGTEST);
    m.m_bridge_enabled = false;
    writeGlueKey(dir);
    for (int run = 0; run < 2; ++run) {
        munit_assert(0 == m.initialise(/* start_thread */ false));
        auto c_i = m.ci(bsx::Coins::PART);
        genesis = c_i->chainParams()->m_genesis_hash.ToString();
        munit_assert(c_i->electrumServers().empty());
        auto client = c_i->nodeClient();
        munit_assert_not_null(client.get());
        const std::string url = node.url();
        munit_assert_string_equal(client->m_url.c_str(), url.c_str());
        munit_assert(c_i->getElectrumClient() == client.get());
        if (run == 0) {
            munit_assert(
                waitFor([&] { return client->lastError() == "The node refused the RPC login"; }));
            munit_assert_int(
                0, ==, m.setNodeLogin(bsx::Coins::PART, "alice", bsx::SecureString("secret")));
        }
        munit_assert(waitFor([&] { return client->live(client->getTime()); }));
        nlohmann::json info;
        munit_assert_int(0, ==, m.getInfo(info));
        munit_assert(info["coins"]["PART"]["node"]["live"].get<bool>());
        const std::string info_url = info["coins"]["PART"]["node"]["url"].get<std::string>();
        munit_assert_string_equal(info_url.c_str(), url.c_str());
        if (run == 1) {
            munit_assert_int(0, ==, m.setNodeLogin(bsx::Coins::PART, "", bsx::SecureString()));
            munit_assert(
                waitFor([&] { return client->lastError() == "The node refused the RPC login"; }));
        }
        m.finalise();
    }
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static std::vector<std::string> savedList(bsx::BSXModule &m, int coin_type, bool labels = false)
{
    nlohmann::json j;
    munit_assert_int(0, ==, m.savedAddresses(j, coin_type));
    std::vector<std::string> out;
    for (const auto &entry : j) {
        munit_assert(!entry.contains("source"));
        out.push_back(entry["address"].get<std::string>() +
                      (labels ? "=" + entry["label"].get<std::string>() : ""));
    }
    return out;
}

MunitResult test_saved_addresses(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_saved_addresses";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    std::ofstream(dir + "/config.json") << "{\"chain\":\"regtest\",\"client\":\"test\"}";
    bsx::BSXModule m;
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::REGTEST);
    m.m_bridge_enabled = false;
    writeGlueKey(dir);
    munit_assert(0 == m.initialise(/* start_thread */ false));
    using List = std::vector<std::string>;
    const int ltc = bsx::Coins::LTC, btc = bsx::Coins::BTC;
    const std::string bee = "bee", b = "b";

    munit_assert_int(0, ==, m.rememberAddress(ltc, "A", nullptr));
    munit_assert_int(0, ==, m.rememberAddress(ltc, "B", &b));
    munit_assert(savedList(m, ltc, true) == (List{"B=b", "A="}));
    munit_assert_int(0, ==, m.rememberAddress(ltc, "A", nullptr));
    munit_assert(savedList(m, ltc) == (List{"A", "B"}));
    munit_assert_int(0, ==, m.rememberAddress(ltc, "B", &bee));
    munit_assert(savedList(m, ltc, true) == (List{"A=", "B=bee"}));
    munit_assert_int(0, ==, m.rememberAddress(ltc, "B", nullptr));
    munit_assert(savedList(m, ltc, true) == (List{"B=bee", "A="}));
    munit_assert_int(1, ==, m.rememberAddress(ltc, "", nullptr));

    munit_assert(savedList(m, btc).empty());
    munit_assert_int(0, ==, m.rememberAddress(btc, "A", nullptr));
    munit_assert_int(0, ==, m.forgetAddress(ltc, "A"));
    munit_assert(savedList(m, ltc) == (List{"B"}));
    munit_assert(savedList(m, btc) == (List{"A"}));
    munit_assert_int(2, ==, m.forgetAddress(ltc, "A"));

    for (int i = 0; i < 21; ++i) {
        munit_assert_int(0, ==, m.rememberAddress(ltc, "N" + std::to_string(i), nullptr));
    }
    const List kept = savedList(m, ltc);
    munit_assert_size(kept.size(), ==, 20);
    munit_assert_string_equal(kept.front().c_str(), "N20");
    munit_assert_string_equal(kept.back().c_str(), "N1");
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_configured_server_pins(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_server_pins";
    std::string glue_anchors;
    auto start = [&](const char *json) {
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        std::ofstream f(dir + "/config.json");
        f << json;
        f.close();
        bsx::BSXModule m;
        m.setDataDir(dir);
        m.setDataChainType(bsx::ChainParams::REGTEST);
        m.m_bridge_enabled = false;
        writeGlueKey(dir);
        const int rv = m.initialise(false);
        glue_anchors = wsBridge(m).m_tls_options.ca_pem;
        m.finalise();
        return rv;
    };
    const char *unpinned =
        "{\"chain\":\"regtest\",\"client\":\"test\",\"coins\":{\"part\":{\"enabled\":true,"
        "\"electrumx\":[{\"url\":\"ssl://127.0.0.1:1\"}]}}}";
    munit_assert(0 == start(unpinned));
    const char *short_pin =
        "{\"chain\":\"regtest\",\"client\":\"test\",\"coins\":{\"part\":{\"enabled\":true,"
        "\"electrumx\":[{\"url\":\"ssl://127.0.0.1:1\",\"cert_sha256\":\"aaaa\"}]}}}";
    munit_assert(0 != start(short_pin));
    const char *pins =
        "{\"chain\":\"regtest\",\"client\":\"test\",\"coins\":{\"part\":{\"enabled\":true,"
        "\"electrumx\":[{\"url\":\"ssl://127.0.0.1:1\",\"cert_sha256\":["
        "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"]}]}}}";
    munit_assert(0 == start(pins));
    const char *strict =
        "{\"chain\":\"regtest\",\"client\":\"test\",\"bridge_host\":\"wss://glue.example:9002\","
        "\"bridge_verify_certs_mode\":\"strict\",\"coins\":{\"part\":{\"enabled\":false}}}";
    munit_assert(0 == start(strict));
    munit_assert_false(glue_anchors.empty());
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_require_server_identity(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_server_identity";
    auto start = [&](const std::string &json) {
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        std::ofstream f(dir + "/config.json");
        f << json;
        f.close();
        bsx::BSXModule m;
        m.setDataDir(dir);
        m.setDataChainType(bsx::ChainParams::MAINNET);
        m.m_bridge_enabled = false;
        writeGlueKey(dir);
        munit_assert(0 == m.setMainKeyPassword("password"));
        const int rv = m.initialise(false);
        m.finalise();
        return rv;
    };
    const std::string head = "{\"chain\":\"mainnet\",\"client\":\"test\",";
    const std::string required = head + "\"require_server_identity\":true,";
    const std::string unpinned = "\"coins\":{\"part\":{\"enabled\":true,"
                                 "\"electrumx\":[{\"url\":\"ssl://127.0.0.1:1\"}]}}}";
    munit_assert(0 == start(head + unpinned));
    munit_assert(0 != start(required + unpinned));
    munit_assert(0 != start(required + "\"coins\":{\"part\":{\"enabled\":true,"
                                       "\"electrumx\":[{\"url\":\"tcp://127.0.0.1:1\"}]}}}"));
    munit_assert(
        0 == start(required +
                   "\"coins\":{\"part\":{\"enabled\":true,"
                   "\"electrumx\":[{\"url\":\"ssl://127.0.0.1:1\",\"cert_sha256\":"
                   "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}}}"));
    munit_assert(0 == start(required + "\"bridge_host\":\"wss://glue.example:9002\","
                                       "\"bridge_verify_certs_mode\":\"strict\","
                                       "\"coins\":{\"part\":{\"enabled\":false}}}"));
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_configured_pins_are_authoritative(const MunitParameter params[], void *data)
{
    const std::vector<unsigned char> cert_a(32, 0xc3);
    const std::vector<unsigned char> cert_b(32, 0xd4);
    const uint16_t port = 50002;

    const std::string configured = "configured.example";
    module.notePins(configured, port, {cert_a});
    munit_assert(false == module.verifyServerCert(configured, port, cert_b, true));
    munit_assert(true == module.verifyServerCert(configured, port, cert_a, false));
    munit_assert(true == module.verifyServerCert(configured, port, cert_a, true));

    const std::string learned = "learned.example";
    munit_assert(true == module.verifyServerCert(learned, port, cert_b, false));
    module.notePins(learned, port, {cert_a});
    munit_assert(true == module.verifyServerCert(learned, port, cert_a, false));
    munit_assert(false == module.verifyServerCert(learned, port, cert_b, false));
    return MUNIT_OK;
}

MunitResult test_a_removed_pin_is_not_required(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_removed_pin";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    bsx::BSXModule m;
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::REGTEST);
    m.m_bridge_enabled = false;
    // The same engine, as a settings change in the app restarts it
    const auto initialise_with = [&](const std::string &server) {
        std::ofstream f(dir + "/config.json");
        f << "{\"chain\":\"regtest\",\"client\":\"test\",\"bridge_pubkey\":"
             "\"02af84fc6f5f1ad0b8b58172a0097270fa1525d2fb6fd98473c61dc7384e83c85d\","
             "\"coins\":{\"part\":{\"enabled\":true,\"electrumx\":["
          << server << "]}}}";
        f.close();
        munit_assert(0 == m.initialise(false));
    };
    const std::vector<unsigned char> cert_a(32, 0xc3), cert_b(32, 0xd4);
    initialise_with("{\"url\":\"ssl://127.0.0.1:1\",\"cert_sha256\":\"" + bsx::hex_str(cert_a) +
                    "\"}");
    munit_assert(false == m.verifyServerCert("127.0.0.1", 1, cert_b, false));
    m.finalise();
    initialise_with("{\"url\":\"ssl://127.0.0.1:1\"}");
    munit_assert(true == m.verifyServerCert("127.0.0.1", 1, cert_b, false));
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_verify_pos_setting(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_verify_pos";
    bool verifies{false}, asks_for_stake_proofs{false};
    auto initialise_with = [&](const char *part_json) {
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        std::ofstream f(dir + "/config.json");
        f << "{\"chain\":\"regtest\",\"client\":\"test\",\"coins\":{\"part\":" << part_json << "}}";
        f.close();

        bsx::BSXModule m;
        m.setDataDir(dir);
        m.setDataChainType(bsx::ChainParams::REGTEST);
        m.m_bridge_enabled = false;
        writeGlueKey(dir);
        const int rv = m.initialise(/* start_thread */ false);
        if (0 == rv) {
            auto ci_part = m.ci(bsx::Coins::PART);
            munit_assert(ci_part != nullptr);
            verifies = ci_part->verifiesStake();
            auto client = std::make_shared<bsx::ElectrumClient>(m.m_time);
            munit_assert(0 == client->initialise("tcp://127.0.0.1:15076", ci_part.get(), 1, 0));
            asks_for_stake_proofs =
                client->versionRequestParams().find("1.4.4") != std::string::npos;
            m.finalise();
        }
        return rv;
    };

    munit_assert(0 == initialise_with("{\"enabled\":true}"));
    munit_assert_true(verifies);
    munit_assert_true(asks_for_stake_proofs);

    munit_assert(0 == initialise_with("{\"enabled\":true,\"verify_pos\":true}"));
    munit_assert_true(verifies);
    munit_assert_true(asks_for_stake_proofs);

    // Off means off: nothing to verify against, so the server is not asked for proofs either
    munit_assert(0 == initialise_with("{\"enabled\":true,\"verify_pos\":false}"));
    munit_assert_false(verifies);
    munit_assert_false(asks_for_stake_proofs);

    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_wallet_type_setting(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_wallet_type";
    auto wallet_type = [&](const char *ltc_json) {
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        std::ofstream f(dir + "/config.json");
        f << "{\"chain\":\"regtest\",\"client\":\"test\",\"coins\":{\"ltc\":" << ltc_json << "}}";
        f.close();

        bsx::BSXModule m;
        m.setDataDir(dir);
        m.setDataChainType(bsx::ChainParams::REGTEST);
        m.m_bridge_enabled = false;
        writeGlueKey(dir);
        munit_assert(0 == m.initialise(/* start_thread */ false));
        auto w = m.wallet(bsx::Coins::LTC);
        munit_assert(w != nullptr);
        const int type = w->walletType();
        m.finalise();
        return type;
    };

    munit_assert_int(wallet_type("{\"enabled\":true}"), ==, bsx::WalletTypes::NATIVE);
    munit_assert_int(wallet_type("{\"enabled\":true,\"wallet\":{\"type\":\"debug\"}}"), ==,
                     bsx::WalletTypes::DEBUG_WALLET);

    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

// No module thread runs, so nothing contends for the private m_mtx_swap_state
static int storePrices(const std::map<int, uint32_t> &prices) NO_THREAD_SAFETY_ANALYSIS;

static int storePrices(const std::map<int, uint32_t> &prices)
{
    bsx::npb::CoinPrices msg;
    msg.currency = "USD";
    msg.updated_at = module.getTime();
    unsigned char varint[10];
    for (const auto &[coin_id, price] : prices) {
        msg.prices.insert(msg.prices.end(), varint, varint + bsx::encode_varint(varint, coin_id));
        msg.prices.insert(msg.prices.end(), varint, varint + bsx::encode_varint(varint, price));
    }
    std::vector<unsigned char> data{bsx::npb::GLUE_COIN_PRICES};
    msg.to_bytes(data, true);
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.processCoinPrices({}, data);
}

MunitResult test_offer_floor(const MunitParameter params[], void *data)
{
    const int64_t amount_from = 100000000, min_amount_to = 1000000, dust = 1000;
    const int64_t max_money = 2100000000000000LL;
    std::string str_error;
    auto admits = [&](int64_t pays, int64_t receives, int64_t floor_to, bool spend_all = false) {
        return bsx::BSXModule::checkOfferFloor(pays, receives, amount_from, spend_all, floor_to,
                                               dust, max_money, str_error);
    };

    munit_assert(admits(amount_from, min_amount_to, min_amount_to));
    munit_assert(admits(1, min_amount_to, min_amount_to));
    munit_assert(admits(amount_from, max_money, min_amount_to));
    munit_assert(!admits(amount_from, min_amount_to - 1, min_amount_to));
    munit_assert(!admits(amount_from + 1, min_amount_to, min_amount_to));
    munit_assert(!admits(0, min_amount_to, min_amount_to));
    munit_assert(!admits(amount_from, max_money + 1, min_amount_to));

    munit_assert(admits(amount_from, dust, 1));
    munit_assert(!admits(amount_from, dust - 1, 1));
    munit_assert_string_equal(str_error.c_str(), "receives 999 outside 1000..2100000000000000");

    munit_assert(admits(amount_from, min_amount_to, min_amount_to, true));
    munit_assert(!admits(amount_from - 1, min_amount_to, min_amount_to, true));
    munit_assert_string_equal(str_error.c_str(), "pays 99999999 of a spend-all 100000000");
    munit_assert(!admits(amount_from + 1, min_amount_to, min_amount_to, true));

    bsx::SwapRequestInfo request;
    request.m_fee_rate_from = 20000;
    munit_assert_int64(bsx::BSXModule::lockTxAFeeRate(request, 1000), ==, 1000);
    request.m_spend_all = true;
    munit_assert_int64(bsx::BSXModule::lockTxAFeeRate(request, 1000), ==, 20000);

    return MUNIT_OK;
}

template <typename T>
static int receiveOffer(T msg, unsigned char msg_id_byte,
                        int protocol_version = MBSX_PROTOCOL_VERSION)
{
    msg.protocol_version = protocol_version;
    std::vector<unsigned char> data{(unsigned char)msg.messageType()};
    munit_assert(0 == msg.to_bytes(data, true));
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.tryProcessOffer(std::vector<unsigned char>(28, msg_id_byte), data);
}

static std::vector<bsx::OfferData> storedOffers(const bsx::RequestId &request_id)
{
    std::vector<bsx::OfferData> offers;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.loadOffers(offers, request_id));
    munit_assert(0 == module.closeDB());
    return offers;
}

static void signProviderOffer(bsx::npb::PrivateOffer &offer, const std::vector<unsigned char> &key,
                              const std::string &label)
{
    munit_assert(0 == module.getPubkey(offer.provider_key, key));
    offer.provider_label = label;
    std::vector<unsigned char> context;
    munit_assert(0 == bsx::npb::providerOfferContext(context, offer));
    unsigned char hash[32];
    munit_assert(0 == bsx::npb::providerProofHash(hash, bsx::npb::PROVIDER_OFFER_PROOF,
                                                  offer.provider_key, context));
    munit_assert(0 == module.signCompact(offer.provider_sig, hash, key.data()));
}

MunitResult test_provider_offers(const MunitParameter params[], void *data)
{
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }
    const int64_t now = module.getTime();
    const std::vector<unsigned char> key_a(32, 0x41), key_b(32, 0x42), key_c(32, 0x43),
        key_d(32, 0x44);
    std::vector<unsigned char> pub_a, pub_b;
    munit_assert(0 == module.getPubkey(pub_a, key_a));
    munit_assert(0 == module.getPubkey(pub_b, key_b));
    module.m_listed_providers = {{pub_a, "Alpha", true, 0, 0}};
    munit_assert(0 == module.seedKnownProviders());

    unsigned char next_id = 0x90;
    // Each offer on a request of its own, then its provider as the request shows it
    auto offerFrom = [&](const std::vector<unsigned char> &key, const std::string &label, int &rv,
                         bool tamper = false) {
        const bsx::RequestId request_id(28, next_id);
        {
            BSX_SCOPED_LOCK lock(module.m_mtx_db);
            munit_assert(0 == module.openDB());
            munit_assert(0 ==
                         saveTestRequest(request_id, bsx::SwapRequestStates::SENT, now + 3600));
            munit_assert(0 == module.closeDB());
        }
        bsx::npb::PrivateOffer offer;
        offer.swap_request_id = request_id;
        offer.coin_type_from = bsx::Coins::LTC;
        offer.coin_type_to = bsx::Coins::BTC;
        offer.fee_rate_from = 1000;
        offer.fee_rate_to = 1000;
        offer.amount_from = 100000000;
        offer.amount_to = 1000000;
        offer.expire_at = now + 600;
        signProviderOffer(offer, key, label);
        if (tamper) {
            offer.amount_to += 1;
        }
        rv = receiveOffer(offer, next_id++);
        nlohmann::json sri;
        munit_assert(0 == module.getSwapRequestInfo(sri, request_id));
        return sri["offers"].empty() ? nlohmann::json() : sri["offers"][0]["provider"];
    };

    int rv{0};
    munit_assert(offerFrom(key_a, "Alpha", rv, /* tamper */ true).is_null());
    munit_assert_int(rv, ==, bsx::RefusalCodes::PROVIDER_SIGNATURE);
    munit_assert(
        offerFrom(key_a, std::string(bsx::npb::MAX_PROVIDER_LABEL_BYTES + 1, 'A'), rv).is_null());
    munit_assert_int(rv, ==, bsx::RefusalCodes::MALFORMED);

    nlohmann::json provider = offerFrom(key_a, "Alpha", rv);
    munit_assert_int(rv, ==, 0);
    unsigned char key_id[20];
    munit_assert(0 == bsx::get_pubkeyid(key_id, pub_a.data()));
    const std::string id_hex = bsx::hex_str(std::vector<unsigned char>(key_id, key_id + 8));
    munit_assert(provider["fingerprint"] == id_hex.substr(0, 4) + " " + id_hex.substr(4, 4) + " " +
                                                id_hex.substr(8, 4) + " " + id_hex.substr(12, 4));
    munit_assert(provider["label"] == "Alpha");
    munit_assert(provider["listed"] == true);
    munit_assert(provider["warnings"].empty());

    // The listed provider under another label
    provider = offerFrom(key_a, "Alpha Two", rv);
    munit_assert(provider["label"] == "Alpha");
    munit_assert(provider["warnings"] == nlohmann::json({"label_changed"}));

    // An unlisted key's new label, shown changed once, then kept
    provider = offerFrom(key_b, "Bravo", rv);
    munit_assert(provider["listed"] == false);
    munit_assert(provider["warnings"] == nlohmann::json({"unlisted"}));
    provider = offerFrom(key_b, "Bravo Two", rv);
    munit_assert(provider["label"] == "Bravo Two");
    munit_assert(provider["warnings"] == nlohmann::json({"unlisted", "label_changed"}));
    provider = offerFrom(key_b, "Bravo Two", rv);
    munit_assert(provider["warnings"] == nlohmann::json({"unlisted"}));

    // A listed key keeps the list's label, and warns again
    provider = offerFrom(key_a, "Alpha Two", rv);
    munit_assert(provider["label"] == "Alpha");
    munit_assert(provider["warnings"] == nlohmann::json({"label_changed"}));

    // A new key under a listed label, or under a label another key showed first
    provider = offerFrom(key_c, "Alpha", rv);
    munit_assert(provider["warnings"] == nlohmann::json({"unlisted", "label_held_by_another_key"}));
    module.m_time->m_offset += 10;
    provider = offerFrom(key_d, "Bravo Two", rv);
    munit_assert(provider["warnings"] == nlohmann::json({"unlisted", "label_held_by_another_key"}));

    // A key seen earlier that renames to a label another key showed first
    module.m_time->m_offset += 10;
    provider = offerFrom(key_d, "Delta", rv);
    munit_assert(provider["warnings"] == nlohmann::json({"unlisted", "label_changed"}));
    module.m_time->m_offset += 10;
    provider = offerFrom(key_c, "Delta", rv);
    munit_assert(provider["warnings"] ==
                 nlohmann::json({"unlisted", "label_changed", "label_held_by_another_key"}));
    provider = offerFrom(key_d, "Delta", rv);
    munit_assert(provider["warnings"] == nlohmann::json({"unlisted"}));
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        bsx::KnownProvider known;
        munit_assert(0 == module.loadKnownProvider(known, pub_b));
        munit_assert(known.m_label == "Bravo Two");
        munit_assert(!known.m_listed);
        munit_assert(known.m_first_seen_at > 0 && known.m_last_seen_at >= known.m_first_seen_at);
        munit_assert_int(2, ==,
                         module.loadKnownProvider(known, std::vector<unsigned char>(33, 0x02)));
        munit_assert(0 == module.closeDB());
    }

    // Dropped from the list, the key stays as seen
    module.m_listed_providers.clear();
    munit_assert(0 == module.seedKnownProviders());
    provider = offerFrom(key_a, "Alpha", rv);
    munit_assert(provider["listed"] == false);
    munit_assert(provider["warnings"] == nlohmann::json({"unlisted"}));
    return MUNIT_OK;
}

MunitResult test_offer_below_minimum(const MunitParameter params[], void *data)
{
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }
    const int64_t now = module.getTime();
    const bsx::RequestId request_id(28, 0x5a);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveTestRequest(request_id, bsx::SwapRequestStates::SENT, now + 3600));
        munit_assert(0 == module.closeDB());
    }

    // The request: 1 LTC for at least 0.01 BTC, so the 2000 bps limit is 0.008
    bsx::npb::PrivateOffer offer;
    offer.swap_request_id = request_id;
    offer.coin_type_from = bsx::Coins::LTC;
    offer.coin_type_to = bsx::Coins::BTC;
    offer.fee_rate_from = 1000;
    offer.fee_rate_to = 1000;
    offer.expire_at = now + 600;
    auto send = [&](int64_t amount_to, unsigned char id) {
        offer.amount_from = 100000000;
        offer.amount_to = amount_to;
        return receiveOffer(offer, id);
    };
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==, send(799999, 0x5b));
    munit_assert(storedOffers(request_id).empty());
    munit_assert_int(0, ==, send(800000, 0x5c));
    offer.core_token_fees = {0x01};
    munit_assert_int(0, ==, send(999999, 0x5d));
    bsx::npb::CoreTokenFee token_fee;
    token_fee.fee.payer = bsx::npb::FEE_PARTY_APP;
    token_fee.fee.lock = bsx::npb::FEE_LOCK_A;
    token_fee.fee.coin = bsx::Coins::LTC;
    token_fee.fee.address = "ltc1qfee";
    token_fee.fee.amount = 2000;
    token_fee.fee.desc = "platform";
    token_fee.tokens = 700000;
    munit_assert(0 == bsx::npb::packCoreTokenFees(offer.core_token_fees, {token_fee}));
    munit_assert_int(0, ==, send(1000000, 0x5e));
    offer.core_token_fees.clear();
    munit_assert_size(storedOffers(request_id).size(), ==, 3);

    nlohmann::json ri;
    munit_assert(0 == module.getSwapRequestInfo(ri, request_id));
    std::map<std::string, nlohmann::json> by_id;
    for (const auto &entry : ri["offers"]) {
        by_id[entry["id"].get<std::string>()] = entry;
    }
    auto offerJson = [&](unsigned char id) {
        std::string hex;
        bsx::encode_hex(hex, std::vector<unsigned char>(28, id));
        munit_assert(by_id.count(hex) == 1);
        return by_id[hex];
    };
    munit_assert(offerJson(0x5c)["below_minimum"] == true);
    munit_assert(offerJson(0x5c)["shortfall"] == module.formatAmount(bsx::Coins::BTC, 200000));
    munit_assert(offerJson(0x5d)["below_minimum"] == true);
    munit_assert(offerJson(0x5d)["shortfall"] == module.formatAmount(bsx::Coins::BTC, 1));
    munit_assert(offerJson(0x5e)["below_minimum"] == false);
    munit_assert(!offerJson(0x5e).contains("shortfall"));
    // Shown when the hub lists them; a list that doesn't read is left out, not the offer
    munit_assert(offerJson(0x5e)["fees_paid_in_tokens"] ==
                 nlohmann::json::array({{{"desc", "platform"},
                                         {"coin", "LTC"},
                                         {"amount", module.formatAmount(bsx::Coins::LTC, 2000)},
                                         {"tokens", "0.00700000"}}}));
    munit_assert(!offerJson(0x5d).contains("fees_paid_in_tokens"));
    munit_assert(!offerJson(0x5c).contains("fees_paid_in_tokens"));

    const int64_t worse_bps = module.m_settings.m_offer_rate_worse_bps;
    module.m_settings.m_offer_rate_worse_bps = 0;
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==, send(999999, 0x5f));
    module.m_settings.m_offer_rate_worse_bps = worse_bps;

    munit_assert_int64(bsx::BSXModule::offerLimitFloor(100000000, 100000000, 1000000, 2000), ==,
                       800000);
    munit_assert_int64(bsx::BSXModule::offerLimitFloor(50000000, 100000000, 1000000, 2000), ==,
                       400000);
    munit_assert_int64(bsx::BSXModule::offerLimitFloor(1, 100000000, 1000000, 2000), ==, 1);
    munit_assert_int64(bsx::BSXModule::offerLimitFloor(200000000, 100000000, 1000000, 0), ==,
                       1000000);
    return MUNIT_OK;
}

MunitResult test_offer_fees(const MunitParameter params[], void *data)
{
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }
    std::string ltc_address;
    munit_assert(0 ==
                 module.ci(bsx::Coins::LTC)
                     ->encodeSegwitAddress(ltc_address, 0, std::vector<unsigned char>(20, 0x11)));
    bsx::npb::FeeSpec fee;
    fee.coin = bsx::Coins::LTC;
    fee.bps = 15;
    fee.address = ltc_address;
    bsx::npb::FeeRule rule;
    rule.coin_a = bsx::Coins::LTC;
    rule.payer = {bsx::npb::FEE_PARTY_APP};
    rule.fees = {fee};
    bsx::npb::ServerSettings settings;
    munit_assert(0 == bsx::npb::ServerSettings::packFeeRules(settings.fee_rules, {rule}));
    std::vector<unsigned char> settings_bytes;
    settings.to_bytes(settings_bytes);

    const int64_t now = module.getTime();
    const bsx::RequestId request_id(28, 0x6a);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.storeServerSettings(settings_bytes));
        munit_assert(0 == saveTestRequest(request_id, bsx::SwapRequestStates::SENT, now + 3600));
        munit_assert(0 == module.closeDB());
    }

    bsx::npb::PrivateOffer offer;
    offer.swap_request_id = request_id;
    offer.coin_type_from = bsx::Coins::LTC;
    offer.coin_type_to = bsx::Coins::BTC;
    offer.fee_rate_from = 1000;
    offer.fee_rate_to = 1000;
    offer.amount_from = 100000000;
    offer.amount_to = 1000000;
    offer.expire_at = now + 600;
    auto send = [&](int lock, const std::string &address, int64_t amount, unsigned char id,
                    int coin = bsx::Coins::LTC) {
        bsx::npb::FeeOutput output;
        output.payer = bsx::npb::FEE_PARTY_APP;
        output.lock = lock;
        output.coin = coin;
        output.address = address;
        output.amount = amount;
        munit_assert(0 == bsx::npb::packFeeOutputs(offer.fee_outputs, {output}));
        return receiveOffer(offer, id);
    };
    const int A = bsx::npb::FEE_LOCK_A, B = bsx::npb::FEE_LOCK_B,
              SPEND = bsx::npb::FEE_LOCK_A_SPEND, SPEND_B = bsx::npb::FEE_LOCK_B_SPEND;
    munit_assert_int(bsx::RefusalCodes::FEES, ==, send(A, ltc_address, 150001, 0x6b));
    munit_assert_int(bsx::RefusalCodes::FEES, ==, send(A, "ltc1qsomeoneelse", 1500, 0x6c));
    munit_assert_int(bsx::RefusalCodes::FEES, ==, send(B, ltc_address, 1500, 0x6d));
    offer.fee_outputs = {0x01};
    munit_assert_int(bsx::RefusalCodes::FEES, ==, receiveOffer(offer, 0x6e));
    munit_assert(storedOffers(request_id).empty());

    munit_assert_int(0, ==, send(A, ltc_address, 150000, 0x6f));
    const auto stored = storedOffers(request_id);
    munit_assert_size(stored.size(), ==, 1);
    munit_assert(stored[0].m_fee_outputs == offer.fee_outputs);
    offer.fee_outputs.clear();
    munit_assert_int(0, ==, receiveOffer(offer, 0x70));

    bsx::npb::FeeOutput app_paid, provider_paid;
    app_paid.payer = bsx::npb::FEE_PARTY_APP;
    app_paid.lock = A;
    app_paid.coin = bsx::Coins::LTC;
    app_paid.address = ltc_address;
    app_paid.amount = 150000;
    app_paid.desc = "Platform fee";
    provider_paid = app_paid;
    provider_paid.payer = bsx::npb::FEE_PARTY_PROVIDER;
    provider_paid.lock = B;
    provider_paid.coin = bsx::Coins::BTC;
    munit_assert(0 == module.ci(bsx::Coins::BTC)
                          ->encodeSegwitAddress(provider_paid.address, 0,
                                                std::vector<unsigned char>(20, 0x33)));
    provider_paid.amount = 1500;
    munit_assert(0 == bsx::npb::packFeeOutputs(offer.fee_outputs, {app_paid, provider_paid}));
    munit_assert_int(0, ==, receiveOffer(offer, 0x77));
    nlohmann::json ri;
    munit_assert(0 == module.getSwapRequestInfo(ri, request_id));
    int found{0};
    for (const auto &entry : ri["offers"]) {
        if (entry["fees"].size() != 2) {
            continue;
        }
        found++;
        munit_assert(entry["fees_total"] == module.formatAmount(bsx::Coins::LTC, 150000));
        munit_assert_int64(entry["fees_bps"].get<int64_t>(), ==, 15);
        munit_assert(entry["fees"][0]["paid_by"] == "APP");
        munit_assert(entry["fees"][1]["paid_by"] == "PROVIDER");
        munit_assert(entry["fees"][1]["coin"] == "BTC");
        munit_assert_int64(entry["fees"][1]["bps"].get<int64_t>(), ==, 15);
        munit_assert(entry["nominal_fee_bps"] == 15);
        munit_assert(entry["fees_raised"] == false);
    }
    munit_assert_int(found, ==, 1);
    nlohmann::json lifted_j;
    bsx::npb::FeeOutput lifted = app_paid;
    lifted.amount = 150001;
    bsx::FeeTx own;
    own.tx = A;
    own.coin = bsx::Coins::LTC;
    own.fees.resize(1);
    own.fees[0].bps = 15;
    const std::vector<bsx::FeeTx> own_txs{own};
    module.addFeeOutputsJson(lifted_j, {lifted}, bsx::Coins::LTC, bsx::Coins::BTC, 100000000,
                             1000000, &own_txs);
    munit_assert(lifted_j["fees_raised"] == true);

    // A bridged offer twice the request's size: its fees are on what the app pays
    const bsx::RequestId bridged_id(28, 0x74);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveTestRequest(bridged_id, bsx::SwapRequestStates::SENT, now + 3600));
        munit_assert(0 == module.closeDB());
    }
    bsx::npb::BridgedOffer bridged;
    bridged.swap_request_id = bridged_id;
    const std::string offerer = "bcrt1qofferer";
    bridged.offerer_address.assign(offerer.begin(), offerer.end());
    bridged.coin_type_from = bsx::Coins::BTC;
    bridged.coin_type_to = bsx::Coins::LTC;
    bridged.fee_rate_from = 1000;
    bridged.fee_rate_to = 1000;
    bridged.amount_from = 2000000;
    bridged.amount_to = 200000000;
    bridged.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    bridged.lock_time_1 = 12 * 60 * 60;
    bridged.lock_time_2 = 12 * 60 * 60;
    bridged.expire_at = now + 600;
    auto send_bridged = [&](int64_t amount, unsigned char id) {
        bsx::npb::FeeOutput output;
        output.payer = bsx::npb::FEE_PARTY_APP;
        output.lock = B;
        output.coin = bsx::Coins::LTC;
        output.address = ltc_address;
        output.amount = amount;
        munit_assert(0 == bsx::npb::packFeeOutputs(bridged.fee_outputs, {output}));
        bridged.bsx_offer_id.assign(28, id);
        return receiveOffer(bridged, id);
    };
    munit_assert_int(bsx::RefusalCodes::FEES, ==, send_bridged(300000, 0x75));
    munit_assert_int(0, ==, send_bridged(150000, 0x76));
    munit_assert_size(storedOffers(bridged_id).size(), ==, 1);

    // The app follows a Firo request: it pays in lock b, on what it sends
    const int FIRO = bsx::Coins::FIRO, LTC = bsx::Coins::LTC;
    if (!module.ci(FIRO) && 0 != module.addCi(FIRO)) {
        return MUNIT_OK;
    }
    std::vector<unsigned char> firo_script;
    std::string firo_address;
    munit_assert(0 == module.ci(FIRO)->getScriptForPubkeyHash(
                          firo_script, std::vector<unsigned char>(20, 0x22)));
    munit_assert(0 == module.ci(FIRO)->getAddressForScript(firo_address, firo_script));
    bsx::npb::FeeRule firo_rule = rule;
    firo_rule.coin_a = std::min(LTC, FIRO);
    firo_rule.coin_b = std::max(LTC, FIRO);
    firo_rule.fees[0].coin = FIRO;
    firo_rule.fees[0].address = firo_address;
    bsx::npb::ServerSettings firo_settings;
    munit_assert(
        0 == bsx::npb::ServerSettings::packFeeRules(firo_settings.fee_rules, {rule, firo_rule}));
    std::vector<unsigned char> firo_settings_bytes;
    firo_settings.to_bytes(firo_settings_bytes);
    const bsx::RequestId follows_id(28, 0x71);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.storeServerSettings(firo_settings_bytes));
        munit_assert(0 == saveTestRequest(follows_id, bsx::SwapRequestStates::SENT, now + 3600,
                                          1000000, {}, LTC, false, 0, FIRO));
        munit_assert(0 == module.closeDB());
    }
    offer.swap_request_id = follows_id;
    offer.coin_type_from = LTC;
    offer.coin_type_to = FIRO;
    offer.amount_from = 1000000;
    offer.amount_to = 100000000;
    munit_assert_int(bsx::RefusalCodes::FEES, ==, send(A, firo_address, 150000, 0x72, FIRO));
    munit_assert_int(0, ==, send(B, firo_address, 150000, 0x73, FIRO));
    munit_assert_size(storedOffers(follows_id).size(), ==, 1);

    // It follows a Firo request for BTC, and pays out of the lock A spend it receives
    std::string btc_address;
    munit_assert(0 ==
                 module.ci(bsx::Coins::BTC)
                     ->encodeSegwitAddress(btc_address, 0, std::vector<unsigned char>(20, 0x44)));
    bsx::npb::FeeRule spend_rule;
    spend_rule.coin_a = std::min<int>(bsx::Coins::BTC, FIRO);
    spend_rule.coin_b = std::max<int>(bsx::Coins::BTC, FIRO);
    spend_rule.payer = {bsx::npb::FEE_PARTY_APP};
    spend_rule.fees = {fee};
    spend_rule.fees[0].coin = bsx::Coins::BTC;
    spend_rule.fees[0].bps = 50;
    spend_rule.fees[0].address = btc_address;
    spend_rule.fees[0].tx = bsx::npb::FEE_LOCK_A_SPEND;
    bsx::npb::ServerSettings spend_settings;
    spend_settings.version = bsx::npb::SETTINGS_VERSION_FEE_TX;
    munit_assert(0 == bsx::npb::ServerSettings::packFeeRules(spend_settings.fee_rules, {spend_rule},
                                                             spend_settings.version));
    std::vector<unsigned char> spend_settings_bytes;
    spend_settings.to_bytes(spend_settings_bytes);
    const bsx::RequestId spend_id(28, 0x78);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.storeServerSettings(spend_settings_bytes));
        munit_assert(0 == saveTestRequest(spend_id, bsx::SwapRequestStates::SENT, now + 3600,
                                          1000000, {}, bsx::Coins::BTC, false, 0, FIRO));
        munit_assert(0 == module.closeDB());
    }
    offer.swap_request_id = spend_id;
    offer.coin_type_from = bsx::Coins::BTC;
    offer.coin_type_to = FIRO;
    offer.amount_to = 100000000;
    offer.amount_from = 1005025;
    munit_assert_int(0, ==, send(SPEND, btc_address, 5025, 0x79, bsx::Coins::BTC));
    offer.amount_from = 1005024;
    munit_assert_int(0, ==, send(SPEND, btc_address, 5025, 0x7a, bsx::Coins::BTC));
    nlohmann::json spend_ri;
    munit_assert(0 == module.getSwapRequestInfo(spend_ri, spend_id));
    munit_assert(spend_ri["fees_receive_coin"] == "BTC");
    munit_assert(spend_ri["fees_receive_total"] == module.formatAmount(bsx::Coins::BTC, 5000));
    munit_assert(spend_ri["fees_total"] == module.formatAmount(FIRO, 0));
    std::map<std::string, nlohmann::json> spend_offers;
    for (const auto &entry : spend_ri["offers"]) {
        spend_offers[entry["id"].get<std::string>()] = entry;
    }
    auto spendOffer = [&](unsigned char id) {
        std::string hex;
        bsx::encode_hex(hex, std::vector<unsigned char>(28, id));
        munit_assert(spend_offers.count(hex) == 1);
        return spend_offers[hex];
    };
    const nlohmann::json at_floor = spendOffer(0x79);
    munit_assert(at_floor["amount_receive"] == module.formatAmount(bsx::Coins::BTC, 1005025));
    munit_assert(at_floor["amount_receive_after_fees"] ==
                 module.formatAmount(bsx::Coins::BTC, 1000000));
    munit_assert(at_floor["fees_total"] == module.formatAmount(FIRO, 0));
    munit_assert(at_floor["fees_receive_total"] == module.formatAmount(bsx::Coins::BTC, 5025));
    munit_assert_int64(at_floor["fees_bps"].get<int64_t>(), ==, 50);
    munit_assert(at_floor["nominal_fee_bps"] == 50);
    munit_assert(at_floor["fees_raised"] == false);
    munit_assert(at_floor["below_minimum"] == false);
    const nlohmann::json short_one = spendOffer(0x7a);
    munit_assert(short_one["below_minimum"] == true);
    munit_assert(short_one["shortfall"] == module.formatAmount(bsx::Coins::BTC, 1));

    // It leads a BTC request for LTC, and pays out of its own lock B spend
    bsx::npb::FeeRule spend_b_rule = spend_rule;
    spend_b_rule.coin_a = std::min<int>(bsx::Coins::BTC, LTC);
    spend_b_rule.coin_b = std::max<int>(bsx::Coins::BTC, LTC);
    spend_b_rule.fees[0].coin = LTC;
    spend_b_rule.fees[0].address = ltc_address;
    spend_b_rule.fees[0].tx = bsx::npb::FEE_LOCK_B_SPEND;
    bsx::npb::ServerSettings spend_b_settings;
    spend_b_settings.version = bsx::npb::SETTINGS_VERSION_FEE_TX;
    munit_assert(0 == bsx::npb::ServerSettings::packFeeRules(
                          spend_b_settings.fee_rules, {spend_b_rule}, spend_b_settings.version));
    std::vector<unsigned char> spend_b_settings_bytes;
    spend_b_settings.to_bytes(spend_b_settings_bytes);
    const bsx::RequestId spend_b_id(28, 0x7b);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.storeServerSettings(spend_b_settings_bytes));
        munit_assert(0 == saveTestRequest(spend_b_id, bsx::SwapRequestStates::SENT, now + 3600,
                                          99000000, {}, LTC, false, 0, bsx::Coins::BTC));
        munit_assert(0 == module.closeDB());
    }
    offer.swap_request_id = spend_b_id;
    offer.coin_type_from = bsx::Coins::BTC;
    offer.coin_type_to = LTC;
    offer.amount_from = 1000000;
    offer.amount_to = 100000000;
    munit_assert_int(bsx::RefusalCodes::FEES, ==, send(SPEND_B, ltc_address, 500001, 0x7c, LTC));
    munit_assert_int(bsx::RefusalCodes::FEES, ==, send(SPEND, ltc_address, 500000, 0x7d, LTC));
    munit_assert_int(0, ==, send(SPEND_B, ltc_address, 500000, 0x7e, LTC));
    munit_assert_size(storedOffers(spend_b_id).size(), ==, 1);
    nlohmann::json spend_b_ri;
    munit_assert(0 == module.getSwapRequestInfo(spend_b_ri, spend_b_id));
    munit_assert_size(spend_b_ri["offers"].size(), ==, 1);
    const nlohmann::json &leads = spend_b_ri["offers"][0];
    munit_assert(leads["fees_receive_total"] == module.formatAmount(LTC, 500000));
    munit_assert(leads["amount_receive_after_fees"] == module.formatAmount(LTC, 99500000));
    munit_assert(leads["below_minimum"] == false);
    return MUNIT_OK;
}

MunitResult test_offer_limits(const MunitParameter params[], void *data)
{
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }
    const int64_t now = module.getTime();
    const int hour = 60 * 60;
    const auto request = [&](unsigned char marker, int min_reputation, int min_lock_time) {
        const bsx::RequestId request_id(28, marker);
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveTestRequest(request_id, bsx::SwapRequestStates::SENT, now + 3600));
        const std::string sql =
            "UPDATE swaprequests SET min_reputation = " + std::to_string(min_reputation) +
            ", min_lock_time = " + std::to_string(min_lock_time) + " WHERE swap_request_id = x'" +
            bsx::hex_str(request_id) + "';";
        munit_assert(SQLITE_OK == sqlite3_exec(module.m_db, sql.c_str(), 0, 0, 0));
        munit_assert(0 == module.closeDB());
        return request_id;
    };
    unsigned char next_id = 0x01;
    const auto sendBridged = [&](const bsx::RequestId &request_id, int reputation, int lock_time) {
        bsx::npb::BridgedOffer offer;
        offer.swap_request_id = request_id;
        offer.bsx_offer_id.assign(28, next_id);
        const std::string address = "bcrt1qofferer";
        offer.offerer_address.assign(address.begin(), address.end());
        offer.offerer_reliability = reputation;
        offer.coin_type_from = bsx::Coins::BTC;
        offer.coin_type_to = bsx::Coins::LTC;
        offer.fee_rate_from = 1000;
        offer.fee_rate_to = 1000;
        offer.amount_from = 2000000;
        offer.amount_to = 200000000;
        offer.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
        offer.lock_time_1 = lock_time;
        offer.lock_time_2 = lock_time;
        offer.expire_at = now + 600;
        return receiveOffer(offer, next_id++);
    };
    const auto sendPrivate = [&](const bsx::RequestId &request_id, int reputation, int lock_time,
                                 bool from_provider) {
        bsx::npb::PrivateOffer offer;
        offer.swap_request_id = request_id;
        offer.coin_type_from = bsx::Coins::LTC;
        offer.coin_type_to = bsx::Coins::BTC;
        offer.fee_rate_from = 1000;
        offer.fee_rate_to = 1000;
        offer.amount_from = 100000000;
        offer.amount_to = 1000000;
        offer.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
        offer.lock_time_1 = lock_time;
        offer.lock_time_2 = 48 * hour;
        offer.expire_at = now + 600;
        offer.provider_reliability = reputation;
        if (from_provider) {
            signProviderOffer(offer, std::vector<unsigned char>(32, 0x41), "Alpha");
        }
        return receiveOffer(offer, next_id++);
    };

    const auto usual = request(0xc1, bsx::DEFAULT_MIN_REPUTATION, 0);
    munit_assert_int(bsx::RefusalCodes::REPUTATION, ==, sendBridged(usual, 45, 24 * hour));
    munit_assert_int(0, ==, sendBridged(usual, 50, 24 * hour));
    munit_assert_int(bsx::RefusalCodes::REPUTATION, ==, sendPrivate(usual, 45, 48 * hour, true));
    munit_assert_int(0, ==, sendPrivate(usual, 50, 48 * hour, true));
    // The server's own offer has none
    munit_assert_int(0, ==, sendPrivate(usual, 0, 48 * hour, false));
    munit_assert_size(storedOffers(usual).size(), ==, 3);

    const auto lenient = request(0xc2, 40, 0);
    munit_assert_int(bsx::RefusalCodes::REPUTATION, ==, sendBridged(lenient, 35, 24 * hour));
    munit_assert_int(0, ==, sendBridged(lenient, 40, 24 * hour));

    const auto patient = request(0xc3, 0, 24 * hour);
    munit_assert_int(bsx::RefusalCodes::LOCK_TERMS, ==, sendBridged(patient, 50, 24 * hour - 1));
    munit_assert_int(0, ==, sendBridged(patient, 0, 24 * hour));
    munit_assert_int(bsx::RefusalCodes::LOCK_TERMS, ==, sendPrivate(patient, 0, 12 * hour, false));
    munit_assert_int(0, ==, sendPrivate(patient, 0, 48 * hour, false));
    munit_assert_size(storedOffers(patient).size(), ==, 2);

    // Rebuilt by a recovery, the offer the user accepted is taken whatever its score and lock
    const auto save = [&](const bsx::RequestId &request_id, bool recovering) {
        bsx::OfferData offer = storedOffers(usual).at(0);
        offer.m_protocol_version = MBSX_PROTOCOL_VERSION;
        offer.m_request_id = request_id;
        offer.m_offer_id.assign(28, next_id++);
        offer.m_offerer_reliability = 0;
        offer.m_lock_time_1 = offer.m_lock_time_2 = 12 * hour;
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        const int rv = module.checkAndSaveOffer(offer, now, recovering);
        munit_assert(0 == module.closeDB());
        return rv;
    };
    munit_assert_int(storedOffers(usual).at(0).m_kind, ==, bsx::OfferKinds::BRIDGED);
    munit_assert_int(bsx::RefusalCodes::REPUTATION, ==, save(usual, false));
    munit_assert_int(0, ==, save(usual, true));
    munit_assert_int(bsx::RefusalCodes::LOCK_TERMS, ==, save(patient, false));
    munit_assert_int(0, ==, save(patient, true));

    nlohmann::json ri;
    munit_assert(0 == module.getSwapRequestInfo(ri, patient));
    munit_assert(ri["min_reputation"] == 0);
    munit_assert(ri["min_lock_time"] == 24 * hour);

    munit_assert(module.validOfferLimits(0, 0));
    munit_assert(module.validOfferLimits(100, 96 * hour));
    munit_assert(!module.validOfferLimits(-1, 0));
    munit_assert(!module.validOfferLimits(101, 0));
    munit_assert(!module.validOfferLimits(50, -1));
    munit_assert(!module.validOfferLimits(50, 96 * hour + 1));
    return MUNIT_OK;
}

MunitResult test_bridged_lock_times(const MunitParameter params[], void *data)
{
    module.m_settings.m_debug = false;
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }
    const int64_t now = module.getTime();
    const bsx::RequestId request_id(28, 0x5b);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveTestRequest(request_id, bsx::SwapRequestStates::SENT, now + 3600));
        munit_assert(0 == module.closeDB());
    }

    // At the request's rate, so only the lock times decide
    bsx::npb::BridgedOffer offer;
    offer.swap_request_id = request_id;
    const std::string address = "bcrt1qofferer";
    offer.offerer_address.assign(address.begin(), address.end());
    offer.coin_type_from = bsx::Coins::BTC;
    offer.coin_type_to = bsx::Coins::LTC;
    offer.fee_rate_from = 1000;
    offer.fee_rate_to = 1000;
    offer.amount_from = 2000000;
    offer.amount_to = 200000000;
    offer.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    offer.expire_at = now + 600;
    auto send = [&](int lock_time_1, int lock_time_2, unsigned char id) {
        offer.bsx_offer_id.assign(28, id);
        offer.lock_time_1 = lock_time_1;
        offer.lock_time_2 = lock_time_2;
        return receiveOffer(offer, id);
    };
    const int hour = 60 * 60;
    munit_assert_int(bsx::RefusalCodes::LOCK_TERMS, ==, send(4 * hour - 1, 4 * hour - 1, 0x60));
    munit_assert_int(bsx::RefusalCodes::LOCK_TERMS, ==, send(96 * hour + 1, 96 * hour + 1, 0x61));
    munit_assert_int(bsx::RefusalCodes::LOCK_TERMS, ==, send(24 * hour, 12 * hour, 0x62));
    munit_assert(storedOffers(request_id).empty());
    munit_assert_int(0, ==, send(4 * hour, 4 * hour, 0x63));
    munit_assert_int(0, ==, send(12 * hour, 12 * hour, 0x64));
    munit_assert_int(0, ==, send(96 * hour, 96 * hour, 0x65));
    munit_assert_size(storedOffers(request_id).size(), ==, 3);

    nlohmann::json ri;
    munit_assert(0 == module.getSwapRequestInfo(ri, request_id));
    std::map<int64_t, bool> short_by_lock;
    for (const auto &entry : ri["offers"]) {
        short_by_lock[entry["lock_time"].get<int64_t>()] = entry["short_lock"].get<bool>();
    }
    munit_assert_size(short_by_lock.size(), ==, 3);
    munit_assert(short_by_lock[4 * hour]);
    munit_assert(!short_by_lock[12 * hour]);
    munit_assert(!short_by_lock[96 * hour]);

    offer.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_BLOCKS;
    munit_assert_int(bsx::RefusalCodes::LOCK_TERMS, ==, send(12 * hour, 12 * hour, 0x66));
    module.m_settings.m_debug = true;
    munit_assert_int(0, ==, send(12, 12, 0x67));
    module.m_settings.m_debug = false;
    munit_assert_size(storedOffers(request_id).size(), ==, 4);
    ri = nlohmann::json();
    munit_assert(0 == module.getSwapRequestInfo(ri, request_id));
    for (const auto &entry : ri["offers"]) {
        munit_assert(entry.contains("short_lock") == (entry["lock_time"].get<int64_t>() != 12));
    }
    return MUNIT_OK;
}

MunitResult test_bridged_offer_network(const MunitParameter params[], void *data)
{
    module.m_settings.m_debug = false;
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }
    const int64_t now = module.getTime();
    const bsx::RequestId request_id(28, 0x5c);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveTestRequest(request_id, bsx::SwapRequestStates::SENT, now + 3600));
        munit_assert(0 == module.closeDB());
    }

    bsx::npb::BridgedOffer offer;
    offer.swap_request_id = request_id;
    const std::string address = "bcrt1qofferer";
    offer.offerer_address.assign(address.begin(), address.end());
    offer.coin_type_from = bsx::Coins::BTC;
    offer.coin_type_to = bsx::Coins::LTC;
    offer.fee_rate_from = 1000;
    offer.fee_rate_to = 1000;
    offer.amount_from = 2000000;
    offer.amount_to = 200000000;
    offer.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    offer.lock_time_1 = 12 * 60 * 60;
    offer.lock_time_2 = 12 * 60 * 60;
    offer.expire_at = now + 600;
    std::map<std::string, int> net_by_id;
    for (const auto &[message_net, id] :
         std::vector<std::pair<int, unsigned char>>{{3, 0x70}, {0, 0x71}, {9, 0x72}}) {
        offer.bsx_offer_id.assign(28, id);
        offer.message_net = message_net;
        munit_assert_int(0, ==, receiveOffer(offer, id));
        net_by_id[bsx::hex_str(std::vector<unsigned char>(28, id))] = message_net;
    }

    nlohmann::json ri;
    munit_assert(0 == module.getSwapRequestInfo(ri, request_id));
    munit_assert_size(ri["offers"].size(), ==, 3);
    for (const auto &entry : ri["offers"]) {
        const int sent = net_by_id.at(entry["id"].get<std::string>());
        munit_assert(entry.contains("network") == (sent == 3));
        if (sent == 3) {
            munit_assert(entry["network"].get<std::string>() == "nostr");
        }
    }
    return MUNIT_OK;
}

MunitResult test_offer_fee_rate_bounds(const MunitParameter params[], void *data)
{
    module.m_settings.m_debug = false;
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }
    const int64_t now = module.getTime();
    const bsx::RequestId request_id(28, 0x7a);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveTestRequest(request_id, bsx::SwapRequestStates::SENT, now + 3600));
        munit_assert(0 == module.closeDB());
    }
    auto btc = module.ci(bsx::Coins::BTC);
    btc->setServerLowFeeRate(1, 10000, now);

    bsx::npb::BridgedOffer offer;
    offer.swap_request_id = request_id;
    const std::string address = "bcrt1qofferer";
    offer.offerer_address.assign(address.begin(), address.end());
    offer.coin_type_from = bsx::Coins::BTC;
    offer.coin_type_to = bsx::Coins::LTC;
    offer.amount_from = 2000000;
    offer.amount_to = 200000000;
    offer.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    offer.lock_time_1 = 12 * 60 * 60;
    offer.lock_time_2 = 12 * 60 * 60;
    offer.fee_rate_to = 10000;
    offer.expire_at = now + 600;
    auto send = [&](int64_t fee_rate_from, unsigned char id) {
        offer.bsx_offer_id.assign(28, id);
        offer.fee_rate_from = fee_rate_from;
        return receiveOffer(offer, id);
    };
    munit_assert_int(bsx::RefusalCodes::FEE_RATE, ==, send(7999, 0x7b));
    munit_assert(storedOffers(request_id).empty());
    munit_assert_int(0, ==, send(8000, 0x7c));
    munit_assert_size(storedOffers(request_id).size(), ==, 1);
    btc->m_server_low_fee_rates.clear();
    btc->m_est_low_fee_rate = -1;

    btc->setServerFeeRate(1, 195, now);
    munit_assert_int(bsx::RefusalCodes::FEE_RATE, ==, send(10001, 0x7d));
    munit_assert_size(storedOffers(request_id).size(), ==, 1);
    munit_assert_int(0, ==, send(3000, 0x7e));
    munit_assert_int(bsx::RefusalCodes::FEE_RATE, ==, send(99, 0x7f));
    munit_assert_size(storedOffers(request_id).size(), ==, 2);
    btc->m_server_fee_rates.clear();
    btc->m_est_fee_rate = -1;

    auto ltc = module.ci(bsx::Coins::LTC);
    ltc->setServerFeeRate(1, 1000, now);
    offer.fee_rate_to = 10001;
    munit_assert_int(bsx::RefusalCodes::FEE_RATE, ==, send(3000, 0x80));
    offer.fee_rate_to = 10000;
    munit_assert_int(0, ==, send(3000, 0x81));
    ltc->m_server_fee_rates.clear();
    ltc->m_est_fee_rate = -1;
    return MUNIT_OK;
}

MunitResult test_offer_arrival(const MunitParameter params[], void *data)
{
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }
    const int64_t now = module.getTime();
    const bsx::RequestId r_private(28, 0x51), r_bridged(28, 0x52), r_dust(28, 0x53),
        r_spend_all(28, 0x54);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        for (const auto &request_id : {r_private, r_bridged}) {
            munit_assert(0 ==
                         saveTestRequest(request_id, bsx::SwapRequestStates::SENT, now + 3600));
        }
        munit_assert(0 == saveTestRequest(r_dust, bsx::SwapRequestStates::SENT, now + 3600, 1));
        munit_assert(0 == saveTestRequest(r_spend_all, bsx::SwapRequestStates::SENT, now + 3600,
                                          1000000, {}, bsx::Coins::BTC, true, 20000));
        munit_assert(0 == module.closeDB());
    }

    bsx::npb::PrivateOffer private_offer;
    private_offer.swap_request_id = r_private;
    private_offer.coin_type_from = bsx::Coins::LTC;
    private_offer.coin_type_to = bsx::Coins::BTC;
    private_offer.fee_rate_from = 1000;
    private_offer.fee_rate_to = 1000;
    private_offer.expire_at = now + 600;

    auto sendPrivate = [&](int64_t amount_from, int64_t amount_to, unsigned char id) {
        private_offer.amount_from = amount_from;
        private_offer.amount_to = amount_to;
        return receiveOffer(private_offer, id);
    };
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==, sendPrivate(100000000, 799999, 0x61));
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==, sendPrivate(100000001, 1000000, 0x62));
    munit_assert(storedOffers(r_private).empty());
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert_int(requestState(r_private), ==, bsx::SwapRequestStates::SENT);
        munit_assert(0 == module.closeDB());
    }
    private_offer.amount_from = 50000000;
    private_offer.amount_to = 1000000;
    munit_assert_int(bsx::RefusalCodes::PROTOCOL_VERSION, ==,
                     receiveOffer(private_offer, 0x6f, MBSX_PROTOCOL_VERSION - 1));
    munit_assert(storedOffers(r_private).empty());
    munit_assert_int(0, ==, sendPrivate(50000000, 1000000, 0x63));

    std::vector<bsx::OfferData> offers = storedOffers(r_private);
    munit_assert_size(offers.size(), ==, 1);
    munit_assert_int(offers[0].m_kind, ==, bsx::OfferKinds::PRIVATE);
    munit_assert_int64(offers[0].m_amount_from, ==, 50000000);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert_int(requestState(r_private), ==, bsx::SwapRequestStates::OFFER_RECEIVED);
        std::vector<bsx::Event> events;
        std::vector<bsx::FilterData> filters = {
            bsx::FilterData("swap_id", std::vector<unsigned char>(28, 0x63))};
        munit_assert(0 == module.getEvents(events, filters));
        munit_assert_size(events.size(), ==, 1);
        munit_assert_int(events[0].m_event_type, ==, bsx::EventLogTypes::PRIVATE_OFFER_RECEIVED);
        munit_assert(0 == module.closeDB());
    }

    private_offer.coin_type_from = bsx::Coins::BTC;
    private_offer.coin_type_to = bsx::Coins::LTC;
    munit_assert_int(bsx::RefusalCodes::COINS, ==, sendPrivate(1000000, 100000000, 0x64));
    private_offer.coin_type_from = bsx::Coins::LTC;
    private_offer.coin_type_to = bsx::Coins::BTC;

    private_offer.swap_request_id = r_dust;
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==, sendPrivate(100000000, 999, 0x65));
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==,
                     sendPrivate(100000000, 2100000000000001LL, 0x66));
    munit_assert_int(0, ==, sendPrivate(100000000, 1000, 0x67));

    private_offer.swap_request_id = r_spend_all;
    private_offer.fee_rate_from = 20000;
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==, sendPrivate(99999999, 2000000, 0x68));
    private_offer.fee_rate_from = 30000;
    munit_assert_int(bsx::RefusalCodes::FEE_RATE, ==, sendPrivate(100000000, 1000000, 0x6a));
    munit_assert(storedOffers(r_spend_all).empty());
    private_offer.fee_rate_from = 20000;
    munit_assert_int(0, ==, sendPrivate(100000000, 1000000, 0x69));
    munit_assert_size(storedOffers(r_spend_all).size(), ==, 1);

    bsx::npb::BridgedOffer bridged_offer;
    bridged_offer.swap_request_id = r_bridged;
    bridged_offer.bsx_offer_id.assign(28, 0x71);
    const std::string address = "bcrt1qofferer";
    bridged_offer.offerer_address.assign(address.begin(), address.end());
    bridged_offer.coin_type_from = bsx::Coins::BTC;
    bridged_offer.coin_type_to = bsx::Coins::LTC;
    bridged_offer.fee_rate_from = 1000;
    bridged_offer.fee_rate_to = 1000;
    bridged_offer.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    bridged_offer.lock_time_1 = 48 * 60 * 60;
    bridged_offer.lock_time_2 = 48 * 60 * 60;
    bridged_offer.expire_at = now + 600;

    auto sendBridged = [&](int64_t amount_from, int64_t amount_to, unsigned char id) {
        bridged_offer.amount_from = amount_from;
        bridged_offer.amount_to = amount_to;
        return receiveOffer(bridged_offer, id);
    };
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==, sendBridged(1599999, 200000000, 0x81));
    // Twice the request's rate: past the better band, so bait.
    munit_assert_int(bsx::RefusalCodes::RATE, ==, sendBridged(2000000, 100000000, 0x82));
    munit_assert(storedOffers(r_bridged).empty());
    munit_assert_int(0, ==, sendBridged(2000000, 200000000, 0x83));
    munit_assert_int(0, ==, sendBridged(1500000, 100000000, 0x84));

    offers = storedOffers(r_bridged);
    munit_assert_size(offers.size(), ==, 2);
    for (const auto &offer : offers) {
        munit_assert_int(offer.m_kind, ==, bsx::OfferKinds::BRIDGED);
    }
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert_int(requestState(r_bridged), ==, bsx::SwapRequestStates::OFFER_RECEIVED);
        munit_assert(0 == module.closeDB());
    }

    const int64_t better_bps = module.m_settings.m_bridged_rate_better_bps;
    module.m_settings.m_bridged_rate_better_bps = 10000;
    bridged_offer.swap_request_id = r_dust;
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==, sendBridged(999, 100000000, 0x85));
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==, sendBridged(2100000000000000LL, 1, 0x86));
    munit_assert_int(0, ==, sendBridged(1000, 100000000, 0x87));
    module.m_settings.m_bridged_rate_better_bps = better_bps;

    bridged_offer.swap_request_id = r_spend_all;
    bridged_offer.fee_rate_to = 30000;
    munit_assert_int(0, ==, sendBridged(2000000, 200000000, 0x89));

    return MUNIT_OK;
}

static void addTestWallets(const std::vector<int> &coins = {bsx::Coins::LTC, bsx::Coins::BTC})
{
    std::vector<unsigned char> seed(32);
    for (size_t i = 0; i < seed.size(); i++) {
        seed[i] = i;
    }
    bsx::ExtKey master(module), account(module);
    munit_assert(0 == master.setSeed(seed.data(), seed.size()));
    munit_assert(0 == master.derivePath(account, "44h/1h/0h"));
    for (int coin : coins) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
        munit_assert(0 == module.addWallet(coin, bsx::WalletTypes::DEBUG_WALLET));
        auto w = std::static_pointer_cast<bsx::DebugWallet>(module.wallet(coin));
        munit_assert(0 == w->setAccountKey(account));
    }
}

// No module thread runs, so nothing contends for the private m_mtx_accept
static int recordAccept(nlohmann::json &ai, bsx::OfferData &offer,
                        const std::vector<unsigned char> &offer_id) NO_THREAD_SAFETY_ANALYSIS;

static int recordAccept(nlohmann::json &ai, bsx::OfferData &offer,
                        const std::vector<unsigned char> &offer_id)
{
    return module.recordAccept(ai, offer, offer_id);
}

static void logSentAccept(const std::vector<unsigned char> &offer_id,
                          int msg_type) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    module.logSentMessage(offer_id, msg_type, testSmsgId(offer_id, msg_type));
    munit_assert(0 == module.closeDB());
}

static void receiveAck(const std::vector<unsigned char> &message_id, int code)
{
    bsx::npb::Ack ack;
    ack.message_id = message_id;
    ack.code = code;
    std::vector<unsigned char> data{bsx::npb::GLUE_ACK};
    munit_assert(0 == ack.to_bytes(data, true));
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.processAck({}, data));
}

static std::vector<unsigned char> pathPubkey(int coin, const bsx::OfferData &offer, int key_no)
{
    std::vector<unsigned char> pubkey;
    munit_assert(0 ==
                 module.getSwapPathKey(nullptr, pubkey, coin,
                                       bsx::BSXModule::swapKeyPath(offer.m_accepted_at,
                                                                   offer.m_day_key_count, key_no)));
    return pubkey;
}

MunitResult test_offer_accept(const MunitParameter params[], void *data)
{
    addTestWallets();
    auto ci_ltc = module.ci(bsx::Coins::LTC), ci_btc = module.ci(bsx::Coins::BTC);
    const int64_t now = module.getTime();
    const bsx::RequestId r_private(28, 0x91), r_bridged(28, 0x92);

    std::map<bsx::RequestId, std::vector<unsigned char>> lease_utxos;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        for (const auto &request_id : {r_private, r_bridged}) {
            std::vector<bsx::SwapInput> inputs;
            for (int i = 0; i < 2; i++) {
                bsx::SwapInput si;
                si.m_outpoint = ci_ltc->getOutpoint();
                memset(si.m_outpoint->txid_data(), request_id[0] + i, 32);
                si.m_outpoint->setVout(i);
                si.m_output = ci_ltc->getOutput();
                si.m_output->setValue(60000000);
                si.m_outpoint->to_bytes(lease_utxos[request_id], true);
                inputs.push_back(si);
            }
            munit_assert(0 == saveTestRequest(request_id, bsx::SwapRequestStates::SENT, now + 3600,
                                              1000000, inputs));
        }
        munit_assert(0 == module.closeDB());
    }

    bsx::npb::PrivateOffer private_offer;
    private_offer.swap_request_id = r_private;
    private_offer.coin_type_from = bsx::Coins::LTC;
    private_offer.coin_type_to = bsx::Coins::BTC;
    private_offer.fee_rate_from = 1000;
    private_offer.fee_rate_to = 1000;
    private_offer.amount_from = 100000000;
    private_offer.amount_to = 1000000;
    private_offer.expire_at = now + 600;
    const std::vector<unsigned char> private_id(28, 0x93), bridged_id(28, 0x94);
    munit_assert_int(0, ==, receiveOffer(private_offer, private_id[0]));

    bsx::npb::BridgedOffer bridged_offer;
    bridged_offer.swap_request_id = r_bridged;
    bridged_offer.bsx_offer_id.assign(28, 0x95);
    const std::string address = "bcrt1qofferer";
    bridged_offer.offerer_address.assign(address.begin(), address.end());
    bridged_offer.coin_type_from = bsx::Coins::BTC;
    bridged_offer.coin_type_to = bsx::Coins::LTC;
    bridged_offer.fee_rate_from = 1000;
    bridged_offer.fee_rate_to = 1000;
    bridged_offer.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    bridged_offer.lock_time_1 = 48 * 60 * 60;
    bridged_offer.lock_time_2 = 48 * 60 * 60;
    bridged_offer.amount_from = 2000000;
    bridged_offer.amount_to = 200000000;
    bridged_offer.expire_at = now + 600;
    munit_assert_int(0, ==, receiveOffer(bridged_offer, bridged_id[0]));

    const char *proof_l = "proof kbsl owned for swap", *proof_f = "proof kbsf owned for swap";
    auto proves = [](std::shared_ptr<bsx::CoinInterface> ci, const char *msg,
                     const bsx::OfferData &offer, const std::vector<unsigned char> &context) {
        std::vector<unsigned char> pubkey;
        return 0 == ci->verifyKeyProof(pubkey, offer.m_kbs_dleag, msg, context) &&
               pubkey == offer.m_pubkey_b;
    };

    nlohmann::json ai;
    bsx::OfferData accepted;
    munit_assert_int(0, ==, recordAccept(ai, accepted, private_id));
    bsx::OfferData stored = storedOffers(r_private)[0];
    munit_assert(stored.m_chosen);
    munit_assert_int(stored.m_day_key_count, ==, 1);
    munit_assert(stored.m_pubkey_a == pathPubkey(bsx::Coins::LTC, stored, bsx::KeyTypes::KAL));
    munit_assert(stored.m_pubkey_b == pathPubkey(bsx::Coins::BTC, stored, bsx::KeyTypes::KBSL));
    munit_assert(proves(ci_btc, proof_l, stored, private_id));
    munit_assert(!proves(ci_btc, proof_f, stored, private_id));
    munit_assert(stored.m_accept_utxos == lease_utxos[r_private]);
    munit_assert_size(stored.m_change_script.size(), ==, 20);
    munit_assert(stored.m_coin_to_dest == TEST_DEST_PKH);
    munit_assert(stored.m_kbv.empty());
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert_int(requestState(r_private), ==, bsx::SwapRequestStates::ACCEPT_SENT);
        munit_assert(0 == module.closeDB());
    }

    ai.clear();
    munit_assert_int(1, ==, recordAccept(ai, accepted, private_id));
    munit_assert(ai["error"] == "An offer for this request has already been accepted");

    ai.clear();
    munit_assert_int(0, ==, recordAccept(ai, accepted, bridged_id));
    stored = storedOffers(r_bridged)[0];
    munit_assert_int(stored.m_day_key_count, ==, 2);
    munit_assert(stored.m_pubkey_a == pathPubkey(bsx::Coins::BTC, stored, bsx::KeyTypes::KAF));
    munit_assert(stored.m_pubkey_b == pathPubkey(bsx::Coins::LTC, stored, bsx::KeyTypes::KBSF));
    munit_assert(proves(ci_ltc, proof_f, stored, bridged_offer.bsx_offer_id));
    munit_assert(!proves(ci_ltc, proof_l, stored, bridged_offer.bsx_offer_id));
    munit_assert(!proves(ci_ltc, proof_f, stored, bridged_id));
    munit_assert(stored.m_accept_utxos == lease_utxos[r_bridged]);

    std::vector<std::vector<unsigned char>> resend;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.getOfferIdsForAcceptResend(resend, now, now, 3));
        munit_assert(0 == module.closeDB());
    }
    munit_assert_size(resend.size(), ==, 2);

    logSentAccept(private_id, bsx::npb::GLUE_PRIVATE_ACCEPT);
    logSentAccept(bridged_id, bsx::npb::GLUE_BRIDGE_ACCEPT);
    receiveAck(testSmsgId(private_id, bsx::npb::GLUE_PRIVATE_ACCEPT), bsx::AckCodes::RECEIVED);
    receiveAck(testSmsgId(bridged_id, bsx::npb::GLUE_BRIDGE_ACCEPT), bsx::AckCodes::REJECTED);
    resend.clear();
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.getOfferIdsForAcceptResend(resend, now, now, 3));
        munit_assert_int(requestState(r_private), ==, bsx::SwapRequestStates::ACCEPT_SENT);
        munit_assert_int(requestState(r_bridged), ==, bsx::SwapRequestStates::OFFER_RECEIVED);
        munit_assert(0 == module.closeDB());
    }
    munit_assert(resend.empty());
    munit_assert(!storedOffers(r_bridged)[0].m_chosen);

    const std::vector<unsigned char> first_pubkey_a = stored.m_pubkey_a;
    ai.clear();
    munit_assert_int(0, ==, recordAccept(ai, accepted, bridged_id));
    stored = storedOffers(r_bridged)[0];
    munit_assert(stored.m_chosen);
    munit_assert_int(stored.m_day_key_count, ==, 3);
    munit_assert(stored.m_pubkey_a != first_pubkey_a);

    bsx::WalletLock lease;
    lease.m_coin = bsx::Coins::LTC;
    lease.m_txid.assign(32, 0x92);
    lease.m_handle.assign(4, 0x42);
    lease.m_request_id = r_bridged;
    lease.m_value = 60000000;
    lease.m_locked_at = now;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.saveWalletLock(lease));
        munit_assert(0 == module.closeDB());
    }
    bool has_work{false};
    munit_assert(0 == module.hasActiveSwaps(has_work));
    munit_assert(has_work);

    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        bsx::SwapInfo swap;
        swap.m_swap_id.assign(28, 0x93);
        swap.m_request_id = r_private;
        int64_t record_id;
        munit_assert(0 == module.saveSwapInfo(record_id, swap));
        munit_assert(0 == module.closeDB());
    }
    // Refused once its swap exists, the accept stands
    receiveAck(testSmsgId(private_id, bsx::npb::GLUE_PRIVATE_ACCEPT), bsx::AckCodes::REJECTED);
    munit_assert(storedOffers(r_private)[0].m_chosen);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert_int(requestState(r_private), ==, bsx::SwapRequestStates::ACCEPT_SENT);
        munit_assert(0 == module.closeDB());
    }
    return MUNIT_OK;
}

MunitResult test_reverse_bridged_offer(const MunitParameter params[], void *data)
{
    const int FIRO = bsx::Coins::FIRO;
    if (!module.ci(FIRO) && 0 != module.addCi(FIRO)) {
        return MUNIT_OK;
    }
    addTestWallets({bsx::Coins::LTC, FIRO});
    auto ci_ltc = module.ci(bsx::Coins::LTC), ci_firo = module.ci(FIRO);
    const int64_t now = module.getTime();
    const bsx::RequestId r_floor(28, 0x34), r_accept(28, 0x35);

    std::vector<unsigned char> lease_utxos;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveTestRequest(r_floor, bsx::SwapRequestStates::SENT, now + 3600,
                                          1000000, {}, FIRO));
        std::vector<bsx::SwapInput> inputs;
        for (int i = 0; i < 2; i++) {
            bsx::SwapInput si;
            si.m_outpoint = ci_ltc->getOutpoint();
            memset(si.m_outpoint->txid_data(), r_accept[0] + i, 32);
            si.m_outpoint->setVout(i);
            si.m_output = ci_ltc->getOutput();
            si.m_output->setValue(60000000);
            si.m_outpoint->to_bytes(lease_utxos, true);
            inputs.push_back(si);
        }
        munit_assert(0 == saveTestRequest(r_accept, bsx::SwapRequestStates::SENT, now + 3600,
                                          1000000, inputs, FIRO));
        munit_assert(0 == module.closeDB());
    }

    // Firo cannot hold lock tx a, so the offer comes in the request's orientation
    bsx::npb::BridgedOffer offer;
    offer.swap_request_id = r_floor;
    offer.bsx_offer_id.assign(28, 0x36);
    const std::string address = "TFwoJvKBJf85frvognx5iZy3nBSnQZrSQF";
    offer.offerer_address.assign(address.begin(), address.end());
    offer.coin_type_from = bsx::Coins::LTC;
    offer.coin_type_to = FIRO;
    offer.fee_rate_from = 1000;
    offer.fee_rate_to = 1000;
    offer.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    offer.lock_time_1 = 48 * 60 * 60;
    offer.lock_time_2 = 48 * 60 * 60;
    offer.expire_at = now + 600;
    auto send = [&](int64_t amount_from, int64_t amount_to, unsigned char id) {
        offer.amount_from = amount_from;
        offer.amount_to = amount_to;
        return receiveOffer(offer, id);
    };
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==, send(200000000, 1599999, 0x37));
    munit_assert_int(bsx::RefusalCodes::RATE, ==, send(100000000, 2000000, 0x38));
    munit_assert(storedOffers(r_floor).empty());
    munit_assert_int(0, ==, send(200000000, 2000000, 0x39));
    munit_assert_int(0, ==, send(100000000, 1500000, 0x3a));
    munit_assert_size(storedOffers(r_floor).size(), ==, 2);

    const bsx::RequestId r_spend_all(28, 0x3c);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveTestRequest(r_spend_all, bsx::SwapRequestStates::SENT, now + 3600,
                                          1000000, {}, FIRO, true, 20000));
        munit_assert(0 == module.closeDB());
    }
    offer.swap_request_id = r_spend_all;
    munit_assert_int(0, ==, send(200000000, 2000000, 0x3d));
    munit_assert_size(storedOffers(r_spend_all).size(), ==, 1);

    offer.swap_request_id = r_accept;
    const std::vector<unsigned char> accept_id(28, 0x3b);
    munit_assert_int(0, ==, send(200000000, 2000000, accept_id[0]));

    nlohmann::json ai;
    bsx::OfferData accepted;
    munit_assert_int(0, ==, recordAccept(ai, accepted, accept_id));
    bsx::OfferData stored = storedOffers(r_accept)[0];
    munit_assert(stored.m_chosen);
    munit_assert(stored.m_pubkey_a == pathPubkey(bsx::Coins::LTC, stored, bsx::KeyTypes::KAL));
    munit_assert(stored.m_pubkey_b == pathPubkey(FIRO, stored, bsx::KeyTypes::KBSL));
    munit_assert(stored.m_kbs_dleag.empty());
    munit_assert(stored.m_accept_utxos == lease_utxos);

    return MUNIT_OK;
}

MunitResult test_reverse_private_offer(const MunitParameter params[], void *data)
{
    const int FIRO = bsx::Coins::FIRO, LTC = bsx::Coins::LTC;
    if (!module.ci(FIRO) && 0 != module.addCi(FIRO)) {
        return MUNIT_OK;
    }
    addTestWallets({LTC, FIRO});
    auto ci_firo = module.ci(FIRO);
    const int64_t now = module.getTime();
    const bsx::RequestId r_floor(28, 0xa1), r_spend_all(28, 0xa2);

    std::vector<unsigned char> deposit_utxos;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveTestRequest(r_floor, bsx::SwapRequestStates::SENT, now + 3600,
                                          1000000, {}, LTC, false, 0, FIRO));
        bsx::SwapInput si;
        si.m_outpoint = ci_firo->getOutpoint();
        memset(si.m_outpoint->txid_data(), r_spend_all[0], 32);
        si.m_outpoint->setVout(0);
        si.m_output = ci_firo->getOutput();
        si.m_output->setValue(100000000);
        si.m_outpoint->to_bytes(deposit_utxos, true);
        munit_assert(0 == saveTestRequest(r_spend_all, bsx::SwapRequestStates::SENT, now + 3600,
                                          1000000, {si}, LTC, true, 20000, FIRO));
        munit_assert(0 == module.closeDB());
    }

    bsx::npb::PrivateOffer offer;
    offer.swap_request_id = r_floor;
    offer.coin_type_from = FIRO;
    offer.coin_type_to = LTC;
    offer.fee_rate_from = 1000;
    offer.fee_rate_to = 1000;
    offer.expire_at = now + 600;
    auto send = [&](int64_t amount_from, int64_t amount_to, unsigned char id) {
        offer.amount_from = amount_from;
        offer.amount_to = amount_to;
        return receiveOffer(offer, id);
    };
    munit_assert_int(bsx::RefusalCodes::COINS, ==, send(100000000, 1000000, 0xa3));
    offer.coin_type_from = LTC;
    offer.coin_type_to = FIRO;
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==, send(799999, 100000000, 0xa4));
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==, send(1000000, 100000001, 0xa5));
    munit_assert(storedOffers(r_floor).empty());
    munit_assert_int(0, ==, send(1000000, 50000000, 0xa6));
    munit_assert_size(storedOffers(r_floor).size(), ==, 1);

    nlohmann::json ri;
    munit_assert(0 == module.getSwapRequestInfo(ri, r_floor));
    munit_assert(ri["offers"][0]["amount_send"] == module.formatAmount(FIRO, 50000000));
    munit_assert(ri["offers"][0]["amount_receive"] == module.formatAmount(LTC, 1000000));

    offer.swap_request_id = r_spend_all;
    offer.fee_rate_to = 20000;
    munit_assert_int(bsx::RefusalCodes::AMOUNTS, ==, send(1000000, 99999999, 0xa7));
    offer.fee_rate_to = 30000;
    munit_assert_int(bsx::RefusalCodes::FEE_RATE, ==, send(1000000, 100000000, 0xa8));
    munit_assert(storedOffers(r_spend_all).empty());
    offer.fee_rate_to = 20000;
    const std::vector<unsigned char> accept_id(28, 0xa9);
    munit_assert_int(0, ==, send(1000000, 100000000, accept_id[0]));

    const char *proof_l = "proof kbsl owned for swap", *proof_f = "proof kbsf owned for swap";
    auto proves = [&](const char *msg, const bsx::OfferData &stored) {
        std::vector<unsigned char> pubkey;
        return 0 == ci_firo->verifyKeyProof(pubkey, stored.m_kbs_dleag, msg, accept_id) &&
               pubkey == stored.m_pubkey_b;
    };
    nlohmann::json ai;
    bsx::OfferData accepted;
    munit_assert_int(0, ==, recordAccept(ai, accepted, accept_id));
    bsx::OfferData stored = storedOffers(r_spend_all)[0];
    munit_assert(stored.m_chosen);
    munit_assert(stored.m_pubkey_a == pathPubkey(LTC, stored, bsx::KeyTypes::KAF));
    munit_assert(stored.m_pubkey_b == pathPubkey(FIRO, stored, bsx::KeyTypes::KBSF));
    munit_assert(proves(proof_f, stored));
    munit_assert(!proves(proof_l, stored));
    munit_assert(stored.m_accept_utxos == deposit_utxos);
    munit_assert(stored.m_coin_to_dest == TEST_DEST_PKH);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert_int(requestState(r_spend_all), ==, bsx::SwapRequestStates::ACCEPT_SENT);
        munit_assert(0 == module.closeDB());
    }

    return MUNIT_OK;
}

MunitResult test_offer_pricing(const MunitParameter params[], void *data)
{
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }
    const int64_t now = module.getTime();
    const bsx::RequestId request_id(28, 0x41);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveTestRequest(request_id, bsx::SwapRequestStates::SENT, now + 3600));
        munit_assert(0 == module.closeDB());
    }

    bsx::npb::PrivateOffer private_offer;
    private_offer.swap_request_id = request_id;
    private_offer.coin_type_from = bsx::Coins::LTC;
    private_offer.coin_type_to = bsx::Coins::BTC;
    private_offer.fee_rate_from = 1000;
    private_offer.fee_rate_to = 1000;
    private_offer.amount_from = 50000000;
    private_offer.amount_to = 1000000;
    private_offer.expire_at = now + 600;
    munit_assert_int(0, ==, receiveOffer(private_offer, 0x61));

    bsx::npb::BridgedOffer bridged_offer;
    bridged_offer.swap_request_id = request_id;
    bridged_offer.bsx_offer_id.assign(28, 0x71);
    const std::string address = "bcrt1qofferer";
    bridged_offer.offerer_address.assign(address.begin(), address.end());
    bridged_offer.coin_type_from = bsx::Coins::BTC;
    bridged_offer.coin_type_to = bsx::Coins::LTC;
    bridged_offer.fee_rate_from = 1000;
    bridged_offer.fee_rate_to = 1000;
    bridged_offer.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    bridged_offer.lock_time_1 = 48 * 60 * 60;
    bridged_offer.lock_time_2 = 48 * 60 * 60;
    bridged_offer.amount_from = 1500000;
    bridged_offer.amount_to = 100000000;
    bridged_offer.expire_at = now + 600;
    munit_assert_int(0, ==, receiveOffer(bridged_offer, 0x62));

    bsx::SwapInfo private_swap;
    private_swap.m_swap_id.assign(28, 0x42);
    private_swap.m_request_id = request_id;
    private_swap.m_offer_id.assign(28, 0x61);
    private_swap.m_coin_from = bsx::Coins::LTC;
    private_swap.m_coin_to = bsx::Coins::BTC;
    bsx::SwapInfo bridged_swap = private_swap;
    bridged_swap.m_swap_id.assign(28, 0x43);
    bridged_swap.m_offer_id.assign(28, 0x62);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        int64_t rowid;
        munit_assert(0 == module.saveSwapInfo(rowid, private_swap));
        munit_assert(0 == module.saveSwapInfo(rowid, bridged_swap));
        munit_assert(0 == module.closeDB());
    }
    munit_assert(0 == storePrices({{bsx::Coins::LTC, 2000000}, {bsx::Coins::BTC, 1000000000}}));

    auto market = [&](unsigned char offer_byte) {
        nlohmann::json ri;
        munit_assert(0 == module.getSwapRequestInfo(ri, request_id));
        for (const auto &offer_j : ri["offers"]) {
            if (offer_j["id"] == bsx::hex_str(std::vector<unsigned char>(28, offer_byte))) {
                return offer_j.value("market_amount_receive", std::string());
            }
        }
        munit_error("offer not listed");
        return std::string();
    };
    munit_assert(market(0x61) == module.formatAmount(bsx::Coins::BTC, 100000));
    munit_assert(market(0x62) == module.formatAmount(bsx::Coins::BTC, 200000));

    nlohmann::json si;
    munit_assert(0 == module.getSwapInfo(si, private_swap.m_swap_id));
    munit_assert(si["kind"] == "PRIVATE");
    munit_assert(!si.contains("asked_amount_to"));
    munit_assert(!si.contains("market_amount_to"));
    si.clear();
    munit_assert(0 == module.getSwapInfo(si, bridged_swap.m_swap_id));
    munit_assert(si["kind"] == "BRIDGED");

    nlohmann::json js;
    munit_assert(0 == module.listSwaps(js));
    size_t kinds{0};
    for (const auto &swap_j : js["swaps"]) {
        if (swap_j["request_id"] == bsx::hex_str(request_id)) {
            munit_assert(
                swap_j["kind"] ==
                (swap_j["id"] == bsx::hex_str(private_swap.m_swap_id) ? "PRIVATE" : "BRIDGED"));
            ++kinds;
        }
    }
    munit_assert_size(kinds, ==, 2);

    munit_assert(0 == storePrices({{bsx::Coins::LTC, 2000000}}));
    munit_assert(market(0x61).empty());

    return MUNIT_OK;
}

MunitResult test_initialise_claim(const MunitParameter params[], void *data)
{
    bsx::BSXModule m;
    m.m_starting = true;
    munit_assert_int(1, ==, m.initialise(false));
    munit_assert(m.m_starting);

    m.m_running = true;
    munit_assert_int(1, ==, m.initialiseClaimed(false));
    munit_assert(!m.m_starting);
    m.m_running = false;
    return MUNIT_OK;
}

MunitResult test_forget_pinned_cert(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_forget_pin";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    std::ofstream f(dir + "/config.json");
    f << "{\"chain\":\"regtest\",\"client\":\"test\"}";
    f.close();
    bsx::BSXModule m;
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::REGTEST);
    m.m_bridge_enabled = false;
    writeGlueKey(dir);
    munit_assert(0 == m.initialise(false));

    const std::vector<unsigned char> first(32, 0x11), second(32, 0x22);
    munit_assert(m.verifyServerCert("electrum.example", 50002, first, false));
    munit_assert_false(m.verifyServerCert("electrum.example", 50002, second, false));

    nlohmann::json jc;
    munit_assert(0 == m.listPinnedCerts(jc));
    munit_assert_size(1, ==, jc["certs"].size());
    const std::string host = jc["certs"][0]["host"].get<std::string>();
    const std::string fingerprint = jc["certs"][0]["fingerprint"].get<std::string>();
    munit_assert_string_equal("electrum.example", host.c_str());
    munit_assert_int(50002, ==, jc["certs"][0]["port"].get<int>());
    const std::string expected = bsx::hex_str(first);
    munit_assert_string_equal(expected.c_str(), fingerprint.c_str());
    munit_assert_false(jc["certs"][0]["ca_signed"].get<bool>());

    munit_assert(0 == m.removePinnedCert("electrum.example", 50002));
    munit_assert(2 == m.removePinnedCert("electrum.example", 50002));
    nlohmann::json empty;
    munit_assert(0 == m.listPinnedCerts(empty));
    munit_assert_size(0, ==, empty["certs"].size());
    munit_assert(m.verifyServerCert("electrum.example", 50002, second, false));

    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

class StartupRecorder : public bsx::BSXModule {
  public:
    std::vector<std::string> m_steps;
    int m_nested_rv{0};
    void notifyStartup(const char *step) override
    {
        if (m_steps.empty()) {
            m_nested_rv = initialise(false);
        }
        m_steps.push_back(step);
    }
};

MunitResult test_startup_steps(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_startup_steps";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    std::ofstream f(dir + "/config.json");
    f << "{\"chain\":\"regtest\",\"client\":\"test\"}";
    f.close();

    {
        StartupRecorder m;
        m.setDataDir(dir);
        m.setDataChainType(bsx::ChainParams::REGTEST);
        m.m_bridge_enabled = false;
        writeGlueKey(dir);
        munit_assert(0 == m.initialise(false));
        munit_assert(1 == m.m_nested_rv);
        munit_assert_false(m.m_starting);
        const std::vector<std::string> expected = {"config",  "database", "swaps", "block_index",
                                                   "anchors", "servers",  "ready"};
        munit_assert(expected == m.m_steps);

        m.m_bridge_enabled = true;
        wsBridge(m).m_host = "127.0.0.1";
        wsBridge(m).m_port = 1;
        wsBridge(m).m_use_ssl = false;
        m.m_startup_bridge = true;
        m.m_running = true;
        m.update();
        munit_assert_size(8, ==, m.m_steps.size());
        munit_assert_string_equal("ready", m.m_steps.back().c_str());
        wsBridge(m).m_last_connection_attempt = 0;
        m.update();
        m.m_running = false;
        munit_assert_size(8, ==, m.m_steps.size());
        m.finalise();
    }
    {
        StartupRecorder m;
        m.setDataDir(dir);
        m.setDataChainType(bsx::ChainParams::REGTEST);
        m.m_bridge_enabled = false;
        std::ofstream(dir + "/config.json") << "{\"chain\":\"regtest\",\"client\":\"test\"}";
        munit_assert(0 != m.initialise(false));
        munit_assert_false(m.m_starting);
        m.finalise();
    }
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_chain_work_without_the_glue(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_glue_down";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    std::ofstream f(dir + "/config.json");
    f << "{\"chain\":\"regtest\",\"client\":\"test\"}";
    f.close();
    bsx::BSXModule m;
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::REGTEST);
    m.m_bridge_enabled = false;
    writeGlueKey(dir);
    munit_assert(0 == m.initialise(false));

    // Due now, and dropped when run: the swap doesn't exist
    const std::vector<unsigned char> swap_id(28, 0x5a);
    auto pending = [&] {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert(0 == m.openDB());
        std::vector<bsx::Action> actions;
        munit_assert(0 == m.getActions(actions, {bsx::FilterData("linked_id", swap_id)}));
        munit_assert(0 == m.closeDB());
        return actions.size();
    };
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert(0 == m.openDB());
        bsx::Action action;
        action.m_linked_type = bsx::Concepts::SWAP;
        action.m_linked_id = swap_id;
        action.m_action_type = bsx::ActionTypes::SEND_SWAP_SIGN;
        action.m_created_at = m.getTime();
        action.m_trigger_at = action.m_created_at;
        int64_t rowid;
        munit_assert(0 == m.saveAction(rowid, action));
        munit_assert(0 == m.closeDB());
    }
    munit_assert_size(pending(), ==, 1);

    m.m_bridge_enabled = true;
    wsBridge(m).m_host = "127.0.0.1";
    wsBridge(m).m_port = 1;
    wsBridge(m).m_use_ssl = false;
    m.m_running = true;
    const auto started = std::chrono::steady_clock::now();
    m.update();
    const auto took = std::chrono::steady_clock::now() - started;
    m.m_running = false;
    munit_assert_false(wsBridge(m).isConnected());
    munit_assert_size(pending(), ==, 0);
    munit_assert(took < std::chrono::seconds(5));
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

// No module thread runs, so nothing contends for the private m_mtx_swap_state
static int dispatchAsGlue(bsx::BSXModule &m,
                          const std::vector<unsigned char> &msg) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    return m.dispatchMessage(std::vector<unsigned char>(28, 1), msg);
}

// Reads the problem as an app does, when it is told of a change to the connection
class ProblemModule : public bsx::BSXModule {
  public:
    void notifyBridgeState(bool connected) override
    {
        if (connected && m_drop) {
            m_drop = false;
            m_bridge->finalise();
        }
        m_told = bridgeProblem().reason;
        m_told_connected = connected;
        ++m_told_count;
        m_losses += !connected;
    }
    std::string m_told;
    std::atomic<int> m_losses{0};
    std::atomic<int> m_told_count{0};
    std::atomic<bool> m_told_connected{false};
    // Loses the connection as the app is told that it's there
    std::atomic<bool> m_drop{false};
};

static MunitResult test_connection_problem(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_connection_problem";
    std::filesystem::remove_all(dir);
    FakeNostrRelay glue;
    ProblemModule m;
    m.m_bridge_enabled = false;
    std::filesystem::create_directories(dir);
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::REGTEST);
    writeGlueKey(dir);
    munit_assert(0 == m.initialise(/* start_thread */ false));
    wsBridge(m).m_host = "127.0.0.1";
    wsBridge(m).m_port = glue.port();
    wsBridge(m).m_use_ssl = false;

    const auto problem = [&] {
        nlohmann::json info;
        munit_assert_int(0, ==, m.getInfo(info));
        return info.value("connection_problem", nlohmann::json());
    };
    const auto closedWith = [&](const std::string &reason) {
        // The close comes with the upgrade response or after it
        glue.closeWith(reason);
        const int losses = m.m_losses;
        m.m_bridge->connect();
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (m.m_losses == losses && std::chrono::steady_clock::now() < end) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        munit_assert_int(m.m_losses, ==, losses + 1);
        munit_assert_false(m.m_bridge->isConnected());
        m.m_bridge->finalise();
        const nlohmann::json now = problem();
        munit_assert(m.m_told == (now.is_null() ? "" : now["reason"].get<std::string>()));
        return now;
    };
    const auto handshake = [&](int version, int chain) {
        bsx::npb::Handshake msg;
        munit_assert_int(0, ==, m.initHandshake(msg));
        msg.version = version;
        msg.chain = chain;
        msg.coins.clear();
        std::vector<unsigned char> payload = {bsx::npb::GLUE_HANDSHAKE};
        std::vector<unsigned char> body;
        munit_assert_int(0, ==, msg.to_bytes(body));
        payload.insert(payload.end(), body.begin(), body.end());
        dispatchAsGlue(m, payload);
    };
    const int chain = m.m_settings.m_chain_type;

    munit_assert_true(problem().is_null());
    munit_assert(closedWith("clock 28200") ==
                 nlohmann::json({{"reason", "clock"}, {"clock_ahead", 28200}, {"banned", false}}));
    munit_assert(closedWith("ban") ==
                 nlohmann::json({{"reason", "clock"}, {"clock_ahead", 28200}, {"banned", true}}));
    munit_assert(closedWith("clock -300")["clock_ahead"] == -300);
    munit_assert(closedWith("clock 12x")["clock_ahead"] == 0);
    munit_assert(closedWith("clock")["clock_ahead"] == 0);

    const int told = m.m_told_count;
    handshake(MBSX_PROTOCOL_VERSION, chain);
    munit_assert_true(problem().is_null());
    munit_assert_string_equal(m.m_told.c_str(), "");
    munit_assert_int(m.m_told_count, ==, told + 1);
    handshake(MBSX_PROTOCOL_VERSION, chain);
    munit_assert_int(m.m_told_count, ==, told + 1);
    munit_assert_true(closedWith("\xff\xfe").is_null());

    for (const auto &[reason, expected] : std::map<std::string, std::string>{
             {"ban", "banned"},
             {"misb", "banned"},
             {"busy", "too_many_connections"},
             {"badv", "version"},
             {"badn", "network"},
             {"dup", "duplicate"},
             {"Too many clients", "server_full"},
         }) {
        munit_assert(closedWith(reason) == nlohmann::json({{"reason", expected}}));
    }
    // The last the app hears is that the connection is gone
    munit_assert_false(closedWith("ban").is_null());
    glue.closeWith("");
    munit_assert_int(0, ==, m.m_bridge->connect());
    munit_assert_true(m.m_told_connected);
    m.m_drop = true;
    handshake(MBSX_PROTOCOL_VERSION, chain);
    munit_assert_false(m.m_drop);
    munit_assert_false(m.m_bridge->isConnected());
    munit_assert_false(m.m_told_connected);

    handshake(MBSX_PROTOCOL_VERSION + 1, chain);
    munit_assert(problem()["reason"] == "version");
    munit_assert(problem()["reason"] == m.m_told);
    handshake(MBSX_PROTOCOL_VERSION, chain + 1);
    munit_assert(problem()["reason"] == "network");
    munit_assert(problem()["reason"] == m.m_told);
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static MunitResult test_silent_connection(const MunitParameter params[], void *data)
{
    FakeNostrRelay glue;
    bsx::Bridge bridge;
    bridge.m_time = std::make_shared<bsx::TimeKeeper>();
    bridge.m_time->m_mocktime_set = true;
    bridge.m_time->m_mocktime = 1000000;
    bridge.m_host = "127.0.0.1";
    bridge.m_port = glue.port();
    // Longer than the listener waits for data before it looks at the time
    const auto listenerPass = [] { std::this_thread::sleep_for(std::chrono::milliseconds(1500)); };

    munit_assert_int(0, ==, bridge.connect());
    bridge.m_time->m_mocktime += bsx::Bridge::MAX_SILENT_SECONDS;
    listenerPass();
    munit_assert_true(bridge.isConnected());
    glue.sendRaw("anything");
    listenerPass();
    bridge.m_time->m_mocktime += bsx::Bridge::MAX_SILENT_SECONDS;
    listenerPass();
    munit_assert_true(bridge.isConnected());
    munit_assert_int(1, ==, glue.connections());

    bridge.m_time->m_mocktime += 1;
    listenerPass();
    munit_assert_false(bridge.isConnected());
    munit_assert_true(bridge.maintain(bridge.getTime()));
    listenerPass();
    munit_assert_true(bridge.isConnected());
    munit_assert_int(2, ==, glue.connections());
    return MUNIT_OK;
}

static MunitResult test_nostr_bridge(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_nostr_bridge";
    FakeNostrRelay relay;
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    unsigned char glue_seckey[32];
    do {
        munit_assert_int(0, ==, bsx::get_strong_random_bytes(glue_seckey, sizeof(glue_seckey)));
    } while (!secp256k1_ec_seckey_verify(ctx, glue_seckey));
    secp256k1_pubkey pubkey;
    unsigned char glue_pubkey[33];
    size_t len = sizeof(glue_pubkey);
    munit_assert(secp256k1_ec_pubkey_create(ctx, &pubkey, glue_seckey));
    munit_assert(
        secp256k1_ec_pubkey_serialize(ctx, glue_pubkey, &len, &pubkey, SECP256K1_EC_COMPRESSED));

    auto initialise_with = [&](bsx::BSXModule &m, const std::string &extra) {
        std::filesystem::create_directories(dir);
        std::ofstream f(dir + "/config.json");
        f << "{\"chain\":\"regtest\",\"client\":\"test\"" << extra << "}";
        f.close();
        writeGlueKey(dir, bsx::hex_str(glue_pubkey, sizeof(glue_pubkey)));
        m.setDataDir(dir);
        m.setDataChainType(bsx::ChainParams::REGTEST);
        return m.initialise(/* start_thread */ false);
    };
    std::filesystem::remove_all(dir);
    {
        bsx::BSXModule m;
        m.m_bridge_enabled = false;
        munit_assert(0 != initialise_with(m, ",\"bridge_transport\":\"carrier pigeon\""));
    }
    {
        bsx::BSXModule m;
        m.m_bridge_enabled = false;
        munit_assert(0 != initialise_with(m, ",\"nostr_relays\":[\"https://relay.example\"]"));
    }
    {
        bsx::BSXModule m;
        m.m_bridge_enabled = false;
        munit_assert(0 != initialise_with(m, ",\"nostr_relays\":[]"));
    }
    {
        bsx::BSXModule m;
        m.m_bridge_enabled = false;
        munit_assert(0 == initialise_with(m, ",\"bridge_transport\":\"websocket\""));
        wsBridge(m);
        m.finalise();
    }

    const std::string nostr_config =
        ",\"bridge_transport\":\"nostr\",\"nostr_relays\":[\"" + relay.url() + "\"]";
    bsx::BSXModule m;
    m.m_bridge_enabled = true;
    munit_assert(0 == initialise_with(m, nostr_config));
    auto *link = dynamic_cast<bsx::nostr::NostrTransport *>(m.m_bridge.get());
    munit_assert_not_null(link);
    const std::string app_pubkey = link->pubkey();

    bsx::nostr::NostrTransport glue(ctx, std::make_shared<bsx::TimeKeeper>());
    bsx::nostr::TransportOptions options;
    options.relays = {relay.url()};
    options.seckey.resize(32);
    munit_assert_int(0, ==, bsx::nostr::derivedSeckey(options.seckey.data(), ctx, glue_seckey));
    options.peer_pubkey = app_pubkey;
    munit_assert_int(0, ==, glue.configure(options));
    munit_assert_int(0, ==, glue.connect());

    std::vector<unsigned char> handshake;
    m.m_running = true;
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (std::chrono::steady_clock::now() < end && !glue.popReceived(handshake)) {
        m.update();
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    m.m_running = false;
    munit_assert_true(m.m_bridge->isConnected());
    munit_assert_int64(m.m_bridge->m_last_handshake, >, 0);
    const auto glueReads = [&](const std::vector<unsigned char> &smsg_msg) {
        std::vector<unsigned char> decoded, pk_from;
        munit_assert_int(
            0, ==, bsx::smsg::decrypt(decoded, pk_from, std::span(glue_seckey), smsg_msg, &m));
        munit_assert_size(decoded.size(), >, 0);
        return decoded[0];
    };
    munit_assert_int(glueReads(handshake), ==, bsx::npb::GLUE_HANDSHAKE);
    {
        std::vector<unsigned char> decoded, pk_from;
        munit_assert_int(
            0, ==, bsx::smsg::decrypt(decoded, pk_from, std::span(glue_seckey), handshake, &m));
        bsx::npb::Handshake sent;
        munit_assert_int(0, ==, sent.from_bytes(decoded.data() + 1, decoded.size() - 1));
        const std::string sent_pubkey = bsx::hex_str(sent.nostr_pubkey);
        munit_assert_string_equal(sent_pubkey.c_str(), app_pubkey.c_str());
    }

    // Answered, the module keeps the glue's client alive over the connectionless link
    m.m_bridge->m_state = 1;
    m.m_settings.m_keepalive_seconds = 1;
    std::vector<unsigned char> keepalive;
    m.m_running = true;
    const auto keepalive_end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < keepalive_end && !glue.popReceived(keepalive)) {
        m.update();
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    m.m_running = false;
    munit_assert_size(keepalive.size(), >, 0);
    munit_assert_int(glueReads(keepalive), ==, bsx::npb::GLUE_KEEPALIVE);

    bsx::npb::KeepAlive ask;
    ask.handshake_required = 1;
    std::vector<unsigned char> ask_msg{bsx::npb::GLUE_KEEPALIVE};
    munit_assert_int(0, ==, ask.to_bytes(ask_msg, true));
    munit_assert_int(0, ==, dispatchAsGlue(m, ask_msg));
    munit_assert_int(m.m_bridge->m_state, ==, 0);
    munit_assert_int64(m.m_bridge->m_last_handshake, ==, 0);
    glue.finalise();
    m.finalise();

    // Each start has a Nostr key of its own; the handshake names it to the glue
    bsx::BSXModule restarted;
    restarted.m_bridge_enabled = false;
    munit_assert(0 == initialise_with(restarted, nostr_config));
    link = dynamic_cast<bsx::nostr::NostrTransport *>(restarted.m_bridge.get());
    munit_assert_not_null(link);
    munit_assert_string_not_equal(link->pubkey().c_str(), app_pubkey.c_str());
    restarted.finalise();

    secp256k1_context_destroy(ctx);
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"test_module", test_module, setup_test_module, teardown_test_module,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_verify_pos_setting", test_verify_pos_setting, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"test_wallet_type_setting", test_wallet_type_setting, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_server_fee_rules", test_server_fee_rules, setup_test_module,
     teardown_test_module, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_swap_funding_outputs", test_swap_funding_outputs, setup_test_module,
     teardown_test_module, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_swap_fee_snapshot", test_swap_fee_snapshot, setup_test_module,
     teardown_test_module, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_expire_header_requests", test_expire_header_requests, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_pinned_certs", test_pinned_certs, setup_test_module, teardown_test_module,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_ca_certs", test_ca_certs, setup_test_module, teardown_test_module,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_interrupted_query_fails", test_interrupted_query_fails, setup_test_module,
     teardown_test_module, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_swipe_only_with_lock_b_config", test_swipe_only_with_lock_b_config, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_proxy_config", test_proxy_config, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_node_rpc_entry", test_node_rpc_entry, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_node_scan_kept", test_node_scan_kept, setup_test_module, teardown_test_module,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_saved_addresses", test_saved_addresses, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"test_disabled_electrum_server", test_disabled_electrum_server, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_configured_server_pins", test_configured_server_pins, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_require_server_identity", test_require_server_identity, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_configured_pins_are_authoritative", test_configured_pins_are_authoritative,
     setup_test_module, teardown_test_module, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_a_removed_pin_is_not_required", test_a_removed_pin_is_not_required, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_request_lifecycle", test_request_lifecycle, setup_test_lifecycle,
     teardown_test_module, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_offer_pricing", test_offer_pricing, setup_test_lifecycle, teardown_test_module,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_offer_floor", test_offer_floor, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_offer_below_minimum", test_offer_below_minimum, setup_test_lifecycle,
     teardown_test_module, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_provider_offers", test_provider_offers, setup_test_lifecycle,
     teardown_test_module, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_offer_fees", test_offer_fees, setup_test_module, teardown_test_module,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_offer_fee_rate_bounds", test_offer_fee_rate_bounds, setup_test_lifecycle,
     teardown_test_module, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_offer_limits", test_offer_limits, setup_test_lifecycle, teardown_test_module,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_bridged_lock_times", test_bridged_lock_times, setup_test_lifecycle,
     teardown_test_module, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_bridged_offer_network", test_bridged_offer_network, setup_test_lifecycle,
     teardown_test_module, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_offer_arrival", test_offer_arrival, setup_test_lifecycle, teardown_test_module,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_offer_accept", test_offer_accept, setup_test_lifecycle, teardown_test_module,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_reverse_bridged_offer", test_reverse_bridged_offer, setup_test_lifecycle,
     teardown_test_module, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_reverse_private_offer", test_reverse_private_offer, setup_test_lifecycle,
     teardown_test_module, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_startup_steps", test_startup_steps, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_forget_pinned_cert", test_forget_pinned_cert, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"test_initialise_claim", test_initialise_claim, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"test_chain_work_without_the_glue", test_chain_work_without_the_glue, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_connection_problem", test_connection_problem, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"test_silent_connection", test_silent_connection, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"test_nostr_bridge", test_nostr_bridge, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_module_tests() { return tests; }
