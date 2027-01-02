/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "glue_config.h"
#include "mock_echo.h"
#include "munit.h"
#include "sent_messages.h"

#include "BSXModule.h"
#include "bsx/types.h"
#include "coins/btc_base/primitives.h"
#include "coins/part/chainparams.h"
#include "coins/part/part.h"
#include "coins/part/primitives.h"
#include "coins/part/stake.h"
#include "electrum.h"
#include "fake_http_server.h"
#include "node_client.h"
#include "part_regtest_targets.h"
#include "part_ringct_tx.h"
#include "part_stake_vectors.h"
#include "util/str.h"
#include "version.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <filesystem>
#include <string>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;

static const std::string TEST_DIR = "/tmp/mbsx_unittests/confirm";

// A frontier over height + 1 = 8 leaves is a single node
static const int TX_HEIGHT = 7;
static const uint32_t REGTEST_BITS = 0x207fffff;

class ConfirmModule : public bsx::BSXModule {
  public:
    using bsx::BSXModule::addWatchedScript;
    using bsx::BSXModule::addWatchedTransaction;
    using bsx::BSXModule::findWatchedTx;
    using bsx::BSXModule::isRejectedSpender;
    using bsx::BSXModule::lockARefundClose;
    using bsx::BSXModule::lockARefundRemaining;
    using bsx::BSXModule::lockBMinMargin;
    using bsx::BSXModule::m_max_rejected_spenders;
    using bsx::BSXModule::rejectSpender;

    int sendMessage(const bsx::npb::NonProtobuf &msg, std::vector<unsigned char> *smsg_id,
                    int64_t timestamp) override
    {
        std::vector<unsigned char> bytes;
        msg.to_bytes(bytes);
        m_sent.emplace_back(msg.messageType(), bytes);
        m_sent_timestamps.push_back(timestamp);
        if (smsg_id) {
            smsg_id->assign(28, (unsigned char)m_sent.size());
        }
        return m_fail_sends ? 1 : 0;
    }

    void notifyMessage(const char *type, const std::string &message) override
    {
        m_notified.emplace_back(type, message);
    }

    int getSigningKey(bsx::secure_bytes &key, int coin_type,
                      const std::vector<unsigned char> &key_id) override NO_THREAD_SAFETY_ANALYSIS
    {
        if (m_signing_key.empty()) {
            return bsx::BSXModule::getSigningKey(key, coin_type, key_id);
        }
        key = m_signing_key;
        return 0;
    }

    bsx::secure_bytes m_signing_key;
    std::vector<std::pair<int, std::vector<unsigned char>>> m_sent;
    std::vector<int64_t> m_sent_timestamps;
    std::vector<std::pair<std::string, std::string>> m_notified;
    bool m_fail_sends{false};
};

static ConfirmModule module;

void *setup_test_confirm(const MunitParameter params[], void *user_data)
{
    fs::create_directories(TEST_DIR);
    fs::remove(TEST_DIR + "/db.sqlite");

    module.setDataDir(TEST_DIR);
    module.setDataChainType(bsx::ChainParams::REGTEST);
    module.m_bridge_enabled = false;
    module.m_notified.clear();
    writeGlueKey(TEST_DIR);
    munit_assert(0 == module.initialise(/* start_thread */ false));
    munit_assert(0 == module.addCi(bsx::Coins::PART));
    return nullptr;
}

void teardown_test_confirm(void *fixture) { module.finalise(); }

static void setBits(std::vector<unsigned char> &header_bytes, uint32_t bits)
{
    for (int i = 0; i < 4; i++) {
        header_bytes[104 + i] = (bits >> (8 * i)) & 0xff;
    }
}

static bsx::SwapTx anchoredTx(std::shared_ptr<bsx::CoinInterface> c_i, bool with_parent = true)
{
    auto parent = c_i->getBlockHeader();
    std::vector<unsigned char> parent_bytes(112, 0x10);
    setBits(parent_bytes, REGTEST_BITS);
    munit_assert(112 == parent->from_bytes(parent_bytes.data(), parent_bytes.size()));
    uint256 parent_hash;
    munit_assert(0 == parent->getBlockHash(parent_hash));

    auto header = c_i->getBlockHeader();
    std::vector<unsigned char> header_bytes(112, 0x11);
    memcpy(header_bytes.data() + 4, parent_hash.begin(), 32);
    setBits(header_bytes, REGTEST_BITS);
    munit_assert(112 == header->from_bytes(header_bytes.data(), header_bytes.size()));
    std::vector<unsigned char> chain_work(32, 0x01);
    bsx::BlockIndex *block_index = c_i->newChainAnchorDBLock(
        TX_HEIGHT, uint256(chain_work.data(), 32), header, with_parent ? parent : nullptr);
    munit_assert(block_index != nullptr);

    bsx::SwapTx swap_tx;
    swap_tx.m_coin_type = bsx::Coins::PART;
    swap_tx.m_tx_type = bsx::TxTypes::ITX_PRE_FUNDED;
    swap_tx.m_txid.assign(32, 0x22);
    swap_tx.m_block_height = TX_HEIGHT;
    swap_tx.m_block_hash.resize(32);
    std::reverse_copy(block_index->m_pblock_hash->begin(), block_index->m_pblock_hash->end(),
                      swap_tx.m_block_hash.begin());
    const unsigned char *merkle_root = block_index->getMerkleRoot();
    swap_tx.m_merkle_hash.assign(merkle_root, merkle_root + 32);
    return swap_tx;
}

// No module thread runs, so nothing contends for the private m_mtx_swap_state
static bool confirms(bsx::SwapTx swap_tx) NO_THREAD_SAFETY_ANALYSIS;

static bool confirms(bsx::SwapTx swap_tx)
{
    bsx::WatchedTxn watched_tx;
    watched_tx.m_watched_id = 1;
    watched_tx.m_coin_type = swap_tx.m_coin_type;
    watched_tx.m_tx_type = swap_tx.m_tx_type;
    watched_tx.m_txid = swap_tx.m_txid;

    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    module.confirmWatchedTx(watched_tx, swap_tx, false);
    munit_assert(0 == module.closeDB());
    return swap_tx.m_state == bsx::TxStates::CONFIRMED;
}

static bsx::SwapTx txInBlock(bsx::SwapTx swap_tx, const bsx::BlockIndex *block_index)
{
    swap_tx.m_block_height = block_index->m_height;
    std::reverse_copy(block_index->m_pblock_hash->begin(), block_index->m_pblock_hash->end(),
                      swap_tx.m_block_hash.begin());
    const unsigned char *merkle_root = block_index->getMerkleRoot();
    swap_tx.m_merkle_hash.assign(merkle_root, merkle_root + 32);
    return swap_tx;
}

static std::shared_ptr<bsx::BlockHeader> childHeader(std::shared_ptr<bsx::CoinInterface> c_i,
                                                     bsx::BlockIndex *parent, unsigned char fill,
                                                     uint32_t bits = 0);

static int verifiedHeight(std::shared_ptr<bsx::CoinInterface> c_i)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    c_i->assertDbLockHeld();
    return c_i->verifiedHeight();
}

static bsx::npb::HeaderRoot headerRoot(std::shared_ptr<bsx::CoinInterface> c_i)
{
    bsx::npb::HeaderRoot root;
    root.coin_id = bsx::Coins::PART;
    root.height = TX_HEIGHT;
    for (int i = 0; i < 32; i++) {
        root.stake_modifier.push_back(i);
        root.frontier.push_back(0x80 + i);
    }
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    root.parent_time = anchor && anchor->m_prev ? anchor->m_prev->getBlockTime() : 0;
    return root;
}

static int sendHeaderRoot(const bsx::npb::HeaderRoot &root) NO_THREAD_SAFETY_ANALYSIS
{
    std::vector<unsigned char> message{(unsigned char)bsx::npb::GLUE_HEADER_ROOT};
    munit_assert(0 == root.to_bytes(message, true));
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.processHeaderRoot(std::vector<unsigned char>(28, 0x01), message);
}

static bool checkingCommitment() NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.checkingChainCommitment(bsx::Coins::PART);
}

MunitResult test_accept_stamped_with_key_time(const MunitParameter params[],
                                              void *data) NO_THREAD_SAFETY_ANALYSIS
{
    const int request_version = module.connectionProtocolVersion() - 1;
    std::vector<unsigned char> request_id(28, 0x5a);
    bsx::db::SwapRequestData request;
    request.m_protocol_version = request_version;
    request.m_created_at = module.getTime();
    request.m_state = bsx::SwapRequestStates::OFFER_RECEIVED;
    request.m_request_id = request_id.data();
    bsx::npb::SwapRequest sr;
    sr.expire_at = module.getTime() + 3600;
    sr.coin_type_from = bsx::Coins::LTC;
    sr.coin_type_to = bsx::Coins::BTC;
    sr.amount_from = 100000000;
    sr.min_amount_to = 50000000;

    bsx::OfferData offer;
    offer.m_accepted_at = 1700000123;
    offer.m_request_id = request_id;
    module.m_sent.clear();
    module.m_sent_timestamps.clear();
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        int64_t rowid;
        munit_assert_int(0, ==, module.saveSwapRequest(rowid, request, sr, {}));
        for (int kind : {bsx::OfferKinds::PRIVATE, bsx::OfferKinds::BRIDGED}) {
            offer.m_kind = kind;
            munit_assert_int(0, ==, module.sendAccept(offer));
        }
        munit_assert(0 == module.closeDB());
    }
    munit_assert_size(module.m_sent.size(), ==, 2);
    munit_assert_int(module.m_sent[0].first, ==, bsx::npb::GLUE_PRIVATE_ACCEPT);
    munit_assert_int(module.m_sent[1].first, ==, bsx::npb::GLUE_BRIDGE_ACCEPT);
    for (const int64_t timestamp : module.m_sent_timestamps) {
        munit_assert_int64(timestamp, ==, offer.m_accepted_at);
    }
    bsx::npb::PrivateAccept private_accept;
    munit_assert(0 == private_accept.from_bytes(module.m_sent[0].second.data(),
                                                module.m_sent[0].second.size()));
    munit_assert_int(private_accept.protocol_version, ==, request_version);
    bsx::npb::BridgeAccept bridge_accept;
    munit_assert(0 == bridge_accept.from_bytes(module.m_sent[1].second.data(),
                                               module.m_sent[1].second.size()));
    munit_assert_int(bridge_accept.protocol_version, ==, request_version);
    return MUNIT_OK;
}

MunitResult test_confirm_depth(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    c_i->setVerifyStake(false);
    munit_assert(module.m_settings.m_require_tx_merkle_proof);

    bsx::SwapTx swap_tx = anchoredTx(c_i);
    munit_assert_int(c_i->m_blocks_confirmed, ==, 2);

    if (confirms(swap_tx)) {
        munit_error("confirmed at depth 1 of 2 on a merkle proof");
    }
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x21)));
    munit_assert_true(confirms(swap_tx));

    bsx::SwapTx no_proof = swap_tx;
    no_proof.m_merkle_hash.clear();
    munit_assert_false(confirms(no_proof));

    return MUNIT_OK;
}

MunitResult test_confirm_stake(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    munit_assert(c_i->verifiesStake());

    bsx::SwapTx swap_tx = anchoredTx(c_i);

    if (confirms(swap_tx)) {
        munit_error("confirmed with no stake-verified blocks");
    }

    std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->setChainCommitment(TX_HEIGHT, modifier, frontier, 0));
    }
    munit_assert_int(verifiedHeight(c_i), ==, TX_HEIGHT);

    munit_assert(c_i->m_blocks_confirmed > 1);
    if (confirms(swap_tx)) {
        munit_errorf("confirmed at verified depth 1 of %d", c_i->m_blocks_confirmed);
    }

    c_i->m_blocks_confirmed = 1;
    munit_assert_true(confirms(swap_tx));

    return MUNIT_OK;
}

MunitResult test_stake_state_kept_before_headers(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    bsx::SwapTx swap_tx = anchoredTx(c_i);
    std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->setChainCommitment(TX_HEIGHT, modifier, frontier, 0));
    }

    c_i.reset();
    module.finalise();
    munit_assert(0 == module.initialise(/* start_thread */ false));
    munit_assert(0 == module.addCi(bsx::Coins::PART));
    c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert_int(c_i->verifiedHeight(), ==, -1);
    }
    anchoredTx(c_i);
    c_i->m_blocks_confirmed = 1;

    if (!confirms(swap_tx)) {
        munit_error("stake-verified depth was lost before the headers loaded");
    }

    return MUNIT_OK;
}

MunitResult test_confirm_proof_reply(const MunitParameter params[],
                                     void *data) NO_THREAD_SAFETY_ANALYSIS;

MunitResult test_confirm_proof_reply(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    c_i->setVerifyStake(false);
    c_i->m_blocks_confirmed = 1;

    bsx::SwapTx swap_tx = anchoredTx(c_i);
    // With an empty branch the txid is the merkle root, and the header's root is all 0x11
    swap_tx.m_txid.assign(32, 0x11);
    swap_tx.m_merkle_hash.clear();

    bsx::WatchedTxn watched_tx;
    watched_tx.m_coin_type = swap_tx.m_coin_type;
    watched_tx.m_tx_type = swap_tx.m_tx_type;
    watched_tx.m_txid = swap_tx.m_txid;

    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    int64_t rowid;
    munit_assert(0 == module.saveSwapTx(rowid, swap_tx));
    munit_assert(0 == module.closeDB());
    munit_assert(0 == module.addWatchedTransaction(watched_tx));

    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_request_id = 1;
    response->m_coin_type = bsx::Coins::PART;
    // The first watch in a fresh process
    response->m_request.m_watched_id = 0;
    response->m_jdata = {
        {"result", {{"merkle", nlohmann::json::array()}, {"pos", 0}, {"block_height", TX_HEIGHT}}}};
    munit_assert(0 == module.processTxMerklePath(response));

    bsx::SwapTx stored;
    std::vector<bsx::FilterData> filters = {bsx::FilterData("txid", swap_tx.m_txid)};
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.loadSwapTx(stored, filters));
    munit_assert(0 == module.closeDB());
    munit_assert_size(stored.m_merkle_hash.size(), ==, 32);
    if (stored.m_state != bsx::TxStates::CONFIRMED) {
        munit_error("the proof reply did not confirm with the proof it carried");
    }

    return MUNIT_OK;
}

MunitResult test_proof_reply_height_needs_our_header(const MunitParameter params[],
                                                     void *data) NO_THREAD_SAFETY_ANALYSIS;

MunitResult test_proof_reply_height_needs_our_header(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    c_i->setVerifyStake(false);
    const bsx::SwapTx anchored = anchoredTx(c_i);

    // With an empty branch the txid is the merkle root; only the header at TX_HEIGHT is known
    const auto watch = [&](unsigned char fill, int height) NO_THREAD_SAFETY_ANALYSIS {
        bsx::SwapTx swap_tx = anchored;
        swap_tx.m_txid.assign(32, fill);
        swap_tx.m_block_height = height;
        swap_tx.m_merkle_hash.clear();
        bsx::WatchedTxn watched_tx;
        watched_tx.m_coin_type = swap_tx.m_coin_type;
        watched_tx.m_tx_type = swap_tx.m_tx_type;
        watched_tx.m_txid = swap_tx.m_txid;
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        int64_t rowid;
        munit_assert(0 == module.saveSwapTx(rowid, swap_tx));
        munit_assert(0 == module.closeDB());
        munit_assert(0 == module.addWatchedTransaction(watched_tx));
    };
    const auto reply = [&](int64_t watched_id, int block_height) NO_THREAD_SAFETY_ANALYSIS {
        auto response = std::make_shared<bsx::ElectrumResponse>();
        response->m_request_id = 1;
        response->m_coin_type = bsx::Coins::PART;
        response->m_request.m_watched_id = watched_id;
        response->m_jdata = {
            {"result",
             {{"merkle", nlohmann::json::array()}, {"pos", 0}, {"block_height", block_height}}}};
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        return module.processTxMerklePath(response);
    };
    const auto stored_height = [&](unsigned char fill) {
        bsx::SwapTx stored;
        std::vector<bsx::FilterData> filters = {
            bsx::FilterData("txid", std::vector<unsigned char>(32, fill))};
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.loadSwapTx(stored, filters));
        munit_assert(0 == module.closeDB());
        return stored.m_block_height;
    };

    // Watch ids count from 0 in a fresh process
    watch(0x22, TX_HEIGHT);
    watch(0x33, TX_HEIGHT + 2);
    watch(0x11, TX_HEIGHT + 2);

    munit_assert_int(0, !=, reply(0, TX_HEIGHT + 2));
    munit_assert_int(stored_height(0x22), ==, TX_HEIGHT);
    munit_assert_int(0, !=, reply(1, TX_HEIGHT));
    munit_assert_int(stored_height(0x33), ==, TX_HEIGHT + 2);
    munit_assert_int(0, ==, reply(2, TX_HEIGHT));
    munit_assert_int(stored_height(0x11), ==, TX_HEIGHT);

    return MUNIT_OK;
}

static std::vector<bsx::npb::HeaderRootRequest> requestHeaderRoots(int64_t now)
{
    module.m_sent.clear();
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        module.requestHeaderRoots(now);
    }
    std::vector<bsx::npb::HeaderRootRequest> requests;
    for (const auto &[message_type, bytes] : module.m_sent) {
        munit_assert_int(message_type, ==, bsx::npb::GLUE_HEADER_ROOT_REQUEST);
        bsx::npb::HeaderRootRequest request;
        munit_assert(0 == request.from_bytes(bytes.data(), bytes.size()));
        requests.push_back(request);
    }
    return requests;
}

MunitResult test_header_root_request(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    munit_assert(c_i->verifiesStake());
    munit_assert(requestHeaderRoots(1000).empty());

    anchoredTx(c_i);

    c_i->setVerifyStake(false);
    munit_assert(requestHeaderRoots(1000).empty());
    c_i->setVerifyStake(true);

    module.m_fail_sends = true;
    munit_assert_size(requestHeaderRoots(1000).size(), ==, 1);
    module.m_fail_sends = false;
    auto requests = requestHeaderRoots(1003);
    if (requests.size() != 1) {
        munit_error("a header root request that failed to send was not retried");
    }
    munit_assert_int(requests[0].coin_id, ==, bsx::Coins::PART);
    munit_assert_int(requests[0].height, ==, TX_HEIGHT);

    const int64_t resend = module.m_settings.m_resend_msg_seconds;
    if (!requestHeaderRoots(1003 + resend - 1).empty()) {
        munit_error("a header root request was resent before the resend interval");
    }
    if (requestHeaderRoots(1003 + resend).size() != 1) {
        munit_error("an unanswered header root request was not resent");
    }

    return MUNIT_OK;
}

MunitResult test_header_root_committed(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    anchoredTx(c_i);

    std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->setChainCommitment(TX_HEIGHT, modifier, frontier, 0));
    }
    munit_assert(requestHeaderRoots(1000).empty());

    return MUNIT_OK;
}

MunitResult test_header_root_reply(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    anchoredTx(c_i);

    // A deadlock kills the test instead of hanging the suite
    alarm(10);
    munit_assert(0 == sendHeaderRoot(headerRoot(c_i)));
    alarm(0);
    munit_assert(checkingCommitment());
    munit_assert_int(verifiedHeight(c_i), <, TX_HEIGHT);
    munit_assert(requestHeaderRoots(module.getTime() + 100000).empty());

    return MUNIT_OK;
}

static uint32_t stakeTarget(bsx::BlockIndex *parent)
{
    if (!parent->m_prev) {
        return REGTEST_BITS;
    }
    const bsx::part::ChainParams regtest(bsx::ChainParams::REGTEST);
    return bsx::part::nextTargetRequired(parent->m_height + 1, parent->m_header->getBits(),
                                         parent->getBlockTime(), parent->m_prev->getBlockTime(),
                                         regtest);
}

static std::vector<unsigned char> childHeaderBytes(bsx::BlockIndex *parent, unsigned char fill,
                                                   uint32_t bits)
{
    std::vector<unsigned char> bytes(112, fill);
    memcpy(bytes.data() + 4, parent->m_pblock_hash->begin(), 32);
    setBits(bytes, bits);
    return bytes;
}

static std::shared_ptr<bsx::BlockHeader> headerFromBytes(std::shared_ptr<bsx::CoinInterface> c_i,
                                                         const std::vector<unsigned char> &bytes)
{
    auto header = c_i->getBlockHeader();
    munit_assert(112 == header->from_bytes(bytes.data(), bytes.size()));
    return header;
}

static std::shared_ptr<bsx::BlockHeader> childHeader(std::shared_ptr<bsx::CoinInterface> c_i,
                                                     bsx::BlockIndex *parent, unsigned char fill,
                                                     uint32_t bits)
{
    return headerFromBytes(c_i, childHeaderBytes(parent, fill, bits ? bits : stakeTarget(parent)));
}

MunitResult test_stake_request_after_drop(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15071"));

    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    anchoredTx(c_i);
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    bsx::BlockIndex *block8 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x21));
    munit_assert(block8 != nullptr);

    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15071", c_i.get(), 1, 0));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));

    std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->setChainCommitment(TX_HEIGHT, modifier, frontier, 0));
    }
    munit_assert(client->waitingForResponse(1, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS));

    client->update(module.getTime() + 1000);
    munit_assert_false(client->waitingForResponse(1, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS));

    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 2, childHeader(c_i, block8, 0x22)));
    if (!client->waitingForResponse(2, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS)) {
        munit_error("a new block did not replace a dropped stake proof request");
    }

    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_stake_empty_reply(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15072"));

    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    anchoredTx(c_i);
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x21)));

    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15072", c_i.get(), 1, 0));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));

    std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->setChainCommitment(TX_HEIGHT, modifier, frontier, 0));
    }
    munit_assert(client->waitingForResponse(1, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS));

    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_request_id = 1;
    response->m_coin_type = bsx::Coins::PART;
    response->m_request.m_watched_id = 1;
    response->m_jdata = nlohmann::json::parse(R"({"result": {"proofs": [], "count": 0}})");
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->processStakeProofs(response));
    }
    if (client->waitingForResponse(2, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS)) {
        munit_error("an empty stake proof reply was re-requested at once");
    }

    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_stake_rejection_backoff(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15073"));

    auto c_i = module.ci(bsx::Coins::PART);
    auto part_ci = std::dynamic_pointer_cast<bsx::part::Interface>(c_i);
    munit_assert(part_ci != nullptr);
    anchoredTx(c_i);
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    bsx::BlockIndex *block8 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x21));
    munit_assert(block8 != nullptr);

    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15073", c_i.get(), 1, 0));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));

    std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->setChainCommitment(TX_HEIGHT, modifier, frontier, 0));
    }
    munit_assert(client->waitingForResponse(1, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS));

    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_request_id = 1;
    response->m_coin_type = bsx::Coins::PART;
    response->m_request.m_watched_id = 1;
    response->m_jdata = nlohmann::json::parse(
        R"({"result": {"proofs": [{"height": 8, "coinstake": "00", "blocksig": "00", "merkle": []}]}})");
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 != c_i->processStakeProofs(response));
    }
    const bsx::part::StakeRejection rejection = part_ci->stakeRejection();
    munit_assert_int(rejection.height, ==, TX_HEIGHT + 1);
    munit_assert(rejection.block_hash == *block8->m_pblock_hash);
    munit_assert_false(rejection.reason.empty());

    bsx::BlockIndex *block9 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 2, childHeader(c_i, block8, 0x22));
    munit_assert(block9 != nullptr);
    if (client->waitingForResponse(2, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS)) {
        munit_error("a rejected stake proof was requested again on the next header");
    }

    module.m_time->m_offset += bsx::part::Interface::STAKE_REJECTION_RETRY_SECONDS + 1;
    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 3, childHeader(c_i, block9, 0x23)));
    const bool retried = client->waitingForResponse(2, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS);
    module.m_time->m_offset -= bsx::part::Interface::STAKE_REJECTION_RETRY_SECONDS + 1;
    munit_assert_true(retried);

    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_stake_proofs_for_a_replaced_block(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15077"));

    auto c_i = module.ci(bsx::Coins::PART);
    auto part_ci = std::dynamic_pointer_cast<bsx::part::Interface>(c_i);
    munit_assert(part_ci != nullptr);
    anchoredTx(c_i);
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    bsx::BlockIndex *block8 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x21));
    munit_assert(block8 != nullptr);

    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15077", c_i.get(), 1, 0));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));

    std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->setChainCommitment(TX_HEIGHT, modifier, frontier, 0));
    }
    munit_assert(client->waitingForResponse(1, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS));

    // A reorg replaces the block the proofs were asked for, before the reply lands
    bsx::BlockIndex *fork8 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x31));
    munit_assert(fork8 != nullptr);
    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 2, childHeader(c_i, fork8, 0x32)));
    munit_assert(*c_i->getBlockIndexAtHeight(TX_HEIGHT + 1)->m_pblock_hash ==
                 *fork8->m_pblock_hash);

    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_request_id = 1;
    response->m_coin_type = bsx::Coins::PART;
    response->m_request.m_watched_id = 1;
    response->m_jdata = nlohmann::json::parse(
        R"({"result": {"proofs": [{"height": 8, "coinstake": "00", "blocksig": "00", "merkle": []}]}})");
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->processStakeProofs(response));
    }

    const bsx::part::StakeRejection rejection = part_ci->stakeRejection();
    if (rejection.height >= 0) {
        munit_errorf("a proof for a replaced block was rejected: %s", rejection.reason.c_str());
    }
    if (!client->waitingForResponse(2, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS)) {
        munit_error("the proofs were not asked for again against the new chain");
    }

    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_stake_queued_reply_is_not_a_drop(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15075"));

    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    anchoredTx(c_i);
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    bsx::BlockIndex *block8 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x21));
    munit_assert(block8 != nullptr);

    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15075", c_i.get(), 1, 0));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));

    std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->setChainCommitment(TX_HEIGHT, modifier, frontier, 0));
    }
    munit_assert(client->waitingForResponse(1, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS));

    size_t message_id{0};
    {
        BSX_SCOPED_LOCK lock(client->m_mtx_req);
        for (const auto &entry : client->m_request_map) {
            if (entry.second.m_message_type == bsx::ElectrumMessageTypes::GET_STAKE_PROOFS) {
                message_id = entry.first;
            }
        }
    }
    munit_assert_size(message_id, !=, 0);

    nlohmann::json reply = nlohmann::json::parse(R"({"result": {"proofs": [], "count": 0}})");
    reply["id"] = message_id;
    munit_assert(0 == client->processMessage(reply));
    {
        BSX_SCOPED_LOCK lock(client->m_mtx_response);
        munit_assert_size(client->m_responses.size(), ==, 1);
    }

    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 2, childHeader(c_i, block8, 0x22)));
    if (client->waitingForResponse(2, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS)) {
        munit_error("a reply waiting to be processed was re-requested as a dropped one");
    }

    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_stake_status(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15074"));

    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    anchoredTx(c_i);
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    bsx::BlockIndex *block8 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x21));
    munit_assert(block8 != nullptr);

    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15074", c_i.get(), 1, 0));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));

    std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->setChainCommitment(TX_HEIGHT, modifier, frontier, 0));
    }
    nlohmann::json info;
    munit_assert(0 == module.getInfo(info));
    const nlohmann::json &part_before = info["coins"]["PART"];
    munit_assert_true(part_before.contains("verified_height"));
    munit_assert_int(part_before["verified_height"].get<int>(), ==, TX_HEIGHT);
    munit_assert_false(part_before.contains("stake_rejection"));

    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_request_id = 1;
    response->m_coin_type = bsx::Coins::PART;
    response->m_request.m_watched_id = 1;
    response->m_jdata = nlohmann::json::parse(
        R"({"result": {"proofs": [{"height": 8, "coinstake": "00", "blocksig": "00", "merkle": []}]}})");
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 != c_i->processStakeProofs(response));
    }
    info = nlohmann::json();
    munit_assert(0 == module.getInfo(info));
    const nlohmann::json &part_after = info["coins"]["PART"];
    munit_assert_int(part_after["verified_height"].get<int>(), ==, TX_HEIGHT);
    munit_assert_true(part_after.contains("stake_rejection"));
    const nlohmann::json &rejection = part_after["stake_rejection"];
    munit_assert_int(rejection["height"].get<int>(), ==, TX_HEIGHT + 1);
    const std::string block_hash = rejection["block_hash"].get<std::string>(),
                      block8_hash = block8->m_pblock_hash->ToString(),
                      server_host = rejection["server"].get<std::string>();
    munit_assert_string_equal(block_hash.c_str(), block8_hash.c_str());
    munit_assert_false(rejection["reason"].get<std::string>().empty());
    munit_assert_string_equal(server_host.c_str(), "127.0.0.1");
    munit_assert_int64(rejection["retry_time"].get<int64_t>(), ==,
                       rejection["time"].get<int64_t>() +
                           bsx::part::Interface::STAKE_REJECTION_RETRY_SECONDS);

    bsx::BlockIndex *fork8 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x31));
    munit_assert(fork8 != nullptr);
    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 2, childHeader(c_i, fork8, 0x32)));
    munit_assert(*c_i->getBlockIndexAtHeight(TX_HEIGHT + 1)->m_pblock_hash ==
                 *fork8->m_pblock_hash);
    info = nlohmann::json();
    munit_assert(0 == module.getInfo(info));
    if (info["coins"]["PART"].contains("stake_rejection")) {
        munit_error("a rejection of a block reorged away is still reported");
    }

    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_stake_state_index_reload(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    c_i->setVerifyStake(false);
    anchoredTx(c_i, /* with_parent */ false);
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    bsx::BlockIndex *block8 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x21));
    munit_assert(block8 != nullptr);
    bsx::BlockIndex *block9 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 2, childHeader(c_i, block8, 0x22));
    munit_assert(block9 != nullptr);

    const int verified_height = TX_HEIGHT + 2;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.setKVInt("part_stake_verified_height", verified_height));
        munit_assert(0 == module.setKVString("part_stake_modifier", std::string(64, '3')));
        munit_assert(0 == module.setKVString("part_stake_frontier", std::string(128, '4')));
        munit_assert(0 == module.setKVString("part_stake_hash",
                                             bsx::hex_str(block9->m_pblock_hash->begin(), 32)));
        munit_assert(0 == module.closeDB());
    }

    c_i.reset();
    module.finalise();
    munit_assert(0 == module.initialise(/* start_thread */ false));
    munit_assert(0 == module.addCi(bsx::Coins::PART));
    c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    c_i->m_height_lowest_active = TX_HEIGHT + 1;
    munit_assert(0 == c_i->loadBlockIndex());
    munit_assert_int(c_i->getChainHeight(), ==, verified_height);

    int64_t stored_height{-1};
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.getKVInt("part_stake_verified_height", stored_height));
        munit_assert(0 == module.closeDB());
    }
    if (stored_height != verified_height) {
        munit_errorf("reloading the header index overwrote the stored verified height %d with %d",
                     verified_height, (int)stored_height);
    }
    munit_assert_int(verifiedHeight(c_i), ==, verified_height);

    return MUNIT_OK;
}

static std::shared_ptr<bsx::BlockHeader> regtestHeader(std::shared_ptr<bsx::CoinInterface> c_i,
                                                       const uint256 *prev_hash, int height)
{
    std::vector<unsigned char> bytes(112, 0x11);
    if (prev_hash) {
        memcpy(bytes.data() + 4, prev_hash->begin(), 32);
    }
    const uint32_t time = PART_REGTEST_TARGETS[height][0], bits = PART_REGTEST_TARGETS[height][1];
    for (int i = 0; i < 4; i++) {
        bytes[100 + i] = (time >> (8 * i)) & 0xff;
        bytes[104 + i] = (bits >> (8 * i)) & 0xff;
    }
    auto header = c_i->getBlockHeader();
    munit_assert(112 == header->from_bytes(bytes.data(), bytes.size()));
    return header;
}

MunitResult test_stake_target_from_index(const MunitParameter params[],
                                         void *data) NO_THREAD_SAFETY_ANALYSIS;

MunitResult test_stake_target_from_index(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    auto part_ci = std::dynamic_pointer_cast<bsx::part::Interface>(c_i);
    munit_assert(part_ci != nullptr);

    std::vector<unsigned char> chain_work(32, 0x01);
    bsx::BlockIndex *anchor = c_i->newChainAnchorDBLock(TX_HEIGHT, uint256(chain_work.data(), 32),
                                                        regtestHeader(c_i, nullptr, TX_HEIGHT));
    munit_assert(anchor != nullptr);
    std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->setChainCommitment(TX_HEIGHT, modifier, frontier,
                                                  PART_REGTEST_TARGETS[TX_HEIGHT - 1][0]));
    }
    bsx::BlockIndex *block8 = c_i->newBlockHeaderDBLock(
        TX_HEIGHT + 1, regtestHeader(c_i, anchor->m_pblock_hash, TX_HEIGHT + 1));
    munit_assert(block8 != nullptr);
    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(
                     TX_HEIGHT + 2, regtestHeader(c_i, block8->m_pblock_hash, TX_HEIGHT + 2)));

    uint32_t bits{0};
    munit_assert_int(0, ==, part_ci->stakeTargetRequired(TX_HEIGHT + 1, bits));
    munit_assert_uint32(bits, ==, PART_REGTEST_TARGETS[TX_HEIGHT + 1][1]);
    munit_assert_int(0, ==, part_ci->stakeTargetRequired(TX_HEIGHT + 2, bits));
    munit_assert_uint32(bits, ==, PART_REGTEST_TARGETS[TX_HEIGHT + 2][1]);
    munit_assert_int(0, !=, part_ci->stakeTargetRequired(TX_HEIGHT + 4, bits));

    return MUNIT_OK;
}

MunitResult test_part_header_bits_follow_the_target(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i->verifiesStake());
    anchoredTx(c_i);
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    munit_assert(anchor != nullptr);
    if (!anchor->m_prev) {
        munit_error("the PART anchor did not link the parent the handshake carried");
    }

    if (c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x21, 0x1d00ffff))) {
        munit_error("a PART header with bits off the stake target was inserted");
    }
    munit_assert_int(c_i->getChainHeight(), ==, TX_HEIGHT);
    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x21)));

    return MUNIT_OK;
}

MunitResult test_stake_source_must_be_verified(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15086"));

    auto c_i = module.ci(bsx::Coins::PART);
    auto part_ci = std::dynamic_pointer_cast<bsx::part::Interface>(c_i);
    munit_assert(part_ci != nullptr);

    std::vector<unsigned char> coinstake_bytes, source_bytes;
    munit_assert(0 == bsx::decode_hex(coinstake_bytes, STAKE_COINSTAKE));
    munit_assert(0 == bsx::decode_hex(source_bytes, STAKE_SOURCE_TX));
    bsx::part::Transaction coinstake, source;
    munit_assert((int)coinstake_bytes.size() ==
                 coinstake.from_bytes(coinstake_bytes.data(), coinstake_bytes.size()));
    munit_assert((int)source_bytes.size() ==
                 source.from_bytes(source_bytes.data(), source_bytes.size()));
    unsigned char coinstake_txid[32], source_txid[32];
    munit_assert(0 == coinstake.getTxid(coinstake_txid, true));
    munit_assert(0 == source.getTxid(source_txid, true));

    anchoredTx(c_i);
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    std::vector<unsigned char> block8_bytes = childHeaderBytes(anchor, 0x21, stakeTarget(anchor));
    memcpy(block8_bytes.data() + 36, coinstake_txid, 32);
    bsx::BlockIndex *block8 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, headerFromBytes(c_i, block8_bytes));
    munit_assert(block8 != nullptr);
    std::vector<unsigned char> source_header = childHeaderBytes(block8, 0x22, stakeTarget(block8));
    memcpy(source_header.data() + 36, source_txid, 32);
    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 2, headerFromBytes(c_i, source_header)));

    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15086", c_i.get(), 1, 0));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));

    std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->setChainCommitment(TX_HEIGHT, modifier, frontier, 0));
    }
    munit_assert(client->waitingForResponse(1, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS));

    nlohmann::json kernel = {{"tx", STAKE_SOURCE_TX},
                             {"header", bsx::hex_str(source_header)},
                             {"merkle", nlohmann::json::array()},
                             {"height", TX_HEIGHT + 2},
                             {"pos", 0}};
    nlohmann::json proof = {{"height", TX_HEIGHT + 1},
                            {"coinstake", STAKE_COINSTAKE},
                            {"blocksig", "00"},
                            {"merkle", nlohmann::json::array()},
                            {"kernel", kernel}};
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_request_id = 1;
    response->m_coin_type = bsx::Coins::PART;
    response->m_request.m_watched_id = 1;
    response->m_jdata["result"]["proofs"] = nlohmann::json::array({proof});
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 != c_i->processStakeProofs(response));
    }
    const bsx::part::StakeRejection rejection = part_ci->stakeRejection();
    const std::string expect = "source block " + std::to_string(TX_HEIGHT + 2) + " not verified";
    munit_assert_string_equal(rejection.reason.c_str(), expect.c_str());
    munit_assert_int(verifiedHeight(c_i), ==, TX_HEIGHT);

    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_stake_header_times_on_acceptance(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i->verifiesStake());
    anchoredTx(c_i);
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    bsx::BlockIndex *block8 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x21));
    munit_assert(block8 != nullptr);
    munit_assert(nullptr ==
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 2, childHeader(c_i, block8, 0x20)));
    munit_assert(nullptr ==
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 2, childHeader(c_i, block8, 0x21)));
    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 2, childHeader(c_i, block8, 0x22)));
    return MUNIT_OK;
}

static std::map<int, std::vector<unsigned char>> storedPartRows() NO_THREAD_SAFETY_ANALYSIS;

static std::map<int, std::vector<unsigned char>> storedPartRows()
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    bsx::QueryOptions query_opts;
    query_opts.m_filters = {
        bsx::FilterData("block_height", bsx::ComparisonTypes::GT, (int64_t)TX_HEIGHT)};
    bsx::DBCursor cursor;
    munit_assert(0 == module.prepareBlockIndexQuery(cursor, bsx::Coins::PART, query_opts));
    std::map<int, std::vector<unsigned char>> rows;
    bsx::BlockIndexData bi_data;
    while (0 == module.stepBlockIndexQuery(cursor, bi_data)) {
        rows[bi_data.m_block_height] = bi_data.m_header_data;
    }
    module.closeCursor(cursor);
    module.closeDB();
    return rows;
}

static std::vector<unsigned char> headerBytesOf(bsx::BlockIndex *block_index)
{
    std::vector<unsigned char> bytes;
    munit_assert(block_index->m_header->to_bytes(bytes) > 0);
    return bytes;
}

MunitResult test_stake_failed_block_leaves_the_best_chain(const MunitParameter params[],
                                                          void *data) NO_THREAD_SAFETY_ANALYSIS
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15146"));
    auto c_i = module.ci(bsx::Coins::PART);
    auto part_ci = std::dynamic_pointer_cast<bsx::part::Interface>(c_i);
    munit_assert(part_ci != nullptr);

    // The real coinstake, its kernel moved to a RingCT output, which can't stake
    std::vector<unsigned char> coinstake_bytes, ringct_bytes;
    munit_assert(0 == bsx::decode_hex(coinstake_bytes, STAKE_COINSTAKE));
    munit_assert(0 == bsx::decode_hex(ringct_bytes, PART_RINGCT_TX));
    bsx::part::Transaction coinstake, ringct;
    munit_assert((int)coinstake_bytes.size() ==
                 coinstake.from_bytes(coinstake_bytes.data(), coinstake_bytes.size()));
    munit_assert((int)ringct_bytes.size() ==
                 ringct.from_bytes(ringct_bytes.data(), ringct_bytes.size()));
    int ringct_out = -1;
    for (size_t i = 0; i < ringct.m_vout.size() && ringct_out < 0; ++i) {
        if (ringct.m_vout[i]->type() != bsx::part::OutputTypes::STANDARD) {
            ringct_out = (int)i;
        }
    }
    munit_assert_int(ringct_out, >=, 0);
    unsigned char ringct_txid[32], coinstake_txid[32];
    munit_assert(0 == ringct.getTxid(ringct_txid, true));
    std::vector<unsigned char> ringct_display(ringct_txid, ringct_txid + 32);
    std::reverse(ringct_display.begin(), ringct_display.end());
    munit_assert(0 == coinstake.m_vin[0]->setPrevout(ringct_display, ringct_out));
    coinstake_bytes.clear();
    munit_assert(coinstake.to_bytes(coinstake_bytes) > 0);
    munit_assert(0 == coinstake.getTxid(coinstake_txid, true));

    anchoredTx(c_i);
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    std::vector<unsigned char> failing_bytes = childHeaderBytes(anchor, 0x21, stakeTarget(anchor));
    memcpy(failing_bytes.data() + 36, coinstake_txid, 32);
    bsx::BlockIndex *failing =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, headerFromBytes(c_i, failing_bytes));
    munit_assert(failing != nullptr);
    bsx::BlockIndex *failing9 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 2, childHeader(c_i, failing, 0x22));
    bsx::BlockIndex *other =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x31));
    munit_assert(failing9 != nullptr && other != nullptr);
    munit_assert(c_i->getBlockIndexAtHeight(TX_HEIGHT + 1) == failing);

    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15146", c_i.get(), 1, 0));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));
    std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 == c_i->setChainCommitment(TX_HEIGHT, modifier, frontier, 0));
    }
    munit_assert(client->waitingForResponse(1, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS));

    nlohmann::json kernel = {{"tx", PART_RINGCT_TX},
                             {"header", "00"},
                             {"merkle", nlohmann::json::array()},
                             {"height", TX_HEIGHT},
                             {"pos", 0}};
    nlohmann::json proof = {{"height", TX_HEIGHT + 1},
                            {"coinstake", bsx::hex_str(coinstake_bytes)},
                            {"blocksig", "00"},
                            {"merkle", nlohmann::json::array()},
                            {"kernel", kernel}};
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_request_id = 1;
    response->m_coin_type = bsx::Coins::PART;
    response->m_request.m_watched_id = 1;
    response->m_jdata["result"]["proofs"] = nlohmann::json::array({proof});
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert(0 != c_i->processStakeProofs(response));
    }
    const bsx::part::StakeRejection rejection = part_ci->stakeRejection();
    munit_assert_string_equal(rejection.reason.c_str(), "kernel output is not standard");
    munit_assert_true(rejection.invalid_block);
    munit_assert(c_i->getBlockIndexAtHeight(TX_HEIGHT + 1) == other);
    const auto rows = storedPartRows();
    munit_assert_size(rows.size(), ==, 1);
    munit_assert(rows.at(TX_HEIGHT + 1) == headerBytesOf(other));
    munit_assert_size(c_i->numFailedBlocks(), ==, 1);
    nlohmann::json ji;
    munit_assert(0 == module.getInfo(ji));
    munit_assert_int(ji["coins"]["PART"].value("failed_blocks", 0), ==, 1);
    munit_assert(client->waitingForResponse(2, bsx::ElectrumMessageTypes::GET_STAKE_PROOFS));

    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 3, childHeader(c_i, failing9, 0x23)));
    munit_assert(c_i->getBlockIndexAtHeight(TX_HEIGHT + 1) == other);

    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        c_i->assertDbLockHeld();
        munit_assert_int(0, ==, c_i->clearFailedBlocks());
    }
    munit_assert_size(c_i->numFailedBlocks(), ==, 0);
    munit_assert(c_i->getBlockIndexAtHeight(TX_HEIGHT + 1) == failing);

    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_confirm_best_chain_only(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    c_i->setVerifyStake(false);
    bsx::SwapTx anchored = anchoredTx(c_i);
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);

    bsx::BlockIndex *side8 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x21));
    munit_assert(side8 != nullptr);
    bsx::BlockIndex *best8 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x31));
    munit_assert(best8 != nullptr);
    bsx::BlockIndex *best9 =
        c_i->newBlockHeaderDBLock(TX_HEIGHT + 2, childHeader(c_i, best8, 0x32));
    munit_assert(best9 != nullptr);
    munit_assert(c_i->getBlockIndexAtHeight(TX_HEIGHT + 1) == best8);

    if (confirms(txInBlock(anchored, side8))) {
        munit_error("confirmed in a held block off the best chain");
    }
    munit_assert_true(confirms(txInBlock(anchored, best8)));

    munit_assert(nullptr ==
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 5, childHeader(c_i, best9, 0x33)));
    return MUNIT_OK;
}

static std::vector<unsigned char> payTo(unsigned char fill)
{
    std::vector<unsigned char> script = {0x00, 0x14};
    script.insert(script.end(), 20, fill);
    return script;
}

static std::vector<unsigned char>
legacyTx(const std::vector<std::pair<std::vector<unsigned char>, uint32_t>> &prevouts,
         const std::vector<unsigned char> &script, int64_t value)
{
    std::vector<unsigned char> tx = {0x02, 0x00, 0x00, 0x00, (unsigned char)prevouts.size()};
    for (const auto &[txid, n] : prevouts) {
        tx.insert(tx.end(), txid.rbegin(), txid.rend());
        for (int i = 0; i < 4; i++) {
            tx.push_back((n >> (8 * i)) & 0xff);
        }
        tx.push_back(0x00);
        tx.insert(tx.end(), 4, 0xff);
    }
    tx.push_back(0x01);
    for (int i = 0; i < 8; i++) {
        tx.push_back((value >> (8 * i)) & 0xff);
    }
    tx.push_back((unsigned char)script.size());
    tx.insert(tx.end(), script.begin(), script.end());
    tx.insert(tx.end(), 4, 0x00);
    return tx;
}

static std::vector<unsigned char> txidOf(std::shared_ptr<bsx::CoinInterface> c_i,
                                         std::vector<unsigned char> tx)
{
    std::vector<unsigned char> txid;
    munit_assert(0 == c_i->getTxid(txid, tx));
    return txid;
}

struct RefundFixture {
    std::vector<unsigned char> swap_id;
    std::vector<unsigned char> refund_script;
    std::vector<unsigned char> refund_txid;
};

static RefundFixture refundSwap(std::shared_ptr<bsx::CoinInterface> c_i) NO_THREAD_SAFETY_ANALYSIS
{
    RefundFixture f;
    f.swap_id.assign(28, 0x5a);
    f.refund_script = {0x00, 0x20};
    f.refund_script.insert(f.refund_script.end(), 32, 0x55);
    const auto refund =
        legacyTx({{std::vector<unsigned char>(32, 0x01), 0}}, f.refund_script, 100000);
    f.refund_txid = txidOf(c_i, refund);

    bsx::SwapInfo swap_info;
    swap_info.m_swap_id = f.swap_id;
    swap_info.m_coin_from = bsx::Coins::LTC;
    swap_info.m_initiating = true;
    swap_info.m_lock_refund_tx_a = refund;
    swap_info.m_lock_refund_spend_tx_a = legacyTx({{f.refund_txid, 0}}, payTo(0x66), 99000);
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    int64_t rowid;
    munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
    module.closeDB();
    return f;
}

static void watchScript(bsx::WatchedScript &ws) NO_THREAD_SAFETY_ANALYSIS
{
    munit_assert(0 == module.addWatchedScript(ws));
}

static bool watchingTx(const std::vector<unsigned char> &txid) NO_THREAD_SAFETY_ANALYSIS
{
    return module.findWatchedTx(txid) != nullptr;
}

static size_t watchedScripts()
{
    nlohmann::json ji;
    module.getMemStats(ji);
    return ji["watched_scripts"].get<size_t>();
}

static size_t rejectedSpenders()
{
    nlohmann::json ji;
    module.getMemStats(ji);
    return ji["rejected_spenders"].get<size_t>();
}

static void scanHistory(const bsx::WatchedScript &ws,
                        const nlohmann::json &entries) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    if (ws.m_tx_type == bsx::TxTypes::MERCY) {
        munit_assert(0 == module.processMercyHistory(ws, entries));
    } else {
        munit_assert(0 == module.processRefundSwipeHistory(ws, entries));
    }
}

static void fetchWatchedTx(const std::vector<unsigned char> &tx_data,
                           const std::vector<unsigned char> &txid) NO_THREAD_SAFETY_ANALYSIS
{
    const bsx::WatchedTxn *wtx = module.findWatchedTx(txid);
    munit_assert(wtx != nullptr);
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = wtx->m_coin_type;
    response->m_request.m_watched_id = wtx->m_watched_id;
    response->m_jdata = nlohmann::json{{"result", bsx::hex_str(tx_data)}};
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    module.processGetTransaction(response);
}

static bool haveSwapTx(const std::vector<unsigned char> &txid) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    bsx::SwapTx stx;
    const bool found = 0 == module.loadSwapTx(stx, {bsx::FilterData("txid", txid)});
    module.closeDB();
    return found;
}

static nlohmann::json historyOf(const std::vector<std::vector<unsigned char>> &txids)
{
    nlohmann::json entries = nlohmann::json::array();
    int height = 10;
    for (const auto &txid : txids) {
        entries.push_back({{"tx_hash", bsx::hex_str(txid)}, {"height", height++}});
    }
    return entries;
}

MunitResult test_swipe_must_spend_the_refund_output(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    auto c_i = module.ci(bsx::Coins::LTC);
    const RefundFixture f = refundSwap(c_i);

    bsx::WatchedScript ws;
    ws.m_coin_type = bsx::Coins::LTC;
    ws.m_tx_type = bsx::TxTypes::A_LOCK_REFUND_SWIPE;
    ws.m_expect_value = 100000;
    ws.m_swap_id = f.swap_id;
    ws.m_script = f.refund_script;
    watchScript(ws);
    const size_t scripts = watchedScripts();

    const auto dust = legacyTx({{std::vector<unsigned char>(32, 0x02), 0}}, f.refund_script, 1000);
    const auto swipe = legacyTx({{f.refund_txid, 0}}, payTo(0x77), 99500);
    const auto dust_txid = txidOf(c_i, dust);
    const auto swipe_txid = txidOf(c_i, swipe);
    const auto history = historyOf({f.refund_txid, dust_txid, swipe_txid});

    scanHistory(ws, history);
    fetchWatchedTx(dust, dust_txid);
    munit_assert_false(haveSwapTx(dust_txid));
    munit_assert_false(watchingTx(dust_txid));
    munit_assert_size(watchedScripts(), ==, scripts);
    munit_assert_size(rejectedSpenders(), ==, 1);

    scanHistory(ws, history);
    munit_assert_false(watchingTx(dust_txid));
    fetchWatchedTx(swipe, swipe_txid);
    munit_assert_true(haveSwapTx(swipe_txid));
    munit_assert_size(watchedScripts(), ==, scripts - 1);
    munit_assert_size(rejectedSpenders(), ==, 0);
    return MUNIT_OK;
}

MunitResult test_rejected_spenders_are_bounded(const MunitParameter params[],
                                               void *data) NO_THREAD_SAFETY_ANALYSIS
{
    const std::vector<unsigned char> swap_id(28, 0x5d);
    const size_t cap = ConfirmModule::m_max_rejected_spenders;
    const auto txid = [](size_t n) {
        std::vector<unsigned char> txid(32, 0x00);
        for (size_t i = 0; i < sizeof(n); ++i) {
            txid[i] = (n >> (8 * i)) & 0xff;
        }
        return txid;
    };
    for (size_t n = 0; n <= cap; ++n) {
        module.rejectSpender(swap_id, txid(n));
    }
    module.rejectSpender(swap_id, txid(cap));
    munit_assert_size(rejectedSpenders(), ==, cap);
    munit_assert_false(module.isRejectedSpender(swap_id, txid(0)));
    munit_assert_true(module.isRejectedSpender(swap_id, txid(1)));
    munit_assert_true(module.isRejectedSpender(swap_id, txid(cap)));
    munit_assert_false(module.isRejectedSpender(std::vector<unsigned char>(28, 0x5e), txid(1)));

    munit_assert(0 == module.deactivateSwap(swap_id));
    munit_assert_size(rejectedSpenders(), ==, 0);
    return MUNIT_OK;
}

MunitResult test_mercy_must_spend_the_swipe_payout(const MunitParameter params[],
                                                   void *data) NO_THREAD_SAFETY_ANALYSIS
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    auto c_i = module.ci(bsx::Coins::LTC);
    const RefundFixture f = refundSwap(c_i);

    const auto swipe = legacyTx({{f.refund_txid, 0}}, payTo(0x77), 99500);
    const auto swipe_txid = txidOf(c_i, swipe);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        bsx::SwapTx stx;
        stx.m_swap_id = f.swap_id;
        stx.m_coin_type = bsx::Coins::LTC;
        stx.m_tx_type = bsx::TxTypes::A_LOCK_REFUND_SWIPE;
        stx.m_txid = swipe_txid;
        stx.m_tx_data = swipe;
        stx.m_state = bsx::TxStates::CONFIRMED;
        int64_t rowid;
        munit_assert(0 == module.saveSwapTx(rowid, stx));
        module.closeDB();
    }

    bsx::WatchedScript ws;
    ws.m_coin_type = bsx::Coins::LTC;
    ws.m_tx_type = bsx::TxTypes::MERCY;
    ws.m_expect_value = 99500;
    ws.m_swap_id = f.swap_id;
    ws.m_script = payTo(0x77);
    watchScript(ws);
    const size_t scripts = watchedScripts();

    const auto dust = legacyTx({{std::vector<unsigned char>(32, 0x03), 0}}, payTo(0x77), 1000);
    const auto mercy = legacyTx({{swipe_txid, 0}}, payTo(0x88), 99000);
    const auto dust_txid = txidOf(c_i, dust);
    const auto mercy_txid = txidOf(c_i, mercy);
    const auto history = historyOf({swipe_txid, dust_txid, mercy_txid});

    scanHistory(ws, history);
    fetchWatchedTx(dust, dust_txid);
    munit_assert_false(haveSwapTx(dust_txid));
    munit_assert_size(watchedScripts(), ==, scripts);

    scanHistory(ws, history);
    fetchWatchedTx(mercy, mercy_txid);
    munit_assert_true(haveSwapTx(mercy_txid));
    munit_assert_size(watchedScripts(), ==, scripts - 1);
    return MUNIT_OK;
}

static bsx::SwapTx refundTx(const std::vector<unsigned char> &swap_id, int tx_type,
                            unsigned char fill, int state)
{
    bsx::SwapTx stx;
    stx.m_swap_id = swap_id;
    stx.m_coin_type = bsx::Coins::PART;
    stx.m_tx_type = tx_type;
    stx.m_txid.assign(32, fill);
    stx.m_block_height = 1;
    stx.m_state = state;
    return stx;
}

static std::vector<bsx::Action>
loadActions(const std::vector<unsigned char> &swap_id) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    std::vector<bsx::Action> actions;
    munit_assert(0 == module.getActions(actions, {bsx::FilterData("linked_id", swap_id)}));
    module.closeDB();
    return actions;
}

static void confirmRow(bsx::SwapTx row) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    row.m_state = bsx::TxStates::CONFIRMED;
    std::vector<std::string> fields = {"state"};
    munit_assert(0 == module.updateSwapTx(row, &fields));
    module.closeDB();
}

static std::shared_ptr<bsx::ElectrumClient> anchoredPartClient(const char *port)
{
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);

    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise(std::string("tcp://127.0.0.1:") + port, c_i.get(), 1, 0));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));
    return client;
}

static int64_t queueAction(const bsx::SwapInfo &swap_info, const std::vector<bsx::SwapTx> &rows,
                           int action_type) NO_THREAD_SAFETY_ANALYSIS
{
    const auto &swap_id = swap_info.m_swap_id;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        int64_t rowid;
        munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
        for (const auto &row : rows) {
            munit_assert(0 == module.saveSwapTx(rowid, row));
        }
        bsx::Action action;
        action.m_linked_type = bsx::Concepts::SWAP;
        action.m_linked_id = swap_id;
        action.m_action_type = action_type;
        action.m_created_at = module.getTime();
        action.m_trigger_at = action.m_created_at;
        munit_assert(0 == module.saveAction(rowid, action));
        module.closeDB();
    }
    munit_assert_size(loadActions(swap_id).size(), ==, 1);
    return loadActions(swap_id)[0].m_action_id;
}

static void checkResubmitsUntilConfirmed(const char *port, int action_type,
                                         const bsx::SwapInfo &swap_info,
                                         const std::vector<bsx::SwapTx> &rows,
                                         const bsx::SwapTx &confirm) NO_THREAD_SAFETY_ANALYSIS
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start(port));
    auto client = anchoredPartClient(port);

    const auto &swap_id = swap_info.m_swap_id;
    const int64_t action_id = queueAction(swap_info, rows, action_type);
    const auto submitted = [&]() {
        return client->waitingForResponse(action_id,
                                          bsx::ElectrumMessageTypes::BROADCAST_TRANSACTION);
    };

    const int64_t now = module.getTime();
    munit_assert(0 == module.checkActions(now));
    munit_assert(submitted());
    const int64_t retry_at = loadActions(swap_id)[0].m_trigger_at;
    munit_assert_int64(retry_at, >=, now + module.m_settings.m_retry_submit_delay);

    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = bsx::Coins::PART;
    response->m_request.m_message_type = bsx::ElectrumMessageTypes::BROADCAST_TRANSACTION;
    response->m_request.m_watched_id = action_id;
    response->m_request.m_txid.assign(32, 0x40);
    response->m_jdata =
        nlohmann::json{{"result", bsx::hex_str(std::vector<unsigned char>(32, 0x41))}};
    module.processElectrumResponse(response);
    munit_assert_false(watchingTx(std::vector<unsigned char>(32, 0x41)));
    response->m_jdata =
        nlohmann::json{{"result", bsx::hex_str(std::vector<unsigned char>(32, 0x40))}};
    module.processElectrumResponse(response);
    munit_assert_size(loadActions(swap_id).size(), ==, 1);

    client->update(module.getTime() + 1000);
    munit_assert_false(submitted());
    munit_assert(0 == module.checkActions(retry_at - 1));
    munit_assert_false(submitted());
    munit_assert(0 == module.checkActions(retry_at));
    munit_assert(submitted());

    confirmRow(confirm);
    munit_assert(0 == module.checkActions(loadActions(swap_id)[0].m_trigger_at));
    munit_assert_size(loadActions(swap_id).size(), ==, 0);

    client->stop();
    server.stop();
}

static bsx::SwapInfo refundSwapInfo(bool initiating)
{
    bsx::SwapInfo swap_info;
    swap_info.m_swap_id.assign(28, 0x5b);
    swap_info.m_coin_from = bsx::Coins::PART;
    swap_info.m_initiating = initiating;
    swap_info.m_participating = !initiating;
    return swap_info;
}

static std::vector<unsigned char> partSpend(const std::vector<unsigned char> &prevout_txid)
{
    auto tx = module.ci(bsx::Coins::PART)->getTransaction();
    auto input = tx->makeInput();
    munit_assert(0 == input->setPrevout(prevout_txid, 0));
    tx->m_vin.push_back(std::move(input));
    std::vector<unsigned char> bytes;
    munit_assert(0 < tx->to_bytes(bytes));
    return bytes;
}

MunitResult test_refund_spend_resubmits_until_confirmed(const MunitParameter params[], void *data)
{
    bsx::SwapInfo swap_info = refundSwapInfo(/* initiating */ true);
    swap_info.m_lock_refund_spend_tx_a = partSpend(std::vector<unsigned char>(32, 0x31));
    const auto &swap_id = swap_info.m_swap_id;
    const bsx::SwapTx spend =
        refundTx(swap_id, bsx::TxTypes::A_LOCK_REFUND_SPEND, 0x32, bsx::TxStates::IN_CHAIN);
    checkResubmitsUntilConfirmed(
        "15081", bsx::ActionTypes::SEND_LOCK_TXA_REFUND_SPEND_TX, swap_info,
        {refundTx(swap_id, bsx::TxTypes::A_LOCK_REFUND, 0x31, bsx::TxStates::CONFIRMED), spend},
        spend);
    return MUNIT_OK;
}

MunitResult test_refund_resubmits_until_confirmed(const MunitParameter params[], void *data)
{
    bsx::SwapInfo swap_info = refundSwapInfo(/* initiating */ true);
    swap_info.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_BLOCKS;
    swap_info.m_lock_time_1 = 1;
    auto tx = module.ci(bsx::Coins::PART)->getTransaction();
    auto input = tx->makeInput();
    munit_assert(0 == input->setPrevout(std::vector<unsigned char>(32, 0x30), 0));
    tx->m_vin.push_back(std::move(input));
    munit_assert(0 < tx->to_bytes(swap_info.m_lock_refund_tx_a));
    const auto &swap_id = swap_info.m_swap_id;
    const bsx::SwapTx refund =
        refundTx(swap_id, bsx::TxTypes::A_LOCK_REFUND, 0x31, bsx::TxStates::IN_CHAIN);
    checkResubmitsUntilConfirmed(
        "15082", bsx::ActionTypes::SEND_LOCK_TXA_REFUND_TX, swap_info,
        {refundTx(swap_id, bsx::TxTypes::A_LOCK, 0x30, bsx::TxStates::CONFIRMED), refund}, refund);
    return MUNIT_OK;
}

MunitResult test_lock_spend_resubmits_until_confirmed(const MunitParameter params[], void *data)
{
    const bsx::SwapInfo swap_info = refundSwapInfo(/* initiating */ false);
    bsx::SwapTx spend =
        refundTx(swap_info.m_swap_id, bsx::TxTypes::A_LOCK_SPEND, 0x34, bsx::TxStates::PUBLISHED);
    spend.m_tx_data = {0x01, 0x02, 0x03};
    checkResubmitsUntilConfirmed("15087", bsx::ActionTypes::SEND_LOCK_TXA_SPEND_TX, swap_info,
                                 {spend}, spend);
    return MUNIT_OK;
}

MunitResult test_lock_spend_resubmits_until_refund_confirmed(const MunitParameter params[],
                                                             void *data)
{
    const bsx::SwapInfo swap_info = refundSwapInfo(/* initiating */ false);
    const auto &swap_id = swap_info.m_swap_id;
    bsx::SwapTx spend =
        refundTx(swap_id, bsx::TxTypes::A_LOCK_SPEND, 0x34, bsx::TxStates::PUBLISHED);
    spend.m_tx_data = {0x01, 0x02, 0x03};
    const bsx::SwapTx refund =
        refundTx(swap_id, bsx::TxTypes::A_LOCK_REFUND, 0x31, bsx::TxStates::IN_CHAIN);
    checkResubmitsUntilConfirmed("15088", bsx::ActionTypes::SEND_LOCK_TXA_SPEND_TX, swap_info,
                                 {spend, refund}, refund);
    return MUNIT_OK;
}

MunitResult test_follower_sends_no_refund_after_its_lock_spend(const MunitParameter params[],
                                                               void *data)
{
    const bsx::SwapInfo swap_info = refundSwapInfo(/* initiating */ false);
    const auto &swap_id = swap_info.m_swap_id;
    for (const int spend_state : {bsx::TxStates::PUBLISHING, bsx::TxStates::PUBLISHED}) {
        queueAction(swap_info,
                    {refundTx(swap_id, bsx::TxTypes::A_LOCK, 0x30, bsx::TxStates::CONFIRMED),
                     refundTx(swap_id, bsx::TxTypes::A_LOCK_SPEND, 0x34, spend_state)},
                    bsx::ActionTypes::SEND_LOCK_TXA_REFUND_TX);
        munit_assert(0 == module.checkActions(module.getTime()));
        munit_assert_size(loadActions(swap_id).size(), ==, 0);
    }
    return MUNIT_OK;
}

static bsx::SwapInfo swipeSwapInfo(int lock_time_2)
{
    bsx::SwapInfo swap_info = refundSwapInfo(/* initiating */ false);
    swap_info.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_BLOCKS;
    swap_info.m_lock_time_2 = lock_time_2;
    return swap_info;
}

static std::vector<bsx::SwapTx> swipeRows(const std::vector<unsigned char> &swap_id)
{
    bsx::SwapTx swipe =
        refundTx(swap_id, bsx::TxTypes::A_LOCK_REFUND_SWIPE, 0x33, bsx::TxStates::IN_MEMPOOL);
    swipe.m_tx_data = {0x01, 0x02, 0x03};
    return {refundTx(swap_id, bsx::TxTypes::A_LOCK_REFUND_SPEND, 0x32, bsx::TxStates::IN_CHAIN),
            swipe, refundTx(swap_id, bsx::TxTypes::A_LOCK_REFUND, 0x31, bsx::TxStates::CONFIRMED)};
}

MunitResult test_swipe_resubmits_until_confirmed(const MunitParameter params[], void *data)
{
    const bsx::SwapInfo swap_info = swipeSwapInfo(/* lock_time_2 */ 1);
    const auto rows = swipeRows(swap_info.m_swap_id);
    checkResubmitsUntilConfirmed("15083", bsx::ActionTypes::SEND_LOCK_TXA_REFUND_SWIPE_TX,
                                 swap_info, rows, rows[1]);
    return MUNIT_OK;
}

MunitResult test_swipe_resubmits_until_refund_spend_confirmed(const MunitParameter params[],
                                                              void *data)
{
    const bsx::SwapInfo swap_info = swipeSwapInfo(/* lock_time_2 */ 1);
    const auto rows = swipeRows(swap_info.m_swap_id);
    checkResubmitsUntilConfirmed("15084", bsx::ActionTypes::SEND_LOCK_TXA_REFUND_SWIPE_TX,
                                 swap_info, rows, rows[0]);
    return MUNIT_OK;
}

MunitResult test_swipe_waits_for_lock_time_2(const MunitParameter params[],
                                             void *data) NO_THREAD_SAFETY_ANALYSIS
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15085"));
    auto client = anchoredPartClient("15085");

    const bsx::SwapInfo swap_info = swipeSwapInfo(/* lock_time_2 */ TX_HEIGHT);
    const auto &swap_id = swap_info.m_swap_id;
    const int64_t action_id =
        queueAction(swap_info, swipeRows(swap_id), bsx::ActionTypes::SEND_LOCK_TXA_REFUND_SWIPE_TX);
    const auto submitted = [&]() {
        return client->waitingForResponse(action_id,
                                          bsx::ElectrumMessageTypes::BROADCAST_TRANSACTION);
    };

    munit_assert(0 == module.checkActions(module.getTime()));
    munit_assert_false(submitted());
    auto actions = loadActions(swap_id);
    munit_assert_size(actions.size(), ==, 1);
    munit_assert_int(actions[0].m_num_tries, ==, 1);

    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(
                     TX_HEIGHT + 1, childHeader(c_i, c_i->getBlockIndexAtHeight(TX_HEIGHT), 0x21)));
    munit_assert(0 == module.checkActions(actions[0].m_trigger_at));
    munit_assert(submitted());

    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_follower_swipes_only_with_lock_b(const MunitParameter params[],
                                                  void *data) NO_THREAD_SAFETY_ANALYSIS
{
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    module.m_signing_key.assign(32, 0x01);
    module.m_settings.m_altruistic = false;

    const auto swipes = [&](unsigned char tag, int lock_b_state, bool recovered, bool setting) {
        module.m_settings.m_swipe_only_with_lock_b = setting;
        bsx::SwapInfo swap_info = swipeSwapInfo(/* lock_time_2 */ 1);
        swap_info.m_swap_id.assign(28, tag);
        swap_info.m_state = bsx::SwapStates::SCRIPT_COIN_LOCK_PREREFUND;
        swap_info.m_fee_rate_from = 1000;
        swap_info.m_Kal.assign(33, 0x02);
        swap_info.m_Kaf.assign(33, 0x03);
        swap_info.m_script_to = payTo(0x66);
        auto refund_tx = c_i->getTransaction();
        auto input = refund_tx->makeInput();
        munit_assert(0 == input->setPrevout(std::vector<unsigned char>(32, 0x30), 0));
        refund_tx->m_vin.push_back(std::move(input));
        auto output = refund_tx->makeOutput();
        output->setValue(100000);
        refund_tx->m_vout.push_back(std::move(output));
        munit_assert(0 < refund_tx->to_bytes(swap_info.m_lock_refund_tx_a));

        const auto &swap_id = swap_info.m_swap_id;
        std::vector<bsx::SwapTx> rows = {
            refundTx(swap_id, bsx::TxTypes::A_LOCK_REFUND, tag, bsx::TxStates::CONFIRMED)};
        if (lock_b_state != 0) {
            rows.push_back(refundTx(swap_id, bsx::TxTypes::B_LOCK, tag + 1, lock_b_state));
        }
        queueAction(swap_info, rows, bsx::ActionTypes::SEND_LOCK_TXA_REFUND_SWIPE_TX);
        if (recovered) {
            BSX_SCOPED_LOCK lock(module.m_mtx_db);
            munit_assert(0 == module.openDB());
            munit_assert(0 == module.logEvent(swap_id, bsx::EventLogTypes::SWAP_RECOVERED));
            module.closeDB();
        }
        munit_assert(0 == module.checkActions(module.getTime()));

        bsx::SwapInfo stored;
        bsx::SwapTx swipe;
        {
            BSX_SCOPED_LOCK lock(module.m_mtx_db);
            munit_assert(0 == module.openDB());
            munit_assert(0 == module.loadSwapInfo(stored, swap_id));
            const int rv = module.loadSwapTx(
                swipe, {bsx::FilterData("swap_id", swap_id),
                        bsx::FilterData("tx_type", int(bsx::TxTypes::A_LOCK_REFUND_SWIPE))});
            module.closeDB();
            if (rv == 0) {
                munit_assert_int(stored.m_state, ==, bsx::SwapStates::SCRIPT_COIN_LOCK_PREREFUND);
                munit_assert_size(swipe.m_tx_data.size(), >, 0);
                return true;
            }
        }
        munit_assert_int(stored.m_state, ==, bsx::SwapStates::FAILED_NOTHING_TO_RECOVER);
        size_t deactivates = 0;
        for (const auto &action : loadActions(swap_id)) {
            deactivates += action.m_action_type == bsx::ActionTypes::DEACTIVATE_SWAP;
        }
        munit_assert_size(deactivates, ==, 1);
        munit_assert(0 == module.checkActions(module.getTime()));
        for (const auto &action : loadActions(swap_id)) {
            munit_assert_int(action.m_action_type, ==, bsx::ActionTypes::SEND_SWAP_ENDED);
        }
        return false;
    };

    munit_assert_false(swipes(0x61, /* no row */ 0, /* recovered */ false, true));
    // Signed ahead, never sent
    munit_assert_false(swipes(0x63, bsx::TxStates::CREATED, false, true));
    munit_assert_true(swipes(0x65, bsx::TxStates::PUBLISHING, false, true));
    // The app before the restore may have sent one
    munit_assert_true(swipes(0x67, 0, /* recovered */ true, true));
    munit_assert_true(swipes(0x69, 0, false, /* setting */ false));

    module.m_signing_key.clear();
    module.m_settings.m_altruistic = true;
    module.m_settings.m_swipe_only_with_lock_b = true;
    return MUNIT_OK;
}

static bsx::SwapTx savedMempoolTx(unsigned char fill) NO_THREAD_SAFETY_ANALYSIS
{
    bsx::SwapTx stx = refundTx(std::vector<unsigned char>(28, 0x5c), bsx::TxTypes::ITX_PRE_FUNDED,
                               fill, bsx::TxStates::IN_MEMPOOL);
    stx.m_block_height = -1;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    int64_t rowid;
    munit_assert(0 == module.saveSwapTx(rowid, stx));
    module.closeDB();
    return stx;
}

static int rowState(const std::vector<unsigned char> &txid) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    bsx::SwapTx stx;
    munit_assert(0 == module.loadSwapTx(stx, {bsx::FilterData("txid", txid)}));
    module.closeDB();
    return stx.m_state;
}

static int fetchedInBlock(const bsx::WatchedTxn &wtx,
                          const std::vector<unsigned char> &block_hash) NO_THREAD_SAFETY_ANALYSIS
{
    nlohmann::json jdata = {{"txid", bsx::hex_str(wtx.m_txid)}};
    if (!block_hash.empty()) {
        jdata["blockhash"] = bsx::hex_str(block_hash);
    }
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        module.updateWatchedTx(wtx, jdata);
    }
    return rowState(wtx.m_txid);
}

static int historyAtHeight(const bsx::WatchedTxn &wtx, int height) NO_THREAD_SAFETY_ANALYSIS
{
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = wtx.m_coin_type;
    response->m_request.m_watched_id = module.findWatchedTx(wtx.m_txid)->m_watched_id;
    nlohmann::json entry = {{"tx_hash", bsx::hex_str(wtx.m_txid)}, {"height", height}};
    response->m_jdata = nlohmann::json{{"result", nlohmann::json::array({entry})}};
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.processGetHistory(response));
    }
    return rowState(wtx.m_txid);
}

static int utxoAtHeight(bsx::WatchedScript &ws, const std::vector<unsigned char> &txid,
                        int height) NO_THREAD_SAFETY_ANALYSIS
{
    nlohmann::json utxo = {{"tx_hash", bsx::hex_str(txid)},
                           {"height", height},
                           {"value", ws.m_expect_value},
                           {"tx_pos", 0}};
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.updateWatchedScript(ws, utxo));
    }
    return rowState(txid);
}

MunitResult test_in_chain_follows_the_best_chain(const MunitParameter params[],
                                                 void *data) NO_THREAD_SAFETY_ANALYSIS
{
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    const std::vector<unsigned char> anchor_hash = anchoredTx(c_i).m_block_hash;
    const int above_tip = TX_HEIGHT + 2;

    const bsx::SwapTx fetched = savedMempoolTx(0x61);
    bsx::WatchedTxn wtx;
    wtx.m_coin_type = bsx::Coins::PART;
    wtx.m_tx_type = fetched.m_tx_type;
    wtx.m_swap_id = fetched.m_swap_id;
    wtx.m_txid = fetched.m_txid;
    munit_assert_int(fetchedInBlock(wtx, std::vector<unsigned char>(32, 0x77)), ==,
                     bsx::TxStates::IN_MEMPOOL);
    munit_assert_int(fetchedInBlock(wtx, anchor_hash), ==, bsx::TxStates::IN_CHAIN);
    // One server's reply can't take away a block still on our best chain
    munit_assert_int(fetchedInBlock(wtx, {}), ==, bsx::TxStates::IN_CHAIN);

    wtx.m_txid = savedMempoolTx(0x62).m_txid;
    munit_assert(0 == module.addWatchedTransaction(wtx));
    munit_assert_int(historyAtHeight(wtx, above_tip), ==, bsx::TxStates::IN_MEMPOOL);
    munit_assert_int(historyAtHeight(wtx, TX_HEIGHT), ==, bsx::TxStates::IN_CHAIN);
    munit_assert_int(historyAtHeight(wtx, 0), ==, bsx::TxStates::IN_CHAIN);

    bsx::WatchedScript ws;
    ws.m_coin_type = bsx::Coins::PART;
    ws.m_tx_type = bsx::TxTypes::ITX_PRE_FUNDED;
    ws.m_expect_value = 1000;
    ws.m_swap_id = fetched.m_swap_id;
    ws.m_script = payTo(0x78);
    const std::vector<unsigned char> utxo_txid(32, 0x63);
    munit_assert_int(utxoAtHeight(ws, utxo_txid, above_tip), ==, bsx::TxStates::IN_MEMPOOL);
    munit_assert_int(utxoAtHeight(ws, utxo_txid, TX_HEIGHT), ==, bsx::TxStates::IN_CHAIN);
    munit_assert_int(utxoAtHeight(ws, utxo_txid, 0), ==, bsx::TxStates::IN_MEMPOOL);
    return MUNIT_OK;
}

static bsx::BlockIndex *timedChild(std::shared_ptr<bsx::CoinInterface> c_i, bsx::BlockIndex *parent,
                                   uint32_t block_time)
{
    std::vector<unsigned char> bytes =
        childHeaderBytes(parent, (unsigned char)parent->m_height, stakeTarget(parent));
    for (int i = 0; i < 4; i++) {
        bytes[100 + i] = (block_time >> (8 * i)) & 0xff;
    }
    bsx::BlockIndex *block_index =
        c_i->newBlockHeaderDBLock(parent->m_height + 1, headerFromBytes(c_i, bytes));
    munit_assert(block_index != nullptr);
    return block_index;
}

static void lockBConfirmed(const bsx::SwapTx &stx) NO_THREAD_SAFETY_ANALYSIS;

static void lockBConfirmed(const bsx::SwapTx &stx)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.swapLockBTxConfirmed(stx));
    munit_assert(0 == module.closeDB());
}

MunitResult test_lock_margins(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    bsx::BlockIndex *tip = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    const uint32_t anchor_time = tip->getBlockTime();
    // The lowest lock whose median time has all its headers
    const int lock_height = TX_HEIGHT + 10;
    for (int i = 1; i <= 24; i++) {
        tip = timedChild(c_i, tip, anchor_time + 600 * i);
    }
    const int64_t clock_offset = module.m_time->m_offset;
    module.m_time->m_offset += c_i->getMedianChainTimePast() - 60 - module.getTime();

    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15076"));
    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15076", c_i.get(), 1, 0));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));
    c_i->setServerTipHeight(client->m_client_id, tip->m_height);

    const int lock_time_1 = 3 * 60 * 60;
    uint32_t lock_sequence{0};
    std::string str_error;
    munit_assert(0 == c_i->getExpectedSequence(lock_sequence, bsx::TxLockTypes::SEQUENCE_LOCK_TIME,
                                               lock_time_1, str_error));
    int lock_value{0};
    c_i->decodeSequence(lock_value, lock_sequence);

    auto save_tx = [](const bsx::SwapId &swap_id, int tx_type, int state, int height) {
        bsx::SwapTx stx;
        stx.m_swap_id = swap_id;
        stx.m_coin_type = bsx::Coins::PART;
        stx.m_tx_type = tx_type;
        stx.m_state = state;
        stx.m_txid.assign(32, (unsigned char)(swap_id.back() * 8 + tx_type));
        stx.m_block_height = height;
        int64_t rowid;
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.saveSwapTx(rowid, stx));
        munit_assert(0 == module.closeDB());
    };
    auto save_swap = [&](unsigned char n, bool initiating, int state, int lock_a_height,
                         int refund_state, int spend_state = bsx::TxStates::CREATED,
                         const std::vector<unsigned char> &fee_outputs = {}) {
        bsx::SwapInfo swap_info;
        swap_info.m_swap_id.assign(28, 0);
        swap_info.m_swap_id.back() = n;
        swap_info.m_state = state;
        swap_info.m_initiating = initiating;
        swap_info.m_participating = !initiating;
        swap_info.m_coin_from = bsx::Coins::PART;
        swap_info.m_amount_to = 1000;
        swap_info.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
        swap_info.m_lock_time_1 = lock_time_1;
        swap_info.m_offer_id = swap_info.m_swap_id;
        swap_info.m_coin_to = bsx::Coins::PART;
        {
            bsx::OfferData offer;
            offer.m_offer_id = swap_info.m_offer_id;
            offer.m_request_id = swap_info.m_offer_id;
            offer.m_fee_outputs = fee_outputs;
            BSX_SCOPED_LOCK lock(module.m_mtx_db);
            munit_assert(0 == module.openDB());
            munit_assert(0 == module.saveOffer(offer));
            munit_assert(0 == module.closeDB());
        }
        int64_t rowid;
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
        munit_assert(0 == module.closeDB());
        save_tx(swap_info.m_swap_id, bsx::TxTypes::A_LOCK, bsx::TxStates::CONFIRMED, lock_a_height);
        save_tx(swap_info.m_swap_id, bsx::TxTypes::A_LOCK_REFUND, refund_state, 0);
        if (!initiating) {
            save_tx(swap_info.m_swap_id, bsx::TxTypes::A_LOCK_SPEND, spend_state, 0);
        }
        return swap_info;
    };
    auto state_of = [](const bsx::SwapInfo &swap_info) {
        bsx::SwapInfo loaded;
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.loadSwapInfo(loaded, swap_info.m_swap_id));
        munit_assert(0 == module.closeDB());
        return loaded.m_state;
    };
    auto events = [](const bsx::SwapInfo &swap_info, int event_type) {
        int64_t num_events{0};
        std::vector<bsx::FilterData> filters = {bsx::FilterData("swap_id", swap_info.m_swap_id),
                                                bsx::FilterData("event_type", event_type)};
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.countEvents(num_events, filters));
        munit_assert(0 == module.closeDB());
        return num_events;
    };
    auto spend = [](const bsx::SwapInfo &swap_info) {
        bsx::Action action;
        action.m_linked_id = swap_info.m_swap_id;
        action.m_action_type = bsx::ActionTypes::SEND_LOCK_TXA_SPEND_TX;
        return module.sendSwapLockASpendTx(action);
    };
    const int locked = bsx::SwapStates::NOSCRIPT_COIN_LOCKED;
    const int released = bsx::SwapStates::SCRIPT_COIN_LOCK_RELEASED;

    bsx::SwapInfo clear = save_swap(1, true, locked, lock_height, bsx::TxStates::CREATED);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        int64_t remaining{0};
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.lockARefundRemaining(remaining, clear));
        munit_assert(0 == module.closeDB());
        // The tip's median is 15 blocks after the one lock tx a's lock counts from
        munit_assert_int64(remaining, ==, lock_value - 15 * 600);

        // The time shown is the last at which the release still goes out
        const int margin = (int)remaining - 10;
        const int64_t gives_up_at = c_i->getMedianChainTimePast() + remaining - margin;
        const int64_t offset = module.m_time->m_offset;
        for (const bool after : {false, true}) {
            module.m_time->m_offset += gives_up_at + (after ? 1 : 0) - module.getTime();
            bool close{false};
            munit_assert(0 == module.openDB());
            munit_assert(0 == module.lockARefundClose(close, clear, margin));
            munit_assert(0 == module.closeDB());
            munit_assert(close == after);
        }
        module.m_time->m_offset = offset;
    }
    nlohmann::json clear_info;
    munit_assert(0 == module.getSwapInfo(clear_info, clear.m_swap_id, false));
    munit_assert(clear_info["gives_up_at"] ==
                 bsx::unix_to_iso(c_i->getMedianChainTimePast() + lock_value - 15 * 600 -
                                  module.m_settings.m_sc_lock_release_min_margin));

    module.m_sent.clear();
    module.m_settings.m_sc_lock_release_min_margin = 600;
    module.sendSwapLockARelease(clear.m_swap_id);
    munit_assert_int(state_of(clear), ==, released);
    munit_assert_size(module.m_sent.size(), ==, 1);

    module.m_settings.m_sc_lock_release_min_margin = 3600;
    bsx::SwapInfo close = save_swap(2, true, locked, lock_height, bsx::TxStates::CREATED);
    module.sendSwapLockARelease(close.m_swap_id);
    munit_assert_int(state_of(close), ==, locked);
    munit_assert_int64(events(close, bsx::EventLogTypes::LOCK_RELEASE_ABANDONED_LOCK_CLOSE), ==, 1);

    module.m_settings.m_sc_lock_release_min_margin = 600;
    bsx::SwapInfo unknown = save_swap(3, true, locked, TX_HEIGHT - 3, bsx::TxStates::CREATED);
    munit_assert_int(module.sendSwapLockARelease(unknown.m_swap_id), ==, bsx::ReturnTypes::RETRY);
    munit_assert_int(state_of(unknown), ==, locked);
    munit_assert_int64(events(unknown, bsx::EventLogTypes::LOCK_RELEASE_ABANDONED_LOCK_CLOSE), ==,
                       0);

    c_i->setServerTipHeight(client->m_client_id, tip->m_height + 1);
    bsx::SwapInfo behind = save_swap(11, true, locked, lock_height, bsx::TxStates::CREATED);
    munit_assert_int(module.sendSwapLockARelease(behind.m_swap_id), ==, bsx::ReturnTypes::RETRY);
    munit_assert_int(state_of(behind), ==, locked);
    c_i->setServerTipHeight(client->m_client_id, tip->m_height);

    module.m_settings.m_sc_lock_release_min_margin = lock_value - 15 * 600 - 100;
    module.m_time->m_offset += 300;
    bsx::SwapInfo clock_ahead = save_swap(12, true, locked, lock_height, bsx::TxStates::CREATED);
    munit_assert_int(module.sendSwapLockARelease(clock_ahead.m_swap_id), ==,
                     bsx::ReturnTypes::REMOVE);
    munit_assert_int(state_of(clock_ahead), ==, locked);
    munit_assert_int64(events(clock_ahead, bsx::EventLogTypes::LOCK_RELEASE_ABANDONED_LOCK_CLOSE),
                       ==, 1);
    module.m_time->m_offset -= 300;
    module.m_settings.m_sc_lock_release_min_margin = 600;

    bsx::SwapInfo refunding = save_swap(4, true, locked, lock_height, bsx::TxStates::IN_MEMPOOL);
    module.sendSwapLockARelease(refunding.m_swap_id);
    munit_assert_int(state_of(refunding), ==, locked);
    munit_assert_int64(events(refunding, bsx::EventLogTypes::LOCK_RELEASE_ABANDONED_LOCK_CLOSE), ==,
                       1);
    munit_assert_size(module.m_sent.size(), ==, 1);

    const std::vector<unsigned char> fee_script = {
        0x76, 0xa9, 0x14, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
        0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x88, 0xac};
    std::vector<bsx::npb::FeeOutput> provider_fees(1);
    provider_fees[0].payer = bsx::npb::FEE_PARTY_PROVIDER;
    provider_fees[0].lock = bsx::npb::FEE_LOCK_B;
    provider_fees[0].coin = bsx::Coins::PART;
    munit_assert(0 == c_i->getAddressForScript(provider_fees[0].address, fee_script));
    provider_fees[0].amount = 4500;
    std::vector<unsigned char> packed_fees;
    munit_assert(0 == bsx::npb::packFeeOutputs(packed_fees, provider_fees));
    auto lock_tx_b = [&](const bsx::SwapInfo &swap_info, bool paid) {
        auto tx = c_i->getTransaction();
        auto txin = tx->makeInput();
        auto prevout = c_i->getOutpoint();
        memset(prevout->txid_data(), 0x44, 32);
        munit_assert(0 == txin->setPrevout(prevout.get()));
        tx->m_vin.push_back(std::move(txin));
        auto txout = tx->makeOutput();
        txout->setValue(1000);
        *txout->script() = std::vector<unsigned char>(22, 0x01);
        tx->m_vout.push_back(std::move(txout));
        if (paid) {
            auto fee_out = tx->makeOutput();
            fee_out->setValue(4500);
            *fee_out->script() = fee_script;
            tx->m_vout.push_back(std::move(fee_out));
        }
        bsx::SwapTx stx;
        stx.m_swap_id = swap_info.m_swap_id;
        stx.m_coin_type = bsx::Coins::PART;
        stx.m_tx_type = bsx::TxTypes::B_LOCK;
        stx.m_state = bsx::TxStates::CONFIRMED;
        stx.m_txid.assign(32, swap_info.m_swap_id.back());
        munit_assert(0 < tx->to_bytes(stx.m_tx_data));
        int64_t rowid;
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.saveSwapTx(rowid, stx));
        munit_assert(0 == module.closeDB());
    };
    size_t sent = module.m_sent.size();
    bsx::SwapInfo unfetched =
        save_swap(31, true, locked, lock_height, bsx::TxStates::CREATED, {}, packed_fees);
    munit_assert_int(module.sendSwapLockARelease(unfetched.m_swap_id), ==, bsx::ReturnTypes::RETRY);
    munit_assert_int(state_of(unfetched), ==, locked);
    bsx::SwapInfo unpaid =
        save_swap(32, true, locked, lock_height, bsx::TxStates::CREATED, {}, packed_fees);
    lock_tx_b(unpaid, false);
    munit_assert_int(module.sendSwapLockARelease(unpaid.m_swap_id), ==, bsx::ReturnTypes::REMOVE);
    munit_assert_int(state_of(unpaid), ==, locked);
    munit_assert_int64(events(unpaid, bsx::EventLogTypes::LOCK_RELEASE_ABANDONED_MISSING_FEES), ==,
                       1);
    // It has given up already, with time left
    nlohmann::json unpaid_info;
    munit_assert(0 == module.getSwapInfo(unpaid_info, unpaid.m_swap_id, false));
    munit_assert(unpaid_info.contains("refund_opens_at") && !unpaid_info.contains("gives_up_at"));
    bsx::SwapInfo paid =
        save_swap(33, true, locked, lock_height, bsx::TxStates::CREATED, {}, packed_fees);
    lock_tx_b(paid, true);
    module.sendSwapLockARelease(paid.m_swap_id);
    munit_assert_int(state_of(paid), ==, released);
    munit_assert_size(module.m_sent.size(), ==, sent + 1);

    const int prerefund = bsx::SwapStates::SCRIPT_COIN_LOCK_PREREFUND;
    bsx::SwapInfo late = save_swap(5, true, prerefund, lock_height, bsx::TxStates::CONFIRMED);
    bsx::SwapTx lock_b;
    lock_b.m_swap_id = late.m_swap_id;
    lock_b.m_txout_value = late.m_amount_to;
    lockBConfirmed(lock_b);
    munit_assert_int(state_of(late), ==, prerefund);
    std::vector<bsx::Action> actions;
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.getActions(actions, {bsx::FilterData("linked_id", late.m_swap_id)}));
    munit_assert(0 == module.closeDB());
    munit_assert_size(actions.size(), ==, 0);

    module.m_settings.m_sc_lock_spend_min_margin = 3600;
    bsx::SwapInfo spend_close = save_swap(6, false, released, lock_height, bsx::TxStates::CREATED);
    munit_assert_int(spend(spend_close), ==, bsx::ReturnTypes::REMOVE);
    munit_assert_int64(events(spend_close, bsx::EventLogTypes::LOCK_SPEND_ABANDONED_LOCK_CLOSE), ==,
                       1);

    module.m_settings.m_sc_lock_spend_min_margin = 600;
    bsx::SwapInfo spend_clear = save_swap(7, false, released, lock_height, bsx::TxStates::CREATED);
    munit_assert_int(spend(spend_clear), ==, bsx::ReturnTypes::SUCCESS);
    munit_assert_int64(events(spend_clear, bsx::EventLogTypes::LOCK_SPEND_ABANDONED_LOCK_CLOSE), ==,
                       0);

    bsx::SwapInfo spend_refunding =
        save_swap(8, false, released, lock_height, bsx::TxStates::IN_MEMPOOL);
    munit_assert_int(spend(spend_refunding), ==, bsx::ReturnTypes::REMOVE);

    bsx::SwapInfo spend_sent = save_swap(9, false, released, lock_height, bsx::TxStates::IN_MEMPOOL,
                                         bsx::TxStates::PUBLISHED);
    munit_assert_int(spend(spend_sent), ==, bsx::ReturnTypes::SUCCESS);

    bsx::SwapInfo spend_unknown =
        save_swap(10, false, released, TX_HEIGHT - 3, bsx::TxStates::CREATED);
    munit_assert_int(spend(spend_unknown), ==, bsx::ReturnTypes::RETRY);
    munit_assert_int64(events(spend_unknown, bsx::EventLogTypes::LOCK_SPEND_ABANDONED_LOCK_CLOSE),
                       ==, 0);

    auto send_lock_b = [](const bsx::SwapInfo &swap_info) {
        bsx::Action action;
        action.m_linked_id = swap_info.m_swap_id;
        action.m_action_type = bsx::ActionTypes::SEND_LOCK_TXB;
        return module.sendSwapLockBTx(action);
    };
    // Fixed at setup with no fees: the empty list snapshotSwapFees stores
    auto save_following = [&](unsigned char n, int lock_a_height) {
        bsx::SwapInfo swap_info = save_swap(n, false, bsx::SwapStates::SCRIPT_COIN_LOCKED,
                                            lock_a_height, bsx::TxStates::CREATED);
        swap_info.m_fee_outputs = {0};
        const std::vector<std::string> fields = {"fee_outputs"};
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.updateSwapInfo(swap_info, &fields));
        munit_assert(0 == module.closeDB());
        return swap_info;
    };
    module.m_settings.m_sc_lock_release_min_margin = 3600;
    bsx::SwapInfo lock_b_close = save_following(40, lock_height);
    munit_assert_int(send_lock_b(lock_b_close), ==, bsx::ReturnTypes::REMOVE);
    munit_assert_int64(events(lock_b_close, bsx::EventLogTypes::LOCK_TX_B_ABANDONED_LOCK_CLOSE), ==,
                       1);
    bsx::SwapInfo lock_b_sent = save_following(43, lock_height);
    save_tx(lock_b_sent.m_swap_id, bsx::TxTypes::B_LOCK, bsx::TxStates::PUBLISHED, 0);
    send_lock_b(lock_b_sent);
    munit_assert_int64(events(lock_b_sent, bsx::EventLogTypes::LOCK_TX_B_ABANDONED_LOCK_CLOSE), ==,
                       0);
    bsx::SwapInfo lock_b_publishing = save_following(45, lock_height);
    save_tx(lock_b_publishing.m_swap_id, bsx::TxTypes::B_LOCK, bsx::TxStates::PUBLISHING, 0);
    munit_assert_int(send_lock_b(lock_b_publishing), ==, bsx::ReturnTypes::REMOVE);
    munit_assert_int64(
        events(lock_b_publishing, bsx::EventLogTypes::LOCK_TX_B_ABANDONED_LOCK_CLOSE), ==, 0);
    munit_assert_true(watchingTx(std::vector<unsigned char>(
        32, (unsigned char)(lock_b_publishing.m_swap_id.back() * 8 + bsx::TxTypes::B_LOCK))));
    bsx::SwapInfo lock_b_unsent = save_following(44, lock_height);
    save_tx(lock_b_unsent.m_swap_id, bsx::TxTypes::B_LOCK, bsx::TxStates::CREATED, 0);
    munit_assert_int(send_lock_b(lock_b_unsent), ==, bsx::ReturnTypes::REMOVE);
    munit_assert_int64(events(lock_b_unsent, bsx::EventLogTypes::LOCK_TX_B_ABANDONED_LOCK_CLOSE),
                       ==, 1);

    module.m_settings.m_sc_lock_release_min_margin = 0;
    module.m_settings.m_sc_lock_spend_min_margin = 0;
    munit_assert_int64(module.lockBMinMargin(*c_i), >=,
                       c_i->m_blocks_confirmed * c_i->targetSpacing());
    munit_assert_int64(module.lockBMinMargin(*c_i), <, lock_value - 15 * 600);
    bsx::SwapInfo lock_b_clear = save_following(41, lock_height);
    send_lock_b(lock_b_clear);
    munit_assert_int64(events(lock_b_clear, bsx::EventLogTypes::LOCK_TX_B_ABANDONED_LOCK_CLOSE), ==,
                       0);

    bsx::SwapInfo lock_b_unknown = save_following(42, TX_HEIGHT - 3);
    munit_assert_int(send_lock_b(lock_b_unknown), ==, bsx::ReturnTypes::RETRY);
    munit_assert_int64(events(lock_b_unknown, bsx::EventLogTypes::LOCK_TX_B_ABANDONED_LOCK_CLOSE),
                       ==, 0);
    bsx::SwapInfo publishing_unknown = save_following(46, TX_HEIGHT - 3);
    save_tx(publishing_unknown.m_swap_id, bsx::TxTypes::B_LOCK, bsx::TxStates::PUBLISHING, 0);
    bsx::Action resend;
    resend.m_action_id = 4601;
    resend.m_linked_id = publishing_unknown.m_swap_id;
    resend.m_action_type = bsx::ActionTypes::SEND_LOCK_TXB;
    munit_assert_int(module.sendSwapLockBTx(resend), ==, bsx::ReturnTypes::RETRY);
    munit_assert_false(
        client->waitingForResponse(4601, bsx::ElectrumMessageTypes::BROADCAST_TRANSACTION));
    module.m_settings.m_sc_lock_release_min_margin = 600;
    module.m_settings.m_sc_lock_spend_min_margin = 600;

    client->stop();
    server.stop();
    module.m_time->m_offset = clock_offset;
    return MUNIT_OK;
}

MunitResult test_chain_synced(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15078"));

    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    bsx::BlockIndex *tip = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    const int64_t now = module.getTime();
    munit_assert_false(c_i->chainSynced(now));

    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15078", c_i.get(), 1, 0));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(now - 400));
    munit_assert_false(client->live(now));
    munit_assert_false(c_i->chainSynced(now));

    const std::vector<unsigned char> header_bytes = childHeaderBytes(tip, 0x31, stakeTarget(tip));
    nlohmann::json notification = {
        {"method", "blockchain.headers.subscribe"},
        {"params", {{{"height", TX_HEIGHT + 1}, {"hex", bsx::hex_str(header_bytes)}}}}};
    munit_assert(0 == client->processMessage(notification));
    munit_assert_int(c_i->getChainHeight(), ==, TX_HEIGHT + 1);
    munit_assert(c_i->chainSynced(now));

    mock::EchoServer second(/* echo */ false);
    munit_assert(second.start("15079"));
    auto other = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == other->initialise("tcp://127.0.0.1:15079", c_i.get(), 1, 1));
    c_i->addElectrumServer(other);
    munit_assert(0 == other->start(now));
    const std::vector<unsigned char> claim_bytes = childHeaderBytes(tip, 0x32, stakeTarget(tip));
    nlohmann::json claim = {
        {"method", "blockchain.headers.subscribe"},
        {"params", {{{"height", TX_HEIGHT + 2}, {"hex", bsx::hex_str(claim_bytes)}}}}};
    munit_assert(0 == other->processMessage(claim));
    munit_assert_int(c_i->getChainHeight(), ==, TX_HEIGHT + 1);
    munit_assert_false(c_i->chainSynced(now));
    munit_assert(0 == client->processMessage(notification));
    munit_assert_false(c_i->chainSynced(now));

    const int64_t clock_offset = module.m_time->m_offset;
    module.m_time->m_offset += 400;
    munit_assert(0 == client->processMessage(notification));
    munit_assert_false(other->live(module.getTime()));
    munit_assert(c_i->chainSynced(module.getTime()));
    module.m_time->m_offset = clock_offset;
    other->stop();
    second.stop();

    const int64_t silent = now + 5 * 60 * 60;
    munit_assert_false(c_i->chainSynced(silent));
    client->update(silent);
    munit_assert(client->live(silent));
    munit_assert_false(c_i->chainSynced(silent));

    client->stop();
    server.stop();
    return MUNIT_OK;
}

static std::shared_ptr<bsx::BlockHeader> anchorParent(std::shared_ptr<bsx::CoinInterface> c_i)
{
    std::vector<unsigned char> bytes(112, 0x10);
    setBits(bytes, REGTEST_BITS);
    return headerFromBytes(c_i, bytes);
}

static std::vector<unsigned char> anchorBytes(std::shared_ptr<bsx::BlockHeader> parent,
                                              unsigned char fill)
{
    uint256 parent_hash;
    munit_assert(0 == parent->getBlockHash(parent_hash));
    std::vector<unsigned char> bytes(112, fill);
    memcpy(bytes.data() + 4, parent_hash.begin(), 32);
    setBits(bytes, REGTEST_BITS);
    return bytes;
}

static void proposeAnchor(std::shared_ptr<bsx::CoinInterface> c_i,
                          std::shared_ptr<bsx::BlockHeader> parent,
                          const std::vector<unsigned char> &bytes,
                          int64_t now) NO_THREAD_SAFETY_ANALYSIS
{
    std::vector<unsigned char> chain_work(32, 0x01);
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    module.proposeChainAnchor(*c_i, TX_HEIGHT, uint256(chain_work.data(), 32),
                              headerFromBytes(c_i, bytes), parent, now);
}

static void checkAnchors(int64_t now) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    module.checkChainAnchors(now);
}

static bool checkingAnchor() NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.checkingChainAnchor(bsx::Coins::PART);
}

static int anchorReply(int client_id, const std::vector<unsigned char> &bytes,
                       int height = TX_HEIGHT)
{
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = bsx::Coins::PART;
    response->m_client_id = client_id;
    response->m_request.m_message_type = bsx::ElectrumMessageTypes::CHECK_ANCHOR;
    response->m_request.m_height = height;
    response->m_jdata = {{"result", bsx::hex_str(bytes)}};
    return module.processElectrumResponse(response);
}

static std::shared_ptr<bsx::ElectrumClient> anchorClient(std::shared_ptr<bsx::CoinInterface> c_i,
                                                         const char *port, int id, int64_t now)
{
    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise(std::string("tcp://127.0.0.1:") + port, c_i.get(), 1, id));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(now));
    munit_assert(client->live(now));
    return client;
}

MunitResult test_anchor_confirmed_by_every_live_server(const MunitParameter params[], void *data)
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15090"));
    munit_assert(second.start("15091"));
    auto c_i = module.ci(bsx::Coins::PART);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15090", 0, now);
    auto b = anchorClient(c_i, "15091", 1, now);

    auto parent = anchorParent(c_i);
    const std::vector<unsigned char> bytes = anchorBytes(parent, 0x11);
    proposeAnchor(c_i, parent, bytes, now);
    munit_assert(checkingAnchor());
    munit_assert_int(c_i->anchorHeight(), <, 0);

    const std::vector<unsigned char> other = anchorBytes(parent, 0x12);
    munit_assert(0 == anchorReply(5, other));
    munit_assert(0 == anchorReply(1, other, TX_HEIGHT + 1));
    munit_assert(checkingAnchor());

    munit_assert(0 == anchorReply(0, bytes));
    munit_assert_int(c_i->anchorHeight(), <, 0);
    munit_assert(checkingAnchor());
    munit_assert(0 == anchorReply(1, bytes));
    munit_assert_int(c_i->anchorHeight(), ==, TX_HEIGHT);
    munit_assert_false(checkingAnchor());
    munit_assert_size(module.m_notified.size(), ==, 0);

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

MunitResult test_anchor_refused_on_a_mismatch(const MunitParameter params[], void *data)
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15092"));
    munit_assert(second.start("15093"));
    auto c_i = module.ci(bsx::Coins::PART);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15092", 0, now);
    auto b = anchorClient(c_i, "15093", 1, now);

    auto parent = anchorParent(c_i);
    const std::vector<unsigned char> bytes = anchorBytes(parent, 0x11);
    proposeAnchor(c_i, parent, bytes, now);
    munit_assert(0 == anchorReply(0, bytes));
    munit_assert(0 == anchorReply(1, anchorBytes(parent, 0x12)));
    munit_assert_int(c_i->anchorHeight(), <, 0);
    munit_assert_false(checkingAnchor());
    munit_assert_size(module.m_notified.size(), ==, 1);
    munit_assert_string_equal(module.m_notified[0].first.c_str(), "error");
    munit_assert_not_null(strstr(module.m_notified[0].second.c_str(), "glue server"));
    nlohmann::json info;
    munit_assert(0 == module.getInfo(info));
    munit_assert(info["coins"]["PART"]["anchor_dispute"]["url"] == "tcp://127.0.0.1:15093");
    munit_assert(info["coins"]["PART"]["anchor_dispute"]["source"] == "glue");

    checkAnchors(now + 120);
    munit_assert_int(c_i->anchorHeight(), <, 0);

    proposeAnchor(c_i, parent, bytes, now + 120);
    munit_assert(0 == anchorReply(0, bytes));
    munit_assert(0 == anchorReply(1, bytes));
    munit_assert_int(c_i->anchorHeight(), ==, TX_HEIGHT);
    munit_assert(0 == module.getInfo(info));
    munit_assert_false(info["coins"]["PART"].contains("anchor_dispute"));

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

MunitResult test_anchor_from_one_server_warns(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15094"));
    auto c_i = module.ci(bsx::Coins::PART);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15094", 0, now);

    auto parent = anchorParent(c_i);
    const std::vector<unsigned char> bytes = anchorBytes(parent, 0x11);
    proposeAnchor(c_i, parent, bytes, now);
    munit_assert(0 == anchorReply(0, bytes));
    munit_assert_int(c_i->anchorHeight(), ==, TX_HEIGHT);
    munit_assert_size(module.m_notified.size(), ==, 1);
    munit_assert_string_equal(module.m_notified[0].first.c_str(), "warning");

    a->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_anchor_waits_for_a_live_server(const MunitParameter params[], void *data)
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15095"));
    munit_assert(second.start("15096"));
    auto c_i = module.ci(bsx::Coins::PART);
    const int64_t now = module.getTime();

    auto parent = anchorParent(c_i);
    const std::vector<unsigned char> bytes = anchorBytes(parent, 0x11);
    proposeAnchor(c_i, parent, bytes, now);
    checkAnchors(now + 120);
    munit_assert(checkingAnchor());
    munit_assert_int(c_i->anchorHeight(), <, 0);

    auto a = anchorClient(c_i, "15095", 0, now);
    munit_assert(0 == anchorReply(0, bytes));
    munit_assert(checkingAnchor());
    checkAnchors(now);
    auto b = anchorClient(c_i, "15096", 1, now);
    munit_assert(0 == anchorReply(0, bytes));
    munit_assert_int(c_i->anchorHeight(), <, 0);
    munit_assert(0 == anchorReply(1, bytes));
    munit_assert_int(c_i->anchorHeight(), ==, TX_HEIGHT);
    munit_assert_size(module.m_notified.size(), ==, 0);

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

MunitResult test_anchor_silent_server_times_out(const MunitParameter params[], void *data)
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15097"));
    munit_assert(second.start("15098"));
    auto c_i = module.ci(bsx::Coins::PART);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15097", 0, now);
    auto b = anchorClient(c_i, "15098", 1, now);
    const int64_t timeout = module.m_anchor_check_timeout;

    auto parent = anchorParent(c_i);
    const std::vector<unsigned char> bytes = anchorBytes(parent, 0x11);
    proposeAnchor(c_i, parent, bytes, now);
    checkAnchors(now + timeout);
    const int64_t clock_offset = module.m_time->m_offset;
    module.m_time->m_offset += timeout + 1;
    munit_assert(0 == anchorReply(0, bytes));
    munit_assert_int(c_i->anchorHeight(), <, 0);

    checkAnchors(now + 2 * timeout - 1);
    munit_assert_int(c_i->anchorHeight(), <, 0);
    checkAnchors(now + 2 * timeout);
    munit_assert_int(c_i->anchorHeight(), ==, TX_HEIGHT);
    munit_assert_size(module.m_notified.size(), ==, 1);
    munit_assert_string_equal(module.m_notified[0].first.c_str(), "warning");
    module.m_time->m_offset = clock_offset;

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

MunitResult test_reloaded_anchor_disputed(const MunitParameter params[],
                                          void *data) NO_THREAD_SAFETY_ANALYSIS
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15099"));
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15099", 0, now);
    c_i->setServerTipHeight(0, TX_HEIGHT);
    munit_assert(c_i->chainSynced(now));

    auto parent = anchorParent(c_i);
    for (unsigned char fill : {0x11, 0x12}) {
        {
            BSX_SCOPED_LOCK lock(module.m_mtx_db);
            module.recheckChainAnchor(*c_i);
        }
        munit_assert(checkingAnchor());
        checkAnchors(now);
        munit_assert(0 == anchorReply(0, anchorBytes(parent, fill)));
        munit_assert_false(checkingAnchor());
        munit_assert_int(c_i->anchorHeight(), ==, TX_HEIGHT);
    }
    munit_assert_false(c_i->chainSynced(now));
    munit_assert_size(module.m_notified.size(), ==, 1);
    munit_assert_string_equal(module.m_notified[0].first.c_str(), "error");
    munit_assert_not_null(strstr(module.m_notified[0].second.c_str(), "database"));
    nlohmann::json info;
    munit_assert(0 == module.getInfo(info));
    munit_assert(info["coins"]["PART"]["anchor_dispute"]["source"] == "database");

    checkAnchors(now);
    munit_assert_false(checkingAnchor());

    mock::EchoServer second(/* echo */ false);
    munit_assert(second.start("15108"));
    const int64_t clock_offset = module.m_time->m_offset;
    module.m_time->m_offset += 400;
    const int64_t later = module.getTime();
    munit_assert_false(a->live(later));
    auto b = anchorClient(c_i, "15108", 1, later);
    c_i->setServerTipHeight(1, TX_HEIGHT);
    checkAnchors(later);
    munit_assert(checkingAnchor());
    std::vector<unsigned char> stored;
    munit_assert(0 < c_i->getBlockIndexAtHeight(TX_HEIGHT)->m_header->to_bytes(stored));
    munit_assert(0 == anchorReply(1, stored));
    munit_assert_false(checkingAnchor());
    munit_assert(c_i->chainSynced(later));
    munit_assert(0 == module.getInfo(info));
    munit_assert_false(info["coins"]["PART"].contains("anchor_dispute"));
    module.m_time->m_offset = clock_offset;

    b->stop();
    second.stop();
    a->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_anchor_by_majority(const MunitParameter params[], void *data)
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    mock::EchoServer third(/* echo */ false);
    munit_assert(first.start("15111"));
    munit_assert(second.start("15112"));
    munit_assert(third.start("15113"));
    auto c_i = module.ci(bsx::Coins::PART);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15111", 0, now);
    auto b = anchorClient(c_i, "15112", 1, now);
    auto c = anchorClient(c_i, "15113", 2, now);
    auto parent = anchorParent(c_i);
    const std::vector<unsigned char> bytes = anchorBytes(parent, 0x11);
    const std::vector<unsigned char> other = anchorBytes(parent, 0x12);

    proposeAnchor(c_i, parent, bytes, now);
    munit_assert(0 == anchorReply(0, bytes));
    munit_assert(0 == anchorReply(1, other));
    munit_assert(checkingAnchor());
    munit_assert(0 == anchorReply(2, other));
    munit_assert_false(checkingAnchor());
    munit_assert_int(c_i->anchorHeight(), <, 0);

    proposeAnchor(c_i, parent, bytes, now);
    munit_assert(0 == anchorReply(2, other));
    munit_assert(0 == anchorReply(0, bytes));
    munit_assert(checkingAnchor());
    munit_assert_int(c_i->anchorHeight(), <, 0);
    munit_assert(0 == anchorReply(1, bytes));
    munit_assert_false(checkingAnchor());
    munit_assert_int(c_i->anchorHeight(), ==, TX_HEIGHT);
    nlohmann::json info;
    munit_assert(0 == module.getInfo(info));
    munit_assert(info["coins"]["PART"]["anchor_dispute"]["url"] == "tcp://127.0.0.1:15113");

    a->stop();
    b->stop();
    c->stop();
    first.stop();
    second.stop();
    third.stop();
    return MUNIT_OK;
}

bool check_header_pow(std::shared_ptr<bsx::CoinInterface> c_i,
                      std::shared_ptr<bsx::btc_base::BlockHeader> bh);

static std::shared_ptr<bsx::BlockHeader> minedHeader(std::shared_ptr<bsx::CoinInterface> c_i,
                                                     const uint256 &prev_hash, uint32_t bits,
                                                     unsigned char fill)
{
    auto header = c_i->getBlockHeader();
    auto bh = std::dynamic_pointer_cast<bsx::btc_base::BlockHeader>(header);
    bh->m_version = 1;
    memcpy(bh->m_hash_prev_block, prev_hash.data(), 32);
    memset(bh->m_hash_merkle_root, fill, 32);
    bh->m_bits = bits;
    bh->m_time = 1700000000;
    bh->m_nonce = 0;
    while (!check_header_pow(c_i, bh)) {
        bh->m_nonce++;
    }
    return header;
}

static int ltcAnchorReply(int client_id, std::shared_ptr<bsx::BlockHeader> header)
{
    std::vector<unsigned char> bytes;
    munit_assert(0 < header->to_bytes(bytes));
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = bsx::Coins::LTC;
    response->m_client_id = client_id;
    response->m_request.m_message_type = bsx::ElectrumMessageTypes::CHECK_ANCHOR;
    response->m_request.m_height = TX_HEIGHT;
    response->m_jdata = {{"result", bsx::hex_str(bytes)}};
    return module.processElectrumResponse(response);
}

static void proposeLtcAnchor(std::shared_ptr<bsx::CoinInterface> c_i,
                             std::shared_ptr<bsx::BlockHeader> anchor,
                             std::shared_ptr<bsx::BlockHeader> parent,
                             int64_t now) NO_THREAD_SAFETY_ANALYSIS
{
    std::vector<unsigned char> chain_work(32, 0x01);
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    module.proposeChainAnchor(*c_i, TX_HEIGHT, uint256(chain_work.data(), 32), anchor, parent, now);
}

MunitResult test_anchor_dissent_without_work(const MunitParameter params[],
                                             void *data) NO_THREAD_SAFETY_ANALYSIS
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15114"));
    munit_assert(second.start("15115"));
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    auto c_i = module.ci(bsx::Coins::LTC);

    const uint32_t anchor_bits = 0x2000ffff, easier_bits = 0x207fffff;
    auto parent = minedHeader(c_i, uint256(), anchor_bits, 0x20);
    uint256 parent_hash;
    munit_assert(0 == parent->getBlockHash(parent_hash));
    auto anchor = minedHeader(c_i, parent_hash, anchor_bits, 0x21);
    auto cheap = minedHeader(c_i, parent_hash, easier_bits, 0x22);
    auto worked = minedHeader(c_i, parent_hash, anchor_bits, 0x23);
    munit_assert(c_i->dissentCarriesWork(TX_HEIGHT, worked, *anchor));
    munit_assert_false(c_i->dissentCarriesWork(TX_HEIGHT, cheap, *anchor));
    munit_assert(module.ci(bsx::Coins::PART)->dissentCarriesWork(TX_HEIGHT, cheap, *anchor));
    auto unworked = minedHeader(c_i, parent_hash, anchor_bits, 0x24);
    auto unworked_bh = std::dynamic_pointer_cast<bsx::btc_base::BlockHeader>(unworked);
    while (check_header_pow(c_i, unworked_bh)) {
        unworked_bh->m_nonce++;
    }
    munit_assert_false(c_i->dissentCarriesWork(TX_HEIGHT, unworked, *anchor));

    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15114", 0, now);
    auto b = anchorClient(c_i, "15115", 1, now);

    proposeLtcAnchor(c_i, anchor, parent, now);
    munit_assert(0 == ltcAnchorReply(0, anchor));
    munit_assert(0 == ltcAnchorReply(1, worked));
    munit_assert_false(module.checkingChainAnchor(bsx::Coins::LTC));
    munit_assert_int(c_i->anchorHeight(), <, 0);

    proposeLtcAnchor(c_i, anchor, parent, now);
    munit_assert(0 == ltcAnchorReply(1, cheap));
    munit_assert(module.checkingChainAnchor(bsx::Coins::LTC));
    munit_assert(0 == ltcAnchorReply(0, anchor));
    munit_assert_false(module.checkingChainAnchor(bsx::Coins::LTC));
    munit_assert_int(c_i->anchorHeight(), ==, TX_HEIGHT);

    module.recheckChainAnchor(*c_i);
    checkAnchors(now);
    munit_assert(0 == ltcAnchorReply(1, cheap));
    munit_assert(0 == ltcAnchorReply(0, anchor));
    munit_assert_false(module.checkingChainAnchor(bsx::Coins::LTC));
    nlohmann::json info;
    munit_assert(0 == module.getInfo(info));
    munit_assert_false(info["coins"]["LTC"].contains("anchor_dispute"));

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

// No module thread runs, so nothing contends for the private m_mtx_swap_state
static int sendHandshake(const std::vector<unsigned char> &coins,
                         int version = MBSX_PROTOCOL_VERSION) NO_THREAD_SAFETY_ANALYSIS;

static int sendHandshake(const std::vector<unsigned char> &coins, int version)
{
    bsx::npb::Handshake handshake;
    handshake.version = version;
    handshake.chain = bsx::ChainParams::REGTEST;
    handshake.coins = coins;
    std::vector<unsigned char> msg{bsx::npb::GLUE_HANDSHAKE};
    munit_assert(0 == handshake.to_bytes(msg, true));
    return module.processHandshake(std::vector<unsigned char>(28, 0x01), msg);
}

MunitResult test_handshake_rejects_malformed_coins(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    auto parent = anchorParent(c_i);
    std::vector<unsigned char> parent_bytes;
    munit_assert(0 < parent->to_bytes(parent_bytes));
    const std::vector<unsigned char> tip_bytes = anchorBytes(parent, 0x11);
    std::vector<unsigned char> record;
    bsx::npb::push_varint(record, bsx::Coins::PART);
    bsx::npb::push_varint(record, TX_HEIGHT);
    record.insert(record.end(), 32, 0x01);
    const size_t header_at = record.size();
    record.insert(record.end(), tip_bytes.begin(), tip_bytes.end());
    const size_t parent_at = record.size();
    record.insert(record.end(), parent_bytes.begin(), parent_bytes.end());

    for (const std::vector<unsigned char> &malformed :
         {std::vector<unsigned char>{0x81},
          std::vector<unsigned char>(record.begin(), record.begin() + 2),
          std::vector<unsigned char>(record.begin(), record.begin() + header_at + 50),
          std::vector<unsigned char>(record.begin(), record.begin() + parent_at + 50)}) {
        std::vector<unsigned char> coins = malformed;
        if (coins.size() == 2) {
            coins[1] |= 0x80;
        }
        munit_assert_int(1, ==, sendHandshake(coins));
        munit_assert_false(checkingAnchor());
    }
    munit_assert_int(0, ==, sendHandshake(record));
    munit_assert(checkingAnchor());
    return MUNIT_OK;
}

MunitResult test_handshake_agrees_version(const MunitParameter params[], void *data)
{
    const bool bridge_enabled = module.m_bridge_enabled;
    module.m_glue_protocol_version = 0;
    munit_assert_int(module.connectionProtocolVersion(), ==, MBSX_PROTOCOL_VERSION);
    bsx::npb::Handshake announced;
    munit_assert_int(0, ==, module.initHandshake(announced));
    munit_assert_int(announced.version, ==, MBSX_PROTOCOL_VERSION);
    munit_assert_int(announced.min_version, ==, MBSX_MIN_PROTOCOL_VERSION);

    munit_assert_int(0, ==, sendHandshake({}, MBSX_MIN_PROTOCOL_VERSION));
    munit_assert_int(module.connectionProtocolVersion(), ==, MBSX_MIN_PROTOCOL_VERSION);
    nlohmann::json info;
    munit_assert(0 == module.getInfo(info));
    munit_assert_int(info["protocol_version"].get<int>(), ==, MBSX_MIN_PROTOCOL_VERSION);
    munit_assert_int(0, ==, sendHandshake({}, MBSX_PROTOCOL_VERSION));
    munit_assert_int(module.connectionProtocolVersion(), ==, MBSX_PROTOCOL_VERSION);

    // An answer outside the range refuses the glue and keeps the agreed version
    for (const int version : {MBSX_MIN_PROTOCOL_VERSION - 1, MBSX_PROTOCOL_VERSION + 1}) {
        munit_assert_int(5, ==, sendHandshake({}, version));
        munit_assert_int(module.connectionProtocolVersion(), ==, MBSX_PROTOCOL_VERSION);
    }
    module.m_bridge_enabled = bridge_enabled;
    return MUNIT_OK;
}

MunitResult test_dispute_cleared_on_restart(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15116"));
    auto c_i = module.ci(bsx::Coins::PART);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15116", 0, now);
    auto parent = anchorParent(c_i);
    proposeAnchor(c_i, parent, anchorBytes(parent, 0x11), now);
    munit_assert(0 == anchorReply(0, anchorBytes(parent, 0x12)));
    nlohmann::json info;
    munit_assert(0 == module.getInfo(info));
    munit_assert(info["coins"]["PART"].contains("anchor_dispute"));
    a->stop();
    server.stop();

    munit_assert(0 == module.finalise());
    munit_assert(0 == module.initialise(/* start_thread */ false));
    munit_assert(0 == module.addCi(bsx::Coins::PART));
    munit_assert(0 == module.getInfo(info));
    munit_assert_false(info["coins"]["PART"].contains("anchor_dispute"));
    return MUNIT_OK;
}

MunitResult test_reloaded_anchor_tie_stands(const MunitParameter params[],
                                            void *data) NO_THREAD_SAFETY_ANALYSIS
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15120"));
    munit_assert(second.start("15121"));
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15120", 0, now);
    auto b = anchorClient(c_i, "15121", 1, now);
    c_i->setServerTipHeight(0, TX_HEIGHT);
    c_i->setServerTipHeight(1, TX_HEIGHT);
    munit_assert(c_i->chainSynced(now));

    std::vector<unsigned char> stored;
    munit_assert(0 < c_i->getBlockIndexAtHeight(TX_HEIGHT)->m_header->to_bytes(stored));
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        module.recheckChainAnchor(*c_i);
    }
    checkAnchors(now);
    munit_assert(0 == anchorReply(1, anchorBytes(anchorParent(c_i), 0x12)));
    munit_assert(checkingAnchor());
    munit_assert(0 == anchorReply(0, stored));
    munit_assert_false(checkingAnchor());
    munit_assert_int(c_i->anchorHeight(), ==, TX_HEIGHT);
    munit_assert(c_i->chainSynced(now));
    nlohmann::json info;
    munit_assert(0 == module.getInfo(info));
    munit_assert(info["coins"]["PART"]["anchor_dispute"]["source"] == "database");
    munit_assert(info["coins"]["PART"]["anchor_dispute"]["url"] == "tcp://127.0.0.1:15121");

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

MunitResult test_unbacked_tip_claim(const MunitParameter params[], void *data)
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    mock::EchoServer third(/* echo */ false);
    munit_assert(first.start("15106"));
    munit_assert(second.start("15107"));
    munit_assert(third.start("15122"));
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    const int64_t clock_offset = module.m_time->m_offset;
    int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15106", 0, now);
    auto b = anchorClient(c_i, "15107", 1, now);
    auto c = anchorClient(c_i, "15122", 2, now);
    c_i->setServerTipHeight(0, TX_HEIGHT + 1000);
    c_i->setServerTipHeight(1, TX_HEIGHT);
    munit_assert_ptr_equal(c_i->getElectrumClient(), a.get());
    munit_assert_false(c_i->chainSynced(now));

    auto later = [&](int64_t seconds) {
        module.m_time->m_offset += seconds;
        now = module.getTime();
        a->m_time_last_recv = now;
        b->m_time_last_recv = now;
        c->m_time_last_recv = now;
    };
    later(c_i->m_unbacked_tip_timeout);
    munit_assert(c_i->chainSynced(now));
    munit_assert_ptr_equal(c_i->getElectrumClient(), b.get());

    c_i->setServerTipHeight(0, TX_HEIGHT);
    munit_assert(c_i->chainSynced(now));
    c_i->setServerTipHeight(0, TX_HEIGHT + 5);
    munit_assert(c_i->chainSynced(now));
    munit_assert_ptr_equal(c_i->getElectrumClient(), b.get());

    bsx::BlockIndex *tip = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    c_i->setServerTipHeight(2, TX_HEIGHT + 1);
    munit_assert_false(c_i->chainSynced(now));
    later(c_i->m_unbacked_tip_timeout / 2);
    tip = timedChild(c_i, tip, tip->getBlockTime() + 600);
    c_i->setServerTipHeight(1, TX_HEIGHT + 1);
    munit_assert(c_i->chainSynced(now));
    c_i->setServerTipHeight(2, TX_HEIGHT + 2);
    munit_assert_false(c_i->chainSynced(now));
    later(c_i->m_unbacked_tip_timeout / 2);
    munit_assert(c_i->chainSynced(now));

    tip = timedChild(c_i, tip, tip->getBlockTime() + 600);
    c_i->setServerTipHeight(1, TX_HEIGHT + 2);
    munit_assert(c_i->chainSynced(now));
    later(c_i->m_backed_tip_hold);
    munit_assert(c_i->chainSynced(now));
    c_i->setServerTipHeight(2, TX_HEIGHT + 3);
    munit_assert_false(c_i->chainSynced(now));
    later(c_i->m_unbacked_tip_timeout / 2);
    munit_assert_false(c_i->chainSynced(now));
    module.m_time->m_offset = clock_offset;

    a->stop();
    b->stop();
    c->stop();
    first.stop();
    second.stop();
    third.stop();
    return MUNIT_OK;
}

static std::shared_ptr<bsx::ElectrumClient> poolClient(std::shared_ptr<bsx::CoinInterface> c_i,
                                                       const char *port, int id)
{
    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise(std::string("tcp://127.0.0.1:") + port, c_i.get(), 1, id));
    c_i->addElectrumServer(client);
    return client;
}

MunitResult test_electrum_servers_selected(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    std::vector<std::shared_ptr<bsx::ElectrumClient>> pool;
    for (int i = 0; i < 4; ++i) {
        pool.push_back(poolClient(c_i, std::to_string(15130 + i).c_str(), i));
    }
    auto activeUrls = [&]() {
        std::set<std::string> urls;
        for (auto &client : pool) {
            if (client->active()) {
                urls.insert(client->m_url);
            }
        }
        return urls;
    };

    c_i->m_max_electrum_servers = 2;
    munit_assert(0 == module.selectElectrumServers(*c_i));
    const std::set<std::string> first = activeUrls();
    munit_assert_size(first.size(), ==, 2);

    for (auto &client : pool) {
        client->m_active = true;
    }
    munit_assert(0 == module.selectElectrumServers(*c_i));
    munit_assert(activeUrls() == first);

    c_i->m_max_electrum_servers = 3;
    munit_assert(0 == module.selectElectrumServers(*c_i));
    const std::set<std::string> grown = activeUrls();
    munit_assert_size(grown.size(), ==, 3);
    munit_assert(std::includes(grown.begin(), grown.end(), first.begin(), first.end()));

    c_i->m_max_electrum_servers = 9;
    munit_assert(0 == module.selectElectrumServers(*c_i));
    munit_assert_size(activeUrls().size(), ==, 4);
    return MUNIT_OK;
}

MunitResult test_electrum_live_during_restart(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15138"));
    auto c_i = module.ci(bsx::Coins::PART);
    auto client = poolClient(c_i, "15138", 4);
    std::atomic<bool> done{false};
    std::thread reader([&]() {
        while (!done) {
            client->live(module.getTime());
            std::this_thread::sleep_for(std::chrono::microseconds(50));
        }
    });
    for (int i = 0; i < 20; ++i) {
        client->reset(module.getTime());
    }
    done = true;
    reader.join();
    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_electrum_server_rotation(const MunitParameter params[], void *data)
{
    std::vector<std::unique_ptr<mock::EchoServer>> servers;
    for (const char *port : {"15134", "15135", "15136", "15137"}) {
        servers.push_back(std::make_unique<mock::EchoServer>(/* echo */ false));
        munit_assert(servers.back()->start(port));
    }
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    const int64_t clock_offset = module.m_time->m_offset;
    int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15134", 0, now);
    auto b = anchorClient(c_i, "15135", 1, now);
    auto c = poolClient(c_i, "15136", 2);
    std::shared_ptr<bsx::ElectrumClient> d;
    c->m_active = false;
    c_i->m_max_electrum_servers = 2;
    c_i->setServerTipHeight(0, TX_HEIGHT);
    c_i->setServerTipHeight(1, TX_HEIGHT);
    auto later = [&](int64_t seconds) {
        module.m_time->m_offset += seconds;
        now = module.getTime();
        for (auto &client : {a, b, c, d}) {
            if (client) {
                client->m_time_last_recv = now;
            }
        }
    };

    a->stop();
    b->stop();
    module.rotateElectrumServers(*c_i, now);
    later(module.m_electrum_down_rotate + 1);
    module.rotateElectrumServers(*c_i, now);
    munit_assert(a->active() && b->active() && !c->active());

    munit_assert(0 == b->start(now));
    module.rotateElectrumServers(*c_i, now);
    munit_assert(!a->active() && c->active());
    munit_assert_int64(a->m_cooldown_until, ==, now + module.m_electrum_cooldown);

    d = poolClient(c_i, "15137", 3);
    d->m_active = false;

    c->stop();
    module.rotateElectrumServers(*c_i, now);
    munit_assert(c->active());
    later(module.m_electrum_down_rotate + 1);
    module.rotateElectrumServers(*c_i, now);
    munit_assert(d->active() && !a->active() && !c->active());

    d->stop();
    module.rotateElectrumServers(*c_i, now);
    munit_assert(d->active());
    later(module.m_electrum_down_rotate + 1);
    module.rotateElectrumServers(*c_i, now);
    munit_assert(d->active() && !a->active() && !c->active());

    later(a->m_cooldown_until - now - 1);
    module.rotateElectrumServers(*c_i, now);
    munit_assert(d->active() && !a->active());
    later(1);
    module.rotateElectrumServers(*c_i, now);
    munit_assert(a->active() && !c->active() && !d->active());

    c_i->setServerTipHeight(1, TX_HEIGHT + 1000);
    module.rotateElectrumServers(*c_i, now);
    munit_assert(b->active());
    later(c_i->m_unbacked_tip_timeout);
    module.rotateElectrumServers(*c_i, now);
    munit_assert(!b->active() && c->active());
    c_i->setServerTipHeight(1, TX_HEIGHT);
    munit_assert(c_i->serverUnbacked(1, now));
    module.m_time->m_offset = clock_offset;

    for (auto &client : {a, b, c, d}) {
        client->stop();
    }
    for (auto &server : servers) {
        server->stop();
    }
    return MUNIT_OK;
}

static void historyReply(std::shared_ptr<bsx::ElectrumClient> client, bool good)
{
    const int id = (int)client->m_request_id.load();
    munit_assert(0 == client->getHistory(7, payTo(0x79)));
    nlohmann::json reply = {{"id", id}};
    if (good) {
        reply["result"] = nlohmann::json::array();
    } else {
        reply["error"] = {{"code", 1}, {"message", "no"}};
    }
    client->processMessage(reply);
}

MunitResult test_electrum_bad_replies_move_requests(const MunitParameter params[], void *data)
{
    std::vector<std::unique_ptr<mock::EchoServer>> servers;
    for (const char *port : {"15138", "15139", "15140"}) {
        servers.push_back(std::make_unique<mock::EchoServer>(/* echo */ false));
        munit_assert(servers.back()->start(port));
    }
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15138", 0, now);
    auto b = anchorClient(c_i, "15139", 1, now);
    auto c = poolClient(c_i, "15140", 2);
    c->m_active = false;
    c_i->m_max_electrum_servers = 2;
    c_i->setServerTipHeight(0, TX_HEIGHT);
    c_i->setServerTipHeight(1, TX_HEIGHT);
    munit_assert_ptr_equal(c_i->getElectrumClient(), a.get());

    historyReply(a, false);
    historyReply(a, false);
    historyReply(a, true);
    historyReply(a, false);
    historyReply(a, false);
    munit_assert(!a->failing(now));
    munit_assert_ptr_equal(c_i->getElectrumClient(), a.get());

    for (int i = 0; i < 5; ++i) {
        const int id = (int)a->m_request_id.load();
        munit_assert(0 == a->getTransaction(7, std::vector<unsigned char>(32, 0x7a)));
        nlohmann::json not_found = {{"id", id}, {"error", {{"code", 2}, {"message", "no"}}}};
        a->processMessage(not_found);
    }
    munit_assert(!a->failing(now));

    historyReply(a, false);
    munit_assert(a->failing(now));
    munit_assert_int64(a->m_failing_until, >=, now + a->m_failing_seconds);
    const std::string last_error = a->lastError();
    munit_assert_string_equal(last_error.c_str(), "bad replies");
    munit_assert_ptr_equal(c_i->getElectrumClient(), b.get());

    module.rotateElectrumServers(*c_i, now);
    munit_assert(!a->active() && b->active() && c->active());

    b->noteDropped();
    b->noteDropped();
    b->noteDropped();
    munit_assert(!b->failing(now));
    munit_assert(0 == b->getHistory(8, payTo(0x79)));
    b->noteDropped();
    b->noteDropped();
    b->noteDropped();
    munit_assert(b->failing(now));

    for (auto &client : {a, b, c}) {
        client->stop();
    }
    for (auto &server : servers) {
        server->stop();
    }
    return MUNIT_OK;
}

static bsx::WatchedTxn watchSavedTx(unsigned char fill, int state,
                                    bool with_script) NO_THREAD_SAFETY_ANALYSIS
{
    bsx::SwapTx stx = savedMempoolTx(fill);
    stx.m_state = state;
    stx.m_tx_data = {0x01, 0x02};
    stx.m_txout_script = with_script ? payTo(fill) : std::vector<unsigned char>{};
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        int64_t rowid;
        munit_assert(0 == module.saveSwapTx(rowid, stx));
        module.closeDB();
    }
    bsx::WatchedTxn wtx;
    wtx.m_coin_type = bsx::Coins::PART;
    wtx.m_tx_type = stx.m_tx_type;
    wtx.m_swap_id = stx.m_swap_id;
    wtx.m_txid = stx.m_txid;
    munit_assert(0 == module.addWatchedTransaction(wtx));
    wtx.m_watched_id = module.findWatchedTx(stx.m_txid)->m_watched_id;
    return wtx;
}

static void pollWatched(int64_t now) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.checkWatched(now));
}

MunitResult test_stored_watched_tx_asks_history_directly(const MunitParameter params[],
                                                         void *data) NO_THREAD_SAFETY_ANALYSIS
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15141"));
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    const int64_t now = module.getTime();
    auto client = anchorClient(c_i, "15141", 0, now);
    client->m_have_verbose_tx = false;

    const auto stored = watchSavedTx(0x64, bsx::TxStates::IN_MEMPOOL, true);
    const auto no_script = watchSavedTx(0x65, bsx::TxStates::IN_MEMPOOL, false);
    const auto not_seen = watchSavedTx(0x66, bsx::TxStates::CREATED, true);
    const auto check = [&](const bsx::WatchedTxn &wtx, bool history) {
        munit_assert(history == client->waitingForResponse(wtx.m_watched_id,
                                                           bsx::ElectrumMessageTypes::GET_HISTORY));
        munit_assert(history != client->waitingForResponse(
                                    wtx.m_watched_id, bsx::ElectrumMessageTypes::GET_TRANSACTION));
    };

    pollWatched(now);
    check(stored, true);
    check(no_script, false);
    check(not_seen, false);

    client->clearPending();
    client->m_have_verbose_tx = true;
    pollWatched(now);
    check(stored, false);

    client->stop();
    server.stop();
    return MUNIT_OK;
}

static std::vector<bsx::Event> swapEvents(const std::vector<unsigned char> &swap_id,
                                          int event_type) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    std::vector<bsx::Event> events;
    munit_assert(0 == module.getEvents(events, {bsx::FilterData("swap_id", swap_id),
                                                bsx::FilterData("event_type", event_type)}));
    module.closeDB();
    return events;
}

static void broadcastReply(int client_id, int64_t action_id, const nlohmann::json &jdata,
                           const std::vector<unsigned char> &txid = {})
{
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = bsx::Coins::PART;
    response->m_client_id = client_id;
    response->m_request.m_txid = txid;
    response->m_request.m_message_type = bsx::ElectrumMessageTypes::BROADCAST_TRANSACTION;
    response->m_request.m_watched_id = action_id;
    response->m_jdata = jdata;
    module.processElectrumResponse(response);
}

static bool broadcastWaiting(int64_t action_id) NO_THREAD_SAFETY_ANALYSIS
{
    return module.broadcastWaiting(bsx::Coins::PART, action_id, module.getTime());
}

static const std::vector<unsigned char> ACCEPTED_TXID(32, 0x40);
static const nlohmann::json BROADCAST_ACCEPTED = {{"result", bsx::hex_str(ACCEPTED_TXID)}};
static const nlohmann::json BROADCAST_REFUSED = {{"error", {{"message", "min relay fee not met"}}}};

static int64_t queueRefundSpend(const bsx::SwapInfo &swap_info)
{
    const auto &swap_id = swap_info.m_swap_id;
    return queueAction(
        swap_info,
        {refundTx(swap_id, bsx::TxTypes::A_LOCK_REFUND, 0x31, bsx::TxStates::CONFIRMED),
         refundTx(swap_id, bsx::TxTypes::A_LOCK_REFUND_SPEND, 0x32, bsx::TxStates::IN_CHAIN)},
        bsx::ActionTypes::SEND_LOCK_TXA_REFUND_SPEND_TX);
}

MunitResult test_watch_asks_each_server_for_the_merkle_path(const MunitParameter params[],
                                                            void *data) NO_THREAD_SAFETY_ANALYSIS
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15144"));
    munit_assert(second.start("15145"));
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    const int now = module.getTime();
    auto a = anchorClient(c_i, "15144", 0, now);
    auto b = anchorClient(c_i, "15145", 1, now);
    const bsx::WatchedTxn wtx = watchSavedTx(0x66, bsx::TxStates::IN_MEMPOOL, false);
    const auto merkle_asked = [&](const std::shared_ptr<bsx::ElectrumClient> &client) {
        return client->waitingForResponse(wtx.m_watched_id,
                                          bsx::ElectrumMessageTypes::GET_MERKLE_PATH);
    };

    for (int cycle = 0; cycle < 2; ++cycle) {
        pollWatched(now);
        historyAtHeight(wtx, TX_HEIGHT);
    }
    munit_assert(merkle_asked(a));
    munit_assert(merkle_asked(b));

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

MunitResult test_watch_asks_each_server_in_turn(const MunitParameter params[],
                                                void *data) NO_THREAD_SAFETY_ANALYSIS
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15142"));
    munit_assert(second.start("15143"));
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15142", 0, now);
    auto b = anchorClient(c_i, "15143", 1, now);
    const bsx::WatchedTxn wtx = watchSavedTx(0x65, bsx::TxStates::IN_MEMPOOL, false);
    const auto asked = [&](const std::shared_ptr<bsx::ElectrumClient> &client) {
        return client->waitingForResponse(wtx.m_watched_id,
                                          bsx::ElectrumMessageTypes::GET_TRANSACTION);
    };

    pollWatched(now);
    munit_assert(asked(a));
    munit_assert_false(asked(b));
    pollWatched(now);
    munit_assert(asked(b));

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

MunitResult test_broadcast_reaches_every_server(const MunitParameter params[], void *data)
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15100"));
    munit_assert(second.start("15101"));
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15100", 0, now);
    auto b = anchorClient(c_i, "15101", 1, now);

    bsx::SwapInfo swap_info = refundSwapInfo(/* initiating */ true);
    swap_info.m_lock_refund_spend_tx_a = partSpend(std::vector<unsigned char>(32, 0x31));
    const auto &swap_id = swap_info.m_swap_id;
    const int64_t action_id = queueRefundSpend(swap_info);
    std::vector<unsigned char> spend_txid;
    munit_assert(0 == c_i->getTxid(spend_txid, swap_info.m_lock_refund_spend_tx_a));
    const nlohmann::json accepted = {{"result", bsx::hex_str(spend_txid)}};
    const auto published = [&]() {
        size_t n{0};
        for (const auto &event : swapEvents(swap_id, bsx::EventLogTypes::TX_STATE_CHANGED)) {
            n += event.m_event_sub_type == bsx::TxStates::PUBLISHED;
        }
        return n;
    };

    munit_assert(0 == module.checkActions(now));
    for (auto &client : {a, b}) {
        munit_assert(client->waitingForResponse(action_id,
                                                bsx::ElectrumMessageTypes::BROADCAST_TRANSACTION));
    }
    broadcastReply(0, action_id, BROADCAST_REFUSED);
    munit_assert(broadcastWaiting(action_id));
    broadcastReply(1, action_id, accepted, spend_txid);
    munit_assert_false(broadcastWaiting(action_id));
    munit_assert_size(published(), ==, 1);
    broadcastReply(1, action_id, BROADCAST_REFUSED);

    munit_assert(0 == module.checkActions(loadActions(swap_id)[0].m_trigger_at));
    munit_assert(broadcastWaiting(action_id));
    broadcastReply(0, action_id, accepted, spend_txid);
    munit_assert_false(broadcastWaiting(action_id));
    broadcastReply(1, action_id, accepted, spend_txid);
    broadcastReply(1, action_id, BROADCAST_REFUSED);
    munit_assert_size(published(), ==, 2);
    munit_assert_size(swapEvents(swap_id, bsx::EventLogTypes::ERROR).size(), ==, 0);

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

MunitResult test_broadcast_refused_by_every_server(const MunitParameter params[], void *data)
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15102"));
    munit_assert(second.start("15103"));
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15102", 0, now);
    auto b = anchorClient(c_i, "15103", 1, now);

    bsx::SwapInfo swap_info = refundSwapInfo(/* initiating */ true);
    swap_info.m_lock_refund_spend_tx_a = partSpend(std::vector<unsigned char>(32, 0x31));
    const auto &swap_id = swap_info.m_swap_id;
    const int64_t action_id = queueRefundSpend(swap_info);
    const auto errors = [&]() { return swapEvents(swap_id, bsx::EventLogTypes::ERROR).size(); };

    munit_assert(0 == module.checkActions(now));
    broadcastReply(0, action_id, BROADCAST_REFUSED);
    munit_assert_size(errors(), ==, 0);
    broadcastReply(1, action_id, BROADCAST_REFUSED);
    munit_assert_size(errors(), ==, 1);
    munit_assert_false(broadcastWaiting(action_id));

    const int64_t retry_at = loadActions(swap_id)[0].m_trigger_at;
    const int64_t clock_offset = module.m_time->m_offset;
    module.m_time->m_offset += retry_at - now;
    munit_assert(0 == module.checkActions(retry_at));
    broadcastReply(0, action_id, BROADCAST_REFUSED);
    munit_assert_size(errors(), ==, 1);
    module.m_time->m_offset += b->m_request_timeout;
    munit_assert(b->live(module.getTime()));
    munit_assert_false(broadcastWaiting(action_id));
    broadcastReply(0, action_id, BROADCAST_REFUSED);
    munit_assert_size(errors(), ==, 2);

    const int64_t next_retry = loadActions(swap_id)[0].m_trigger_at;
    module.m_time->m_offset = clock_offset + next_retry - now;
    munit_assert(0 == module.checkActions(next_retry));
    munit_assert(broadcastWaiting(action_id));
    b->stop();
    broadcastReply(0, action_id, BROADCAST_REFUSED);
    munit_assert_size(errors(), ==, 3);
    module.m_time->m_offset = clock_offset;

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

static int swapTxState(const std::vector<unsigned char> &txid) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    bsx::SwapTx stx;
    munit_assert(0 == module.loadSwapTx(stx, {bsx::FilterData("txid", txid)}));
    module.closeDB();
    return stx.m_state;
}

MunitResult test_lock_spend_is_publishing_once_sent(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15089"));
    auto client = anchoredPartClient("15089");

    const bsx::SwapInfo swap_info = refundSwapInfo(/* initiating */ false);
    const auto &swap_id = swap_info.m_swap_id;
    bsx::SwapTx spend = refundTx(swap_id, bsx::TxTypes::A_LOCK_SPEND, 0x34, bsx::TxStates::CREATED);
    spend.m_tx_data = {0x01, 0x02, 0x03};
    const int64_t action_id =
        queueAction(swap_info, {spend}, bsx::ActionTypes::SEND_LOCK_TXA_SPEND_TX);
    const auto publishing = [&]() {
        return swapEvents(swap_id, bsx::EventLogTypes::TX_STATE_CHANGED).size();
    };

    // No connected server takes it, so it never left the device
    client->stop();
    munit_assert(0 == module.checkActions(module.getTime()));
    munit_assert_int(swapTxState(spend.m_txid), ==, bsx::TxStates::CREATED);
    munit_assert(0 == client->start(module.getTime()));
    module.m_time->m_offset += 35;
    munit_assert(0 == module.checkActions(module.getTime()));
    munit_assert(
        client->waitingForResponse(action_id, bsx::ElectrumMessageTypes::BROADCAST_TRANSACTION));
    munit_assert_int(swapTxState(spend.m_txid), ==, bsx::TxStates::PUBLISHING);
    munit_assert_size(publishing(), ==, 1);

    broadcastReply(0, action_id, BROADCAST_REFUSED);
    munit_assert_int(swapTxState(spend.m_txid), ==, bsx::TxStates::PUBLISHING);
    munit_assert_size(publishing(), ==, 1);
    munit_assert_size(loadActions(swap_id).size(), ==, 1);

    module.m_time->m_offset -= 35;
    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_lock_a_is_publishing_once_sent(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15123"));
    auto client = anchoredPartClient("15123");

    bsx::SwapInfo swap_info = refundSwapInfo(/* initiating */ true);
    swap_info.m_state = bsx::SwapStates::ACCEPTED;
    swap_info.m_created_at = module.getTime();
    const auto &swap_id = swap_info.m_swap_id;
    bsx::SwapTx lock_a = refundTx(swap_id, bsx::TxTypes::A_LOCK, 0x30, bsx::TxStates::CREATED);
    lock_a.m_tx_data = {0x01, 0x02, 0x03};
    const int64_t action_id = queueAction(swap_info, {lock_a}, bsx::ActionTypes::SEND_LOCK_TXA);

    // No connected server takes it, so it never left the device
    client->stop();
    munit_assert(0 == module.checkActions(module.getTime()));
    munit_assert_int(swapTxState(lock_a.m_txid), ==, bsx::TxStates::CREATED);
    munit_assert(0 == client->start(module.getTime()));
    module.m_time->m_offset += 5;
    munit_assert(0 == module.checkActions(module.getTime()));
    munit_assert(
        client->waitingForResponse(action_id, bsx::ElectrumMessageTypes::BROADCAST_TRANSACTION));
    munit_assert_int(swapTxState(lock_a.m_txid), ==, bsx::TxStates::PUBLISHING);

    broadcastReply(0, action_id, BROADCAST_REFUSED);
    munit_assert_int(swapTxState(lock_a.m_txid), ==, bsx::TxStates::PUBLISHING);
    munit_assert_size(loadActions(swap_id).size(), ==, 1);

    broadcastReply(0, action_id, BROADCAST_ACCEPTED, lock_a.m_txid);
    munit_assert_int(swapTxState(lock_a.m_txid), ==, bsx::TxStates::PUBLISHING);
    munit_assert_size(loadActions(swap_id).size(), ==, 1);

    broadcastReply(0, action_id, {{"result", bsx::hex_str(lock_a.m_txid)}}, lock_a.m_txid);
    munit_assert_int(swapTxState(lock_a.m_txid), ==, bsx::TxStates::PUBLISHED);

    module.m_time->m_offset -= 5;
    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_lock_refund_is_publishing_once_sent(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15124"));
    auto client = anchoredPartClient("15124");

    bsx::SwapInfo swap_info = refundSwapInfo(/* initiating */ true);
    swap_info.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_BLOCKS;
    swap_info.m_lock_time_1 = 1;
    auto tx = module.ci(bsx::Coins::PART)->getTransaction();
    auto input = tx->makeInput();
    munit_assert(0 == input->setPrevout(std::vector<unsigned char>(32, 0x30), 0));
    tx->m_vin.push_back(std::move(input));
    munit_assert(0 < tx->to_bytes(swap_info.m_lock_refund_tx_a));
    std::vector<unsigned char> refund_txid;
    munit_assert(0 ==
                 module.ci(bsx::Coins::PART)->getTxid(refund_txid, swap_info.m_lock_refund_tx_a));
    const auto &swap_id = swap_info.m_swap_id;
    const int64_t action_id = queueAction(
        swap_info, {refundTx(swap_id, bsx::TxTypes::A_LOCK, 0x30, bsx::TxStates::CONFIRMED)},
        bsx::ActionTypes::SEND_LOCK_TXA_REFUND_TX);

    // Nothing recorded with no connected server, and the resubmit waits quietly
    client->stop();
    const int64_t tried_from = module.getTime();
    munit_assert(0 == module.checkActions(module.getTime()));
    munit_assert_size(swapEvents(swap_id, bsx::EventLogTypes::TX_STATE_CHANGED).size(), ==, 0);
    munit_assert_size(swapEvents(swap_id, bsx::EventLogTypes::RETRY_ACTION).size(), ==, 0);
    const int64_t due = loadActions(swap_id)[0].m_trigger_at;
    munit_assert_int64(due, >=, tried_from + module.m_settings.m_retry_submit_delay);
    munit_assert_int64(due, <=, module.getTime() + module.m_settings.m_retry_submit_delay);
    munit_assert(0 == client->start(module.getTime()));
    module.m_time->m_offset += module.m_settings.m_retry_submit_delay;
    munit_assert(0 == module.checkActions(module.getTime()));
    munit_assert(
        client->waitingForResponse(action_id, bsx::ElectrumMessageTypes::BROADCAST_TRANSACTION));
    munit_assert_int(swapTxState(refund_txid), ==, bsx::TxStates::PUBLISHING);

    broadcastReply(0, action_id, BROADCAST_REFUSED);
    munit_assert_int(swapTxState(refund_txid), ==, bsx::TxStates::PUBLISHING);

    broadcastReply(0, action_id, {{"result", bsx::hex_str(refund_txid)}}, refund_txid);
    munit_assert_int(swapTxState(refund_txid), ==, bsx::TxStates::PUBLISHED);

    module.m_time->m_offset -= module.m_settings.m_retry_submit_delay;
    client->stop();
    server.stop();
    return MUNIT_OK;
}

static void saveRows(const bsx::SwapInfo &swap_info,
                     const std::vector<bsx::SwapTx> &rows) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    int64_t rowid;
    munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
    for (const auto &row : rows) {
        munit_assert(0 == module.saveSwapTx(rowid, row));
    }
    module.closeDB();
}

static void activateSaved(bsx::SwapInfo swap_info) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    module.activateSwap(swap_info);
    module.closeDB();
}

MunitResult test_publishing_refund_resumes_as_unseen(const MunitParameter params[], void *data)
{
    bsx::SwapInfo swap_info = refundSwapInfo(/* initiating */ true);
    swap_info.m_coin_to = bsx::Coins::PART;
    swap_info.m_state = bsx::SwapStates::SCRIPT_COIN_LOCKED;
    swap_info.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_BLOCKS;
    swap_info.m_lock_time_1 = 10;
    swap_info.m_lock_time_2 = 10;
    const auto &swap_id = swap_info.m_swap_id;
    const auto refund_spends = [&]() {
        size_t n = 0;
        for (const auto &action : loadActions(swap_id)) {
            n += action.m_action_type == bsx::ActionTypes::SEND_LOCK_TXA_REFUND_SPEND_TX;
        }
        return n;
    };
    bsx::SwapTx refund =
        refundTx(swap_id, bsx::TxTypes::A_LOCK_REFUND, 0x31, bsx::TxStates::PUBLISHING);
    refund.m_block_height = 0;
    saveRows(swap_info,
             {refundTx(swap_id, bsx::TxTypes::A_LOCK, 0x30, bsx::TxStates::CONFIRMED), refund});
    activateSaved(swap_info);
    munit_assert_size(refund_spends(), ==, 0);

    munit_assert(0 == module.deactivateSwap(swap_id));
    refund.m_state = bsx::TxStates::IN_MEMPOOL;
    saveRows(swap_info, {refund});
    activateSaved(swap_info);
    munit_assert_size(refund_spends(), ==, 1);
    return MUNIT_OK;
}

MunitResult test_electrum_server_failover(const MunitParameter params[], void *data)
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15104"));
    munit_assert(second.start("15105"));
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    const int64_t clock_offset = module.m_time->m_offset;
    const auto advance = [&](int64_t seconds) {
        module.m_time->m_offset += seconds;
        return module.getTime();
    };
    int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15104", 0, now);
    auto b = anchorClient(c_i, "15105", 1, now);
    munit_assert_ptr_equal(c_i->getElectrumClient(), a.get());

    now = advance(400);
    b->m_time_last_recv = now;
    munit_assert_ptr_equal(c_i->getElectrumClient(), b.get());
    a->m_time_last_recv = now;
    munit_assert_ptr_equal(c_i->getElectrumClient(), b.get());
    c_i->setServerTipHeight(0, TX_HEIGHT + 1000);
    c_i->setServerTipHeight(1, TX_HEIGHT - c_i->m_max_server_lag);
    munit_assert_ptr_equal(c_i->getElectrumClient(), b.get());

    c_i->setServerTipHeight(1, TX_HEIGHT - c_i->m_max_server_lag - 1);
    munit_assert_ptr_equal(c_i->getElectrumClient(), a.get());

    c_i->setServerTipHeight(1, TX_HEIGHT);
    munit_assert(0 == a->getBlockHeader(0, TX_HEIGHT));
    now = advance(a->m_request_timeout + 1);
    a->update(now);
    munit_assert_ptr_equal(c_i->getElectrumClient(), b.get());

    now = advance(300);
    a->m_time_last_recv = now;
    munit_assert_false(b->live(now));
    munit_assert_ptr_equal(c_i->getElectrumClient(), a.get());

    advance(1000);
    munit_assert_ptr_equal(c_i->getElectrumClient(), a.get());
    module.m_time->m_offset = clock_offset;

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

static std::vector<unsigned char> frontierRoot(const bsx::npb::HeaderRoot &root)
{
    bsx::part::MerkleFrontier frontier;
    munit_assert(0 == frontier.fromNodes(root.height + 1, root.frontier));
    std::vector<unsigned char> out(32);
    munit_assert(0 == frontier.root(out.data()));
    return out;
}

static void commitmentReply(int client_id, std::vector<unsigned char> modifier,
                            std::vector<unsigned char> root, int height = TX_HEIGHT + 1)
{
    std::reverse(modifier.begin(), modifier.end());
    std::reverse(root.begin(), root.end());
    nlohmann::json proof = {{"height", height}, {"kernel", {{"root", bsx::hex_str(root)}}}};
    if (!modifier.empty()) {
        proof["stake_modifier"] = bsx::hex_str(modifier);
    }
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = bsx::Coins::PART;
    response->m_client_id = client_id;
    response->m_request.m_message_type = bsx::ElectrumMessageTypes::CHECK_COMMITMENT;
    response->m_request.m_height = height;
    response->m_jdata = {{"result", {{"proofs", nlohmann::json::array({proof})}}}};
    alarm(10);
    module.processElectrumResponse(response);
    alarm(0);
}

static void checkCommitments(int64_t now) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    module.checkChainCommitments(now);
}

static std::vector<unsigned char> flipped(std::vector<unsigned char> bytes)
{
    bytes[0] ^= 0x01;
    return bytes;
}

MunitResult test_commitment_confirmed_by_every_live_server(const MunitParameter params[],
                                                           void *data)
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15107"));
    munit_assert(second.start("15108"));
    auto c_i = module.ci(bsx::Coins::PART);
    anchoredTx(c_i);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15107", 0, now);
    auto b = anchorClient(c_i, "15108", 1, now);

    const bsx::npb::HeaderRoot root = headerRoot(c_i);
    munit_assert(0 == sendHeaderRoot(root));
    for (auto &client : {a, b}) {
        munit_assert(client->waitingForResponse(0, bsx::ElectrumMessageTypes::CHECK_COMMITMENT));
    }
    commitmentReply(1, flipped(root.stake_modifier), frontierRoot(root), TX_HEIGHT + 5);
    commitmentReply(5, flipped(root.stake_modifier), frontierRoot(root));
    commitmentReply(0, root.stake_modifier, frontierRoot(root));
    munit_assert(checkingCommitment());
    munit_assert_int(verifiedHeight(c_i), <, TX_HEIGHT);
    commitmentReply(1, root.stake_modifier, frontierRoot(root));
    munit_assert_false(checkingCommitment());
    munit_assert_int(verifiedHeight(c_i), ==, TX_HEIGHT);
    munit_assert_size(module.m_notified.size(), ==, 0);

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

MunitResult test_commitment_by_majority(const MunitParameter params[], void *data)
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    mock::EchoServer third(/* echo */ false);
    munit_assert(first.start("15117"));
    munit_assert(second.start("15118"));
    munit_assert(third.start("15119"));
    auto c_i = module.ci(bsx::Coins::PART);
    anchoredTx(c_i);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15117", 0, now);
    auto b = anchorClient(c_i, "15118", 1, now);
    auto c = anchorClient(c_i, "15119", 2, now);
    const bsx::npb::HeaderRoot root = headerRoot(c_i);

    munit_assert(0 == sendHeaderRoot(root));
    commitmentReply(0, root.stake_modifier, frontierRoot(root));
    commitmentReply(1, flipped(root.stake_modifier), frontierRoot(root));
    munit_assert(checkingCommitment());
    commitmentReply(2, flipped(root.stake_modifier), frontierRoot(root));
    munit_assert_false(checkingCommitment());
    munit_assert_int(verifiedHeight(c_i), <, TX_HEIGHT);

    munit_assert(0 == sendHeaderRoot(root));
    munit_assert(checkingCommitment());
    commitmentReply(2, flipped(root.stake_modifier), frontierRoot(root));
    commitmentReply(0, root.stake_modifier, frontierRoot(root));
    munit_assert(checkingCommitment());
    commitmentReply(1, root.stake_modifier, frontierRoot(root));
    munit_assert_false(checkingCommitment());
    munit_assert_int(verifiedHeight(c_i), ==, TX_HEIGHT);
    nlohmann::json info;
    munit_assert(0 == module.getInfo(info));
    munit_assert(info["coins"]["PART"]["anchor_dispute"]["url"] == "tcp://127.0.0.1:15119");

    a->stop();
    b->stop();
    c->stop();
    first.stop();
    second.stop();
    third.stop();
    return MUNIT_OK;
}

MunitResult test_commitment_refused_on_a_mismatch(const MunitParameter params[], void *data)
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15109"));
    munit_assert(second.start("15110"));
    auto c_i = module.ci(bsx::Coins::PART);
    anchoredTx(c_i);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15109", 0, now);
    auto b = anchorClient(c_i, "15110", 1, now);

    const bsx::npb::HeaderRoot root = headerRoot(c_i);
    munit_assert(0 == sendHeaderRoot(root));
    commitmentReply(0, root.stake_modifier, frontierRoot(root));
    commitmentReply(1, flipped(root.stake_modifier), frontierRoot(root));
    munit_assert_false(checkingCommitment());
    munit_assert_int(verifiedHeight(c_i), <, TX_HEIGHT);
    munit_assert_size(module.m_notified.size(), ==, 1);
    munit_assert_string_equal(module.m_notified[0].first.c_str(), "error");
    munit_assert_not_null(strstr(module.m_notified[0].second.c_str(), "stake commitment"));
    nlohmann::json info;
    munit_assert(0 == module.getInfo(info));
    munit_assert(info["coins"]["PART"]["anchor_dispute"]["url"] == "tcp://127.0.0.1:15110");

    munit_assert(0 == sendHeaderRoot(root));
    munit_assert(checkingCommitment());
    commitmentReply(0, root.stake_modifier, frontierRoot(root));
    commitmentReply(1, root.stake_modifier, flipped(frontierRoot(root)));
    munit_assert_false(checkingCommitment());
    munit_assert_int(verifiedHeight(c_i), <, TX_HEIGHT);
    munit_assert_size(module.m_notified.size(), ==, 1);

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

MunitResult test_commitment_from_one_server_warns(const MunitParameter params[], void *data)
{
    mock::EchoServer first(/* echo */ false);
    mock::EchoServer second(/* echo */ false);
    munit_assert(first.start("15111"));
    munit_assert(second.start("15112"));
    auto c_i = module.ci(bsx::Coins::PART);
    anchoredTx(c_i);
    const int64_t now = module.getTime();
    auto a = anchorClient(c_i, "15111", 0, now);
    auto b = anchorClient(c_i, "15112", 1, now);
    const int64_t timeout = module.m_anchor_check_timeout;

    const bsx::npb::HeaderRoot root = headerRoot(c_i);
    munit_assert(0 == sendHeaderRoot(root));
    commitmentReply(1, {}, frontierRoot(root));
    munit_assert(checkingCommitment());

    checkCommitments(now + timeout);
    const int64_t clock_offset = module.m_time->m_offset;
    module.m_time->m_offset += timeout + 1;
    commitmentReply(0, root.stake_modifier, frontierRoot(root));
    munit_assert(checkingCommitment());
    commitmentReply(1, {}, frontierRoot(root));
    munit_assert_false(checkingCommitment());
    munit_assert_int(verifiedHeight(c_i), ==, TX_HEIGHT);
    munit_assert_size(module.m_notified.size(), ==, 1);
    munit_assert_string_equal(module.m_notified[0].first.c_str(), "warning");
    module.m_time->m_offset = clock_offset;

    a->stop();
    b->stop();
    first.stop();
    second.stop();
    return MUNIT_OK;
}

MunitResult test_commitment_parent_time_must_match(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    anchoredTx(c_i);
    bsx::npb::HeaderRoot root = headerRoot(c_i);
    root.parent_time += 1;
    munit_assert(0 != sendHeaderRoot(root));
    munit_assert_false(checkingCommitment());
    root.parent_time -= 1;
    munit_assert(0 == sendHeaderRoot(root));
    munit_assert(checkingCommitment());
    return MUNIT_OK;
}

MunitResult test_commitment_needs_the_anchor_parent(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    anchoredTx(c_i, /* with_parent */ false);
    munit_assert(0 != sendHeaderRoot(headerRoot(c_i)));
    munit_assert_false(checkingCommitment());
    return MUNIT_OK;
}

static int sendOffersEstimate(const bsx::npb::OffersEstimate &estimate) NO_THREAD_SAFETY_ANALYSIS
{
    std::vector<unsigned char> message{(unsigned char)bsx::npb::GLUE_OFFERS_ESTIMATE};
    munit_assert(0 == estimate.to_bytes(message, true));
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.dispatchMessage(std::vector<unsigned char>(28, 0xee), message);
}

static std::string estimateState(const std::string &message_id_hex)
{
    std::vector<unsigned char> message_id;
    munit_assert(0 == bsx::decode_hex(message_id, message_id_hex));
    nlohmann::json js;
    munit_assert(0 == module.getOffersEstimate(js, message_id));
    return js["state"];
}

MunitResult test_unsettled_swap_keeps_a_sent_lock(const MunitParameter params[],
                                                  void *data) NO_THREAD_SAFETY_ANALYSIS
{
    const auto save = [](unsigned char id, int lock_state, int state = bsx::SwapStates::TIMEDOUT) {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        bsx::SwapInfo swap_info;
        swap_info.m_swap_id.assign(28, id);
        swap_info.m_request_id.assign(28, id);
        swap_info.m_state = state;
        swap_info.m_initiating = true;
        int64_t rowid;
        munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
        bsx::SwapTx stx;
        stx.m_swap_id = swap_info.m_swap_id;
        stx.m_coin_type = bsx::Coins::LTC;
        stx.m_tx_type = bsx::TxTypes::A_LOCK;
        stx.m_txid.assign(32, id);
        stx.m_state = lock_state;
        munit_assert(0 == module.saveSwapTx(rowid, stx));
        module.closeDB();
        return swap_info.m_swap_id;
    };
    munit_assert_int(module.removeSwap(save(0x6a, bsx::TxStates::PUBLISHED)), ==, 3);
    munit_assert_int(module.removeSwap(save(0x6b, bsx::TxStates::CREATED)), ==, 0);

    const auto abandoned = save(0x6c, bsx::TxStates::PUBLISHED, bsx::SwapStates::ABANDONED);
    nlohmann::json si;
    munit_assert(0 == module.getSwapInfo(si, abandoned, false));
    munit_assert(si["funds_at_risk"] == true);
    munit_assert_int(module.removeSwap(abandoned), ==, 3);
    munit_assert_int(
        module.removeSwap(save(0x6d, bsx::TxStates::PUBLISHED, bsx::SwapStates::ERROR)), ==, 3);

    const auto refunded = save(0x6e, bsx::TxStates::PUBLISHED, bsx::SwapStates::FAILED_REFUNDED);
    si = nlohmann::json();
    munit_assert(0 == module.getSwapInfo(si, refunded, false));
    munit_assert(si["funds_at_risk"] == false);
    munit_assert_int(module.removeSwap(refunded), ==, 0);
    munit_assert_int(
        module.removeSwap(save(0x6f, bsx::TxStates::PUBLISHED, bsx::SwapStates::COMPLETED)), ==, 0);
    return MUNIT_OK;
}

MunitResult test_swap_txns_count_confirms(const MunitParameter params[],
                                          void *data) NO_THREAD_SAFETY_ANALYSIS
{
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    const int tip = c_i->getChainHeight();
    munit_assert_int(tip, ==, TX_HEIGHT);

    bsx::SwapInfo swap_info;
    swap_info.m_swap_id.assign(28, 0x71);
    swap_info.m_request_id.assign(28, 0x71);
    swap_info.m_state = bsx::SwapStates::SCRIPT_COIN_LOCKED;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        int64_t rowid;
        munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
        const auto add_tx = [&](int tx_type, int height, int state) {
            bsx::SwapTx stx;
            stx.m_swap_id = swap_info.m_swap_id;
            stx.m_coin_type = bsx::Coins::PART;
            stx.m_tx_type = tx_type;
            stx.m_block_height = height;
            stx.m_state = state;
            stx.m_txid.assign(32, (unsigned char)tx_type);
            munit_assert(0 == module.saveSwapTx(rowid, stx));
        };
        add_tx(bsx::TxTypes::A_LOCK, tip - 2, bsx::TxStates::CONFIRMED);
        add_tx(bsx::TxTypes::A_LOCK_SPEND, -1, bsx::TxStates::PUBLISHED);
        add_tx(bsx::TxTypes::A_LOCK_REFUND, tip, bsx::TxStates::IN_CHAIN);
        add_tx(bsx::TxTypes::A_LOCK_REFUND_SPEND, -1, bsx::TxStates::CREATED);
        add_tx(bsx::TxTypes::B_LOCK, tip + 1, bsx::TxStates::IN_MEMPOOL);
        add_tx(bsx::TxTypes::B_LOCK_SPEND, -1, bsx::TxStates::CREATED);
        module.closeDB();
    }

    nlohmann::json si;
    munit_assert(0 == module.getSwapInfo(si, swap_info.m_swap_id, false));
    munit_assert_size(si["txns"].size(), ==, 4);
    munit_assert(si["txns"][0]["type"] == "Lock A");
    munit_assert(si["txns"][0]["txid"] ==
                 bsx::hex_str(std::vector<unsigned char>(32, bsx::TxTypes::A_LOCK)));
    munit_assert(si["txns"][0]["state"] == bsx::TxStates::to_str(bsx::TxStates::CONFIRMED));
    munit_assert_int64(si["txns"][0]["confirms"].get<int64_t>(), ==, 3);
    munit_assert_int64(si["txns"][0]["confirms_needed"].get<int64_t>(), ==,
                       c_i->m_blocks_confirmed);
    munit_assert(si["txns"][1]["type"] == "Lock A Spend");
    munit_assert_int64(si["txns"][1]["confirms"].get<int64_t>(), ==, 0);
    munit_assert(si["txns"][2]["type"] == "Lock A pre-Refund");
    munit_assert_int64(si["txns"][2]["confirms"].get<int64_t>(), ==, 1);
    munit_assert(si["txns"][3]["type"] == "Lock B");
    munit_assert_int64(si["txns"][3]["confirms"].get<int64_t>(), ==, 0);
    return MUNIT_OK;
}

MunitResult test_swap_info_refund_times(const MunitParameter params[],
                                        void *data) NO_THREAD_SAFETY_ANALYSIS
{
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    bsx::BlockIndex *tip = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    const int64_t anchor_time = tip->getBlockTime();
    for (int i = 1; i <= 40; i++) {
        tip = timedChild(c_i, tip, anchor_time + 600 * i);
    }
    const int lock_1 = 14400, lock_2 = 7200;
    // Counted in steps of 512 seconds, rounded up
    const int64_t seconds_1 = 29 * 512, seconds_2 = 15 * 512;
    const auto median_below = [&](int blocks) { return anchor_time + 600 * (blocks - 6); };

    const auto info = [&](const std::vector<std::array<int, 3>> &txs,
                          int state = bsx::SwapStates::SCRIPT_COIN_LOCKED,
                          int lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME,
                          bool initiating = true, bool released = false) {
        static unsigned char id{0x90};
        bsx::SwapInfo swap_info;
        swap_info.m_swap_id.assign(28, ++id);
        swap_info.m_request_id.assign(28, id);
        swap_info.m_state = state;
        swap_info.m_initiating = initiating;
        swap_info.m_participating = !initiating;
        swap_info.m_coin_from = bsx::Coins::PART;
        swap_info.m_coin_to = bsx::Coins::LTC;
        swap_info.m_lock_type = lock_type;
        swap_info.m_lock_time_1 = lock_1;
        swap_info.m_lock_time_2 = lock_2;
        {
            BSX_SCOPED_LOCK lock(module.m_mtx_db);
            munit_assert(0 == module.openDB());
            int64_t rowid;
            munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
            for (const auto &[tx_type, tx_state, height] : txs) {
                bsx::SwapTx stx;
                stx.m_swap_id = swap_info.m_swap_id;
                stx.m_coin_type = bsx::Coins::PART;
                stx.m_tx_type = tx_type;
                stx.m_state = tx_state;
                stx.m_block_height = height;
                stx.m_txid.assign(32, (unsigned char)(id + tx_type));
                munit_assert(0 == module.saveSwapTx(rowid, stx));
            }
            // Neither is a release that was sent
            munit_assert(0 == module.logEvent(swap_info.m_swap_id, bsx::EventLogTypes::SENT_MESSAGE,
                                              bsx::npb::GLUE_SWAP_SIGN));
            munit_assert(0 == module.logEvent(swap_info.m_swap_id, bsx::EventLogTypes::RETRY_ACTION,
                                              bsx::npb::GLUE_SWAP_RELEASE));
            if (released) {
                munit_assert(0 == module.logEvent(swap_info.m_swap_id,
                                                  bsx::EventLogTypes::SENT_MESSAGE,
                                                  bsx::npb::GLUE_SWAP_RELEASE));
            }
            module.closeDB();
        }
        nlohmann::json si;
        munit_assert(0 == module.getSwapInfo(si, swap_info.m_swap_id, false));
        return si;
    };
    const auto expect = [](const nlohmann::json &si, int64_t opens_at, int64_t closes_at) {
        const std::string opens = si.value("refund_opens_at", "");
        const std::string closes = si.value("refund_closes_at", "");
        const std::string expect_opens = opens_at ? bsx::unix_to_iso(opens_at) : "";
        const std::string expect_closes = closes_at ? bsx::unix_to_iso(closes_at) : "";
        munit_assert_string_equal(opens.c_str(), expect_opens.c_str());
        munit_assert_string_equal(closes.c_str(), expect_closes.c_str());
    };
    using namespace bsx::TxTypes;
    using namespace bsx::TxStates;
    const std::array<int, 3> lock{A_LOCK, CONFIRMED, TX_HEIGHT + 12};
    const std::array<int, 3> refund{A_LOCK_REFUND, IN_CHAIN, TX_HEIGHT + 38};
    const int64_t opens_at = median_below(12) + seconds_1;

    expect(info({{A_LOCK, IN_MEMPOOL, -1}}), 0, 0);
    expect(info({lock}), opens_at, opens_at + seconds_2);
    expect(info({lock}, bsx::SwapStates::SCRIPT_COIN_LOCKED, bsx::TxLockTypes::SEQUENCE_LOCK_TIME,
                /* initiating */ false),
           opens_at, opens_at + seconds_2);
    expect(info({lock, {A_LOCK_REFUND, IN_MEMPOOL, -1}}), opens_at, opens_at + seconds_2);
    // The second lock counts from the refund, however late that was mined
    expect(info({lock, refund}), opens_at, median_below(38) + seconds_2);
    expect(info({lock, refund, {A_LOCK_REFUND_SPEND, IN_MEMPOOL, -1}}), opens_at,
           median_below(38) + seconds_2);
    // Only this side's own unreleased lock has a time to give up on it
    const auto gives_up_at = [](const nlohmann::json &si) { return si.value("gives_up_at", ""); };
    const int time_lock = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    const int locked = bsx::SwapStates::SCRIPT_COIN_LOCKED;
    munit_assert(gives_up_at(info({lock})) ==
                 bsx::unix_to_iso(opens_at - module.m_settings.m_sc_lock_release_min_margin));
    munit_assert(gives_up_at(info({{A_LOCK, IN_MEMPOOL, -1}})) == "");
    munit_assert(gives_up_at(info({lock}, locked, time_lock, /* initiating */ false)) == "");
    const auto released = info({lock}, locked, time_lock, true, /* released */ true);
    munit_assert(gives_up_at(released) == "");
    expect(released, opens_at, opens_at + seconds_2);
    // A lock mined below the headers kept has no known start
    expect(info({{A_LOCK, CONFIRMED, TX_HEIGHT - 3}}), 0, 0);
    expect(info({{A_LOCK, CONFIRMED, TX_HEIGHT - 3}, refund}), 0, median_below(38) + seconds_2);

    expect(info({lock, {A_LOCK_SPEND, IN_CHAIN, TX_HEIGHT + 20}}), 0, 0);
    expect(info({lock, refund, {A_LOCK_REFUND_SPEND, IN_CHAIN, TX_HEIGHT + 39}}), 0, 0);
    expect(info({lock, refund, {A_LOCK_REFUND_SWIPE, IN_CHAIN, TX_HEIGHT + 39}}), 0, 0);
    expect(info({lock}, bsx::SwapStates::FAILED_REFUNDED), 0, 0);
    expect(
        info({lock}, bsx::SwapStates::SCRIPT_COIN_LOCKED, bsx::TxLockTypes::SEQUENCE_LOCK_BLOCKS),
        0, 0);
    return MUNIT_OK;
}

MunitResult test_broadcast_lock_never_times_out(const MunitParameter params[],
                                                void *data) NO_THREAD_SAFETY_ANALYSIS
{
    const int64_t now = module.getTime();
    const auto save = [&](unsigned char id, int lock_state, int64_t age = 10000,
                          bool signed_here = false, int64_t lock_sigs_at = 0) {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        bsx::SwapInfo swap_info;
        swap_info.m_swap_id.assign(28, id);
        swap_info.m_request_id.assign(28, id);
        swap_info.m_state = bsx::SwapStates::ACCEPTED;
        swap_info.m_initiating = true;
        swap_info.m_created_at = now - age;
        swap_info.m_lock_sigs_at = lock_sigs_at;
        int64_t rowid;
        munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
        bsx::SwapTx stx;
        stx.m_swap_id = swap_info.m_swap_id;
        stx.m_coin_type = bsx::Coins::LTC;
        stx.m_tx_type = bsx::TxTypes::A_LOCK;
        stx.m_txid.assign(32, id);
        stx.m_state = lock_state;
        if (signed_here) {
            stx.m_tx_data.assign(60, id);
        }
        munit_assert(0 == module.saveSwapTx(rowid, stx));
        module.closeDB();
        return swap_info.m_swap_id;
    };
    const auto sent = save(0x7a, bsx::TxStates::PUBLISHED);
    const auto publishing = save(0x7c, bsx::TxStates::PUBLISHING);
    const auto unsent = save(0x7b, bsx::TxStates::CREATED);
    // Held unsent past the send timeout, from its lock sigs where they came; a replayed row holds no tx
    const auto signed_late = save(0x7d, bsx::TxStates::CREATED, 1000, true);
    const auto signed_now = save(0x7e, bsx::TxStates::CREATED, 100, true);
    const auto sigs_late = save(0x7f, bsx::TxStates::CREATED, 0, true, now - 1000);
    const auto replayed = save(0x80, bsx::TxStates::CREATED, 1000);
    std::vector<std::vector<unsigned char>> swap_ids;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.getSwapIdsForAcceptTimeout(swap_ids, now, 3600, 7200, 900));
        module.closeDB();
    }
    auto timed_out = [&](const std::vector<unsigned char> &swap_id) {
        return std::find(swap_ids.begin(), swap_ids.end(), swap_id) != swap_ids.end();
    };
    munit_assert_false(timed_out(sent));
    munit_assert_false(timed_out(publishing));
    munit_assert(timed_out(unsent));
    munit_assert(timed_out(signed_late));
    munit_assert_false(timed_out(signed_now));
    munit_assert(timed_out(sigs_late));
    munit_assert_false(timed_out(replayed));
    return MUNIT_OK;
}

static void saveTestSwap(const std::vector<unsigned char> &swap_id,
                         int state) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    bsx::SwapInfo swap_info;
    swap_info.m_swap_id = swap_id;
    swap_info.m_request_id = swap_id;
    swap_info.m_state = state;
    swap_info.m_coin_from = bsx::Coins::LTC;
    swap_info.m_amount_from = 100000;
    int64_t rowid;
    munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
    module.closeDB();
}

static int storedSwapState(const std::vector<unsigned char> &swap_id) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    bsx::SwapInfo swap_info;
    std::vector<std::string> fields = {"state"};
    munit_assert(0 == module.loadSwapInfo(swap_info, swap_id, &fields));
    module.closeDB();
    return swap_info.m_state;
}

MunitResult test_a_late_swap_error_keeps_the_swap_active(const MunitParameter params[],
                                                         void *data) NO_THREAD_SAFETY_ANALYSIS
{
    const std::vector<unsigned char> swap_id(28, 0x7c);
    saveTestSwap(swap_id, bsx::SwapStates::ACCEPTED);
    bsx::SwapTx lock_a;
    lock_a.m_swap_id = swap_id;
    lock_a.m_txout_value = 99999;
    const size_t notified = module.m_notified.size();
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert_int(module.swapLockATxConfirmed(lock_a), ==, 1);
        munit_assert_int(module.swapLockATxConfirmed(lock_a), ==, 1);
        std::vector<bsx::Event> events;
        munit_assert(
            0 == module.getEvents(events,
                                  {bsx::FilterData("swap_id", swap_id),
                                   bsx::FilterData("event_type", int(bsx::EventLogTypes::ERROR))}));
        munit_assert_size(events.size(), ==, 1);
        module.closeDB();
    }
    munit_assert_int(storedSwapState(swap_id), ==, bsx::SwapStates::ACCEPTED);
    munit_assert_size(module.m_notified.size(), ==, notified + 1);
    munit_assert_int(module.removeSwap(swap_id), ==, 2);
    return MUNIT_OK;
}

MunitResult test_abandon_stops_a_swap(const MunitParameter params[],
                                      void *data) NO_THREAD_SAFETY_ANALYSIS
{
    const std::vector<unsigned char> swap_id(28, 0x7d);
    saveTestSwap(swap_id, bsx::SwapStates::SCRIPT_COIN_LOCKED);
    auto queued = [&]() {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        std::vector<bsx::Action> actions;
        munit_assert(0 == module.getActions(actions, {bsx::FilterData("linked_id", swap_id)}));
        module.closeDB();
        return actions.size();
    };
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        bsx::Action refund;
        refund.m_linked_type = bsx::Concepts::SWAP;
        refund.m_linked_id = swap_id;
        refund.m_action_type = bsx::ActionTypes::SEND_LOCK_TXA_REFUND_TX;
        refund.m_created_at = module.getTime();
        refund.m_trigger_at = refund.m_created_at + 3600;
        int64_t rowid;
        munit_assert(0 == module.saveAction(rowid, refund));
        module.closeDB();
    }
    munit_assert_size(queued(), ==, 1);

    munit_assert_int(module.abandonSwap(swap_id), ==, 0);
    munit_assert_int(storedSwapState(swap_id), ==, bsx::SwapStates::ABANDONED);
    munit_assert_size(queued(), ==, 1);
    munit_assert_int(loadActions(swap_id)[0].m_action_type, ==, bsx::ActionTypes::SEND_SWAP_ENDED);
    munit_assert_int(module.abandonSwap(swap_id), ==, 2);

    const std::vector<unsigned char> completed(28, 0x7e);
    saveTestSwap(completed, bsx::SwapStates::COMPLETED);
    munit_assert_int(module.abandonSwap(completed), ==, 2);
    munit_assert_int(storedSwapState(completed), ==, bsx::SwapStates::COMPLETED);
    return MUNIT_OK;
}

MunitResult test_offers_estimate_round_trip(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    module.m_sent.clear();
    const int64_t clock_offset = module.m_time->m_offset;
    bsx::DepositOptions options;
    options.m_coin_from = bsx::Coins::LTC;
    options.m_coin_to = bsx::Coins::PART;
    options.m_amount_from = 100000000;
    options.m_min_amount_to = 5000000000;
    options.m_min_lock_time = 3600;

    nlohmann::json jr;
    munit_assert(0 == module.requestOffersEstimate(jr, options));
    munit_assert_size(module.m_sent.size(), ==, 1);
    munit_assert_int(module.m_sent[0].first, ==, bsx::npb::GLUE_OFFERS_ESTIMATE_REQUEST);
    bsx::npb::OffersEstimateRequest sent;
    munit_assert(0 ==
                 sent.from_bytes(module.m_sent[0].second.data(), module.m_sent[0].second.size()));
    munit_assert_int(sent.coin_type_from, ==, bsx::Coins::LTC);
    munit_assert_int(sent.amount_from, ==, options.m_amount_from);
    munit_assert_int(sent.spend_all, ==, 1);
    const int confirmations = std::max(module.ci(bsx::Coins::LTC)->m_blocks_confirmed, 1);
    munit_assert_int(sent.wait_seconds, ==, (confirmations + 1) * 150);
    munit_assert_int(sent.min_reputation, ==, bsx::DEFAULT_MIN_REPUTATION);
    munit_assert_int(sent.min_lock_time, ==, 3600);
    const std::string message_id_hex = jr["message_id"];
    munit_assert(estimateState(message_id_hex) == "waiting");

    nlohmann::json again;
    munit_assert(0 == module.requestOffersEstimate(again, options));
    munit_assert(again["message_id"] == message_id_hex);
    munit_assert_size(module.m_sent.size(), ==, 1);
    options.m_min_amount_to += 1;
    nlohmann::json other;
    munit_assert(1 == module.requestOffersEstimate(other, options));
    munit_assert(other["retry_in"] == bsx::BSXModule::OFFERS_ESTIMATE_INTERVAL);

    bsx::npb::OffersEstimate answer;
    munit_assert(0 == bsx::decode_hex(answer.message_id, message_id_hex));
    answer.num_private = 1;
    answer.num_providers = 2;
    answer.num_bridged = 2;
    answer.num_below_minimum = 1;
    munit_assert(0 == sendOffersEstimate(answer));
    std::vector<unsigned char> message_id;
    munit_assert(0 == bsx::decode_hex(message_id, message_id_hex));
    nlohmann::json js;
    munit_assert(0 == module.getOffersEstimate(js, message_id));
    munit_assert(js["state"] == "answered");
    munit_assert(js["num_private"] == 1);
    munit_assert(js["num_providers"] == 2);
    munit_assert(js["num_bridged"] == 2);
    munit_assert(js["num_below_minimum"] == 1);

    module.m_time->m_offset += bsx::BSXModule::OFFERS_ESTIMATE_INTERVAL;
    nlohmann::json later;
    // A server before protocol 18 refuses fields it doesn't know
    const int glue_version = module.m_glue_protocol_version;
    module.m_glue_protocol_version = bsx::npb::PROTOCOL_OFFER_LIMITS - 1;
    munit_assert(0 == module.requestOffersEstimate(later, options));
    module.m_glue_protocol_version = glue_version;
    munit_assert_size(module.m_sent.size(), ==, 2);
    bsx::npb::OffersEstimateRequest unlimited;
    munit_assert(
        0 == unlimited.from_bytes(module.m_sent[1].second.data(), module.m_sent[1].second.size()));
    munit_assert_int(unlimited.min_reputation, ==, 0);
    munit_assert_int(unlimited.min_lock_time, ==, 0);
    module.m_time->m_offset += bsx::BSXModule::OFFERS_ESTIMATE_TIMEOUT;
    munit_assert(estimateState(later["message_id"]) == "none");
    munit_assert(estimateState(message_id_hex) == "answered");

    module.m_fail_sends = true;
    nlohmann::json offline;
    munit_assert(1 == module.requestOffersEstimate(offline, options));
    munit_assert(offline["error"] == "Not connected to the swap server");
    module.m_fail_sends = false;
    module.m_time->m_offset = clock_offset;
    return MUNIT_OK;
}

MunitResult test_bad_tx_reply_closes_db(const MunitParameter params[],
                                        void *data) NO_THREAD_SAFETY_ANALYSIS
{
    bsx::WatchedTxn wtx;
    wtx.m_coin_type = bsx::Coins::PART;
    wtx.m_tx_type = bsx::TxTypes::ITX_PRE_FUNDED;
    wtx.m_swap_id = std::vector<unsigned char>(28, 0x5d);
    wtx.m_txid = std::vector<unsigned char>(32, 0x5e);
    munit_assert(0 == module.addWatchedTransaction(wtx));
    wtx.m_watched_id = module.findWatchedTx(wtx.m_txid)->m_watched_id;

    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    for (const char *tx_hex : {"zz", "0011"}) {
        nlohmann::json jdata = {{"txid", bsx::hex_str(wtx.m_txid)}, {"hex", tx_hex}};
        munit_assert_int(module.updateWatchedTx(wtx, jdata), ==, 1);
        munit_assert_false(module.isDBOpen());
    }
    return MUNIT_OK;
}

static bsx::SwapInfo endedSwap(unsigned char marker, int kind,
                               int protocol_version = 0) NO_THREAD_SAFETY_ANALYSIS
{
    bsx::SwapInfo swap_info;
    swap_info.m_protocol_version = protocol_version;
    swap_info.m_swap_id.assign(28, marker);
    swap_info.m_offer_id.assign(28, marker ^ 0xff);
    swap_info.m_state = bsx::SwapStates::ACCEPTED;
    bsx::OfferData offer;
    offer.m_offer_id = swap_info.m_offer_id;
    offer.m_request_id = swap_info.m_offer_id;
    offer.m_kind = kind;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.saveOffer(offer));
    int64_t rowid;
    munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
    munit_assert(0 == module.closeDB());
    return swap_info;
}

static void setEndedState(bsx::SwapInfo &swap_info, int state) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.setSwapState(swap_info, state));
    munit_assert(0 == module.closeDB());
}

static std::vector<std::vector<unsigned char>>
endedResends(int64_t cutoff) NO_THREAD_SAFETY_ANALYSIS
{
    std::vector<std::vector<unsigned char>> swap_ids;
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.getSwapIdsForEndedResend(swap_ids, cutoff, 3));
    munit_assert(0 == module.closeDB());
    return swap_ids;
}

// Acks the newest message of the type sent for the swap, by the smsg id it went out under
static void ackSwap(const std::vector<unsigned char> &swap_id,
                    int msg_type = bsx::npb::GLUE_SWAP_ENDED) NO_THREAD_SAFETY_ANALYSIS
{
    std::vector<bsx::Event> sent;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.getEvents(sent, {bsx::FilterData("swap_id", swap_id),
                                                  bsx::FilterData("event_type",
                                                                  bsx::EventLogTypes::SENT_MESSAGE),
                                                  bsx::FilterData("event_sub_type", msg_type)}));
        munit_assert(0 == module.closeDB());
    }
    munit_assert(!sent.empty());
    bsx::npb::Ack ack;
    ack.message_id = sent.back().m_linked_id;
    ack.code = bsx::AckCodes::RECEIVED;
    std::vector<unsigned char> data{bsx::npb::GLUE_ACK};
    munit_assert(0 == ack.to_bytes(data, true));
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.processAck({}, data));
}

static void watchScript(const bsx::SwapInfo &swap_info, int tx_type,
                        const std::vector<unsigned char> &script) NO_THREAD_SAFETY_ANALYSIS
{
    bsx::WatchedScript watch;
    watch.m_coin_type = swap_info.m_coin_to;
    watch.m_tx_type = tx_type;
    watch.m_swap_id = swap_info.m_swap_id;
    watch.m_script = script;
    munit_assert(0 == module.addWatchedScript(watch));
}

// By default the server has nothing paying the script of any watch in the range
static void answerWatches(int64_t from_id, int64_t to_id,
                          const nlohmann::json &reply = {{"result", nlohmann::json::array()}},
                          int expect_rv = 0) NO_THREAD_SAFETY_ANALYSIS
{
    for (int64_t id = from_id; id < to_id; id++) {
        auto response = std::make_shared<bsx::ElectrumResponse>();
        response->m_coin_type = bsx::Coins::PART;
        response->m_request.m_watched_id = id;
        response->m_jdata = reply;
        munit_assert_int(module.processListUnspent(response), ==, expect_rv);
    }
}

MunitResult test_refund_handover(const MunitParameter params[],
                                 void *data) NO_THREAD_SAFETY_ANALYSIS
{
    auto c_i = module.ci(bsx::Coins::PART);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    bsx::BlockIndex *tip = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    const uint32_t anchor_time = tip->getBlockTime();
    // The lowest lock whose median time has all its headers
    const int lock_height = TX_HEIGHT + 10;
    for (int i = 1; i <= 24; i++) {
        tip = timedChild(c_i, tip, anchor_time + 600 * i);
    }
    const int64_t clock_offset = module.m_time->m_offset;
    module.m_time->m_offset += c_i->getMedianChainTimePast() - 60 - module.getTime();

    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15076"));
    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15076", c_i.get(), 1, 0));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(module.getTime()));
    c_i->setServerTipHeight(client->m_client_id, tip->m_height);

    const int margin = module.m_settings.m_sc_lock_release_min_margin;
    const auto save = [&](unsigned char tag, bool leads, int coin_to = bsx::Coins::PART,
                          int watch_type = bsx::TxTypes::B_LOCK) {
        bsx::SwapInfo swap_info = refundSwapInfo(leads);
        swap_info.m_swap_id.assign(28, tag);
        swap_info.m_coin_to = coin_to;
        swap_info.m_state = bsx::SwapStates::SCRIPT_COIN_LOCKED;
        swap_info.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
        swap_info.m_lock_time_1 = 3 * 60 * 60;
        swap_info.m_lock_refund_tx_a = partSpend(std::vector<unsigned char>(32, 0x30));
        swap_info.m_lock_refund_spend_tx_a = partSpend(std::vector<unsigned char>(32, 0x31));
        swap_info.m_lock_tx_refund_a_sig_l.assign(71, 0x41);
        swap_info.m_lock_tx_refund_a_sig_f.assign(71, 0x42);
        swap_info.m_lock_tx_a_script.assign(40, 0x43);
        bsx::SwapTx lock_a =
            refundTx(swap_info.m_swap_id, bsx::TxTypes::A_LOCK, tag, bsx::TxStates::CONFIRMED);
        lock_a.m_block_height = lock_height;
        queueAction(swap_info, {lock_a}, bsx::ActionTypes::SEND_REFUND_HANDOVER);
        watchScript(swap_info, watch_type, payTo(tag));
        module.m_sent.clear();
        return swap_info;
    };
    const auto hand_over = [&](const bsx::SwapInfo &swap_info) {
        bsx::Action action = loadActions(swap_info.m_swap_id)[0];
        return module.sendRefundHandover(action);
    };
    const auto marked = [&](const bsx::SwapInfo &swap_info) {
        return swapEvents(swap_info.m_swap_id, bsx::EventLogTypes::REFUND_HANDED_OVER).size();
    };
    const auto log_event = [&](const bsx::SwapInfo &swap_info, int event_type, int sub_type) {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.logEvent(swap_info.m_swap_id, event_type, sub_type));
        module.closeDB();
    };
    const auto waits = [&](const bsx::SwapInfo &swap_info) {
        const int64_t now = module.getTime();
        munit_assert_int(hand_over(swap_info), ==, bsx::ReturnTypes::SUCCESS);
        munit_assert_int64(loadActions(swap_info.m_swap_id)[0].m_trigger_at, >=,
                           now + module.m_settings.m_resend_msg_seconds);
        munit_assert_size(module.m_sent.size(), ==, 0);
        munit_assert_size(marked(swap_info), ==, 0);
    };

    // One condition short at a time. No server has answered for lock tx b's script yet
    module.m_settings.m_sc_lock_release_min_margin = 3600;
    bsx::SwapInfo swap_info = save(0x81, true);
    // Neither is a release that was sent
    log_event(swap_info, bsx::EventLogTypes::SENT_MESSAGE, bsx::npb::GLUE_SWAP_SIGN);
    log_event(swap_info, bsx::EventLogTypes::RETRY_ACTION, bsx::npb::GLUE_SWAP_RELEASE);
    waits(swap_info);
    answerWatches(100000, 100001);
    waits(swap_info);
    // An error isn't an answer
    answerWatches(0, 1000, {{"error", {{"code", 1}, {"message", "busy"}}}}, 1);
    answerWatches(0, 1000, {{"result", nullptr}}, 1);
    waits(swap_info);
    answerWatches(0, 1000);
    // The lock has 1800 s left: a release could still go out with a margin below that
    module.m_settings.m_sc_lock_release_min_margin = 600;
    waits(swap_info);
    module.m_settings.m_sc_lock_release_min_margin = 3600;
    module.m_glue_protocol_version = bsx::npb::PROTOCOL_REFUND_HANDOVER - 1;
    waits(swap_info);
    module.m_glue_protocol_version = 0;
    c_i->setServerTipHeight(client->m_client_id, tip->m_height + 1);
    waits(swap_info);
    c_i->setServerTipHeight(client->m_client_id, tip->m_height);

    munit_assert_int(hand_over(swap_info), ==, bsx::ReturnTypes::SUCCESS);
    munit_assert_size(module.m_sent.size(), ==, 1);
    munit_assert_int(module.m_sent[0].first, ==, bsx::npb::GLUE_REFUND_HANDOVER);
    bsx::npb::RefundHandover sent;
    munit_assert(0 ==
                 sent.from_bytes(module.m_sent[0].second.data(), module.m_sent[0].second.size()));
    std::vector<unsigned char> refund_tx;
    std::string str_error;
    munit_assert(0 == c_i->setSCLockRefundTxSig(refund_tx, swap_info, str_error));
    munit_assert(sent.swap_id == swap_info.m_swap_id);
    munit_assert(sent.lock_refund_tx_a == refund_tx);
    munit_assert(sent.lock_refund_tx_a != swap_info.m_lock_refund_tx_a);
    munit_assert(sent.lock_refund_spend_tx_a == swap_info.m_lock_refund_spend_tx_a);
    munit_assert_size(marked(swap_info), ==, 1);

    // Never released after, even where the timelock alone would allow it
    module.m_settings.m_sc_lock_release_min_margin = 600;
    munit_assert_int(module.sendSwapLockARelease(swap_info.m_swap_id), ==,
                     bsx::ReturnTypes::REMOVE);
    munit_assert_size(module.m_sent.size(), ==, 1);
    munit_assert_size(
        swapEvents(swap_info.m_swap_id, bsx::EventLogTypes::LOCK_RELEASE_ABANDONED_LOCK_CLOSE)
            .size(),
        ==, 1);

    // Resent until the server has it, whatever the conditions read by then
    munit_assert_int(hand_over(swap_info), ==, bsx::ReturnTypes::SUCCESS);
    munit_assert_size(module.m_sent.size(), ==, 2);
    munit_assert_size(marked(swap_info), ==, 1);
    ackSwap(swap_info.m_swap_id, bsx::npb::GLUE_REFUND_HANDOVER);
    munit_assert_int(hand_over(swap_info), ==, bsx::ReturnTypes::REMOVE);
    munit_assert_size(module.m_sent.size(), ==, 2);
    module.m_settings.m_sc_lock_release_min_margin = 3600;

    // A failed send keeps the mark: the server may have the message
    bsx::SwapInfo unsent = save(0x82, true);
    answerWatches(0, 1000);
    module.m_fail_sends = true;
    munit_assert_int(hand_over(unsent), ==, bsx::ReturnTypes::SUCCESS);
    module.m_fail_sends = false;
    munit_assert_size(marked(unsent), ==, 1);

    // A block count lock has no release margin, its refund goes over once the lock has passed
    for (const bool passed : {false, true}) {
        bsx::SwapInfo blocks = save(passed ? 0x8a : 0x8b, true);
        blocks.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_BLOCKS;
        // Lock tx a is 14 blocks below the tip
        blocks.m_lock_time_1 = passed ? 14 : 15;
        {
            BSX_SCOPED_LOCK lock(module.m_mtx_db);
            munit_assert(0 == module.openDB());
            std::vector<std::string> fields = {"lock_type", "lock_time_1"};
            munit_assert(0 == module.updateSwapInfo(blocks, &fields));
            module.closeDB();
        }
        answerWatches(0, 1000);
        munit_assert_int(hand_over(blocks), ==, bsx::ReturnTypes::SUCCESS);
        munit_assert_size(module.m_sent.size(), ==, passed ? 1 : 0);
        munit_assert_size(marked(blocks), ==, passed ? 1 : 0);
    }

    const auto never = [&](const bsx::SwapInfo &swap_info) {
        munit_assert_int(hand_over(swap_info), ==, bsx::ReturnTypes::REMOVE);
        munit_assert_size(module.m_sent.size(), ==, 0);
        munit_assert_size(marked(swap_info), ==, 0);
    };
    bsx::SwapInfo released = save(0x83, true);
    log_event(released, bsx::EventLogTypes::SENT_MESSAGE, bsx::npb::GLUE_SWAP_RELEASE);
    never(released);
    bsx::SwapInfo recovered = save(0x84, true);
    log_event(recovered, bsx::EventLogTypes::SWAP_RECOVERED, 0);
    never(recovered);
    never(save(0x85, /* leads */ false));
    bsx::SwapInfo ended = save(0x88, true);
    setEndedState(ended, bsx::SwapStates::FAILED_REFUNDED);
    module.m_sent.clear();
    never(ended);

    bsx::SwapInfo lock_b_seen = save(0x86, true);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        int64_t rowid;
        munit_assert(0 ==
                     module.saveSwapTx(rowid, refundTx(lock_b_seen.m_swap_id, bsx::TxTypes::B_LOCK,
                                                       0x87, bsx::TxStates::IN_MEMPOOL)));
        module.closeDB();
    }
    answerWatches(0, 1000);
    waits(lock_b_seen);
    bsx::SwapInfo other_watch =
        save(0x8c, true, bsx::Coins::PART, bsx::TxTypes::A_LOCK_REFUND_SWIPE);
    answerWatches(0, 1000);
    waits(other_watch);
    // No server for chain b, so nothing says there is no lock tx b
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    bsx::SwapInfo no_server = save(0x89, true, bsx::Coins::LTC);
    answerWatches(0, 1000);
    waits(no_server);

    module.m_settings.m_sc_lock_release_min_margin = margin;
    module.m_time->m_offset = clock_offset;
    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_refund_handover_is_queued_for_a_leader(const MunitParameter params[], void *data)
{
    for (const bool leads : {true, false}) {
        bsx::SwapInfo swap_info = refundSwapInfo(leads);
        swap_info.m_swap_id.assign(28, leads ? 0x91 : 0x92);
        swap_info.m_coin_to = bsx::Coins::PART;
        swap_info.m_state = bsx::SwapStates::SCRIPT_COIN_LOCKED;
        swap_info.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_BLOCKS;
        swap_info.m_lock_time_1 = 10;
        swap_info.m_lock_time_2 = 10;
        saveRows(swap_info, {refundTx(swap_info.m_swap_id, bsx::TxTypes::A_LOCK, 0x30,
                                      bsx::TxStates::CONFIRMED)});
        for (int i = 0; i < 2; i++) {
            activateSaved(swap_info);
            size_t queued = 0;
            for (const auto &action : loadActions(swap_info.m_swap_id)) {
                queued += action.m_action_type == bsx::ActionTypes::SEND_REFUND_HANDOVER;
            }
            munit_assert_size(queued, ==, leads ? 1 : 0);
        }
        munit_assert(0 == module.deactivateSwap(swap_info.m_swap_id));
    }

    // First tried an hour before the release margin starts, counted from the swap's creation
    const int margin = module.m_settings.m_sc_lock_release_min_margin;
    munit_assert_int(margin, ==, 60 * 60);
    bsx::SwapInfo timed = refundSwapInfo(/* initiating */ true);
    timed.m_swap_id.assign(28, 0x93);
    timed.m_coin_to = bsx::Coins::PART;
    timed.m_state = bsx::SwapStates::SCRIPT_COIN_LOCKED;
    timed.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    timed.m_lock_time_1 = timed.m_lock_time_2 = 512 * 40;
    timed.m_created_at = module.getTime();
    saveRows(timed,
             {refundTx(timed.m_swap_id, bsx::TxTypes::A_LOCK, 0x32, bsx::TxStates::CONFIRMED)});
    activateSaved(timed);
    int64_t first_try{0};
    for (const auto &action : loadActions(timed.m_swap_id)) {
        if (action.m_action_type == bsx::ActionTypes::SEND_REFUND_HANDOVER) {
            first_try = action.m_trigger_at;
        }
    }
    munit_assert_int64(first_try, ==, timed.m_created_at + 512 * 40 - 2 * margin);
    munit_assert(0 == module.deactivateSwap(timed.m_swap_id));
    return MUNIT_OK;
}

MunitResult test_swap_ended_reported_until_acked(const MunitParameter params[],
                                                 void *data) NO_THREAD_SAFETY_ANALYSIS
{
    auto bridged = endedSwap(0x71, bsx::OfferKinds::BRIDGED, MBSX_PROTOCOL_VERSION - 1);
    auto priv = endedSwap(0x72, bsx::OfferKinds::PRIVATE);
    auto running = endedSwap(0x73, bsx::OfferKinds::BRIDGED);

    setEndedState(running, bsx::SwapStates::SCRIPT_COIN_LOCKED);
    munit_assert_size(loadActions(running.m_swap_id).size(), ==, 0);

    setEndedState(bridged, bsx::SwapStates::COMPLETED);
    setEndedState(priv, bsx::SwapStates::FAILED_REFUNDED);
    auto bridged_actions = loadActions(bridged.m_swap_id);
    auto priv_actions = loadActions(priv.m_swap_id);
    munit_assert_size(bridged_actions.size(), ==, 1);
    munit_assert_size(priv_actions.size(), ==, 1);
    munit_assert_int(bridged_actions[0].m_action_type, ==, bsx::ActionTypes::SEND_SWAP_ENDED);

    const int64_t later = module.getTime() + 1;
    munit_assert_size(endedResends(later).size(), ==, 0);

    module.m_sent.clear();
    munit_assert_int(module.sendSwapEnded(priv_actions[0]), ==, bsx::ReturnTypes::REMOVE);
    munit_assert_size(module.m_sent.size(), ==, 1);
    munit_assert_int(module.m_sent[0].first, ==, bsx::npb::GLUE_SWAP_ENDED);
    bsx::npb::SwapEnded sent_priv;
    munit_assert(
        0 == sent_priv.from_bytes(module.m_sent[0].second.data(), module.m_sent[0].second.size()));
    munit_assert_int(sent_priv.protocol_version, ==, module.connectionProtocolVersion());
    const auto unacked = endedResends(later);
    munit_assert_size(unacked.size(), ==, 1);
    munit_assert(unacked[0] == priv.m_swap_id);
    ackSwap(priv.m_swap_id);

    module.m_fail_sends = true;
    munit_assert_int(module.sendSwapEnded(bridged_actions[0]), ==, bsx::ReturnTypes::RETRY);
    module.m_fail_sends = false;
    munit_assert_size(endedResends(later).size(), ==, 0);

    module.m_sent.clear();
    munit_assert_int(module.sendSwapEnded(bridged_actions[0]), ==, bsx::ReturnTypes::REMOVE);
    munit_assert_size(module.m_sent.size(), ==, 1);
    munit_assert_int(module.m_sent[0].first, ==, bsx::npb::GLUE_SWAP_ENDED);
    bsx::npb::SwapEnded sent;
    munit_assert(0 ==
                 sent.from_bytes(module.m_sent[0].second.data(), module.m_sent[0].second.size()));
    munit_assert(sent.swap_id == bridged.m_swap_id);
    munit_assert_int(sent.state, ==, bsx::SwapStates::COMPLETED);
    munit_assert_int(sent.protocol_version, ==, MBSX_PROTOCOL_VERSION - 1);

    auto resends = endedResends(later);
    munit_assert_size(resends.size(), ==, 1);
    munit_assert(resends[0] == bridged.m_swap_id);
    munit_assert_size(endedResends(later - 3600).size(), ==, 0);

    ackSwap(bridged.m_swap_id);
    munit_assert_size(endedResends(later).size(), ==, 0);
    return MUNIT_OK;
}

static bool endedResending(const bsx::SwapInfo &swap_info, int64_t cutoff)
{
    const auto resends = endedResends(cutoff);
    return std::find(resends.begin(), resends.end(), swap_info.m_swap_id) != resends.end();
}

static int sentEndedState() NO_THREAD_SAFETY_ANALYSIS
{
    munit_assert_size(module.m_sent.size(), ==, 1);
    munit_assert_int(module.m_sent[0].first, ==, bsx::npb::GLUE_SWAP_ENDED);
    bsx::npb::SwapEnded sent;
    munit_assert(0 ==
                 sent.from_bytes(module.m_sent[0].second.data(), module.m_sent[0].second.size()));
    return sent.state;
}

static void ackMessage(const std::vector<unsigned char> &smsg_id) NO_THREAD_SAFETY_ANALYSIS
{
    bsx::npb::Ack ack;
    ack.message_id = smsg_id;
    ack.code = bsx::AckCodes::RECEIVED;
    std::vector<unsigned char> data{bsx::npb::GLUE_ACK};
    munit_assert(0 == ack.to_bytes(data, true));
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.processAck({}, data));
}

MunitResult test_claim_reported_when_accepted(const MunitParameter params[],
                                              void *data) NO_THREAD_SAFETY_ANALYSIS
{
    auto swap = endedSwap(0x74, bsx::OfferKinds::BRIDGED);
    const auto sign_id = testSmsgId(swap.m_swap_id, bsx::npb::GLUE_SWAP_SIGN);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        module.logSentMessage(swap.m_swap_id, bsx::npb::GLUE_SWAP_SIGN, sign_id);
        munit_assert(0 == module.closeDB());
    }
    const int64_t later = module.getTime() + 1;

    setEndedState(swap, bsx::SwapStates::NOSCRIPT_TX_REDEEMED);
    auto actions = loadActions(swap.m_swap_id);
    munit_assert_size(actions.size(), ==, 1);
    munit_assert_int(actions[0].m_action_type, ==, bsx::ActionTypes::SEND_SWAP_ENDED);
    module.m_sent.clear();
    munit_assert_int(module.sendSwapEnded(actions[0]), ==, bsx::ReturnTypes::REMOVE);
    munit_assert_int(sentEndedState(), ==, bsx::SwapStates::NOSCRIPT_TX_REDEEMED);
    munit_assert(endedResending(swap, later));

    // Neither the SwapSign's ack nor one naming no sent message ends the report
    ackMessage(sign_id);
    ackMessage(std::vector<unsigned char>(28, 0x5c));
    munit_assert(endedResending(swap, later));
    ackSwap(swap.m_swap_id);
    munit_assert(!endedResending(swap, later));

    setEndedState(swap, bsx::SwapStates::COMPLETED);
    actions = loadActions(swap.m_swap_id);
    munit_assert_int(actions.back().m_action_type, ==, bsx::ActionTypes::SEND_SWAP_ENDED);
    munit_assert(!endedResending(swap, later));
    module.m_sent.clear();
    munit_assert_int(module.sendSwapEnded(actions.back()), ==, bsx::ReturnTypes::REMOVE);
    munit_assert_int(sentEndedState(), ==, bsx::SwapStates::COMPLETED);
    munit_assert(endedResending(swap, later));
    ackSwap(swap.m_swap_id);
    munit_assert(!endedResending(swap, later));
    return MUNIT_OK;
}

static void checkActiveSwaps(int64_t now) NO_THREAD_SAFETY_ANALYSIS
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.checkActiveSwaps(now));
}

MunitResult test_swap_ended_report_outlives_the_swap(const MunitParameter params[],
                                                     void *data) NO_THREAD_SAFETY_ANALYSIS
{
    auto swap = endedSwap(0x75, bsx::OfferKinds::BRIDGED);
    const auto &swap_id = swap.m_swap_id;
    const int64_t now = module.getTime();
    const int64_t resend = module.m_settings.m_resend_msg_seconds;
    munit_assert_int64(resend, ==, 60);
    const auto queue = [&](int action_type, int64_t trigger_at) {
        bsx::Action action;
        action.m_linked_type = bsx::Concepts::SWAP;
        action.m_linked_id = swap_id;
        action.m_action_type = action_type;
        action.m_trigger_at = trigger_at;
        int64_t rowid;
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.saveAction(rowid, action));
        munit_assert(0 == module.closeDB());
    };
    const auto retriesLogged = [&] {
        int64_t num_events{0};
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.countEvents(
                              num_events,
                              {bsx::FilterData("swap_id", swap_id),
                               bsx::FilterData("event_type", bsx::EventLogTypes::RETRY_ACTION)}));
        munit_assert(0 == module.closeDB());
        return num_events;
    };

    // The glue can't be reached as the swap ends and is deactivated
    setEndedState(swap, bsx::SwapStates::COMPLETED);
    queue(bsx::ActionTypes::DEACTIVATE_SWAP, now);
    queue(bsx::ActionTypes::SEND_MERCY_TX, now + 100000);
    module.m_sent.clear();
    module.m_fail_sends = true;
    munit_assert(0 == module.checkActions(now + 1));
    munit_assert_size(module.m_sent.size(), ==, 1);
    auto actions = loadActions(swap_id);
    munit_assert_size(actions.size(), ==, 1);
    munit_assert_int(actions[0].m_action_type, ==, bsx::ActionTypes::SEND_SWAP_ENDED);
    munit_assert_int64(actions[0].m_trigger_at, ==, now + 1 + resend);

    munit_assert(0 == module.checkActions(now + resend));
    munit_assert_size(module.m_sent.size(), ==, 1);
    module.m_fail_sends = false;
    module.m_sent.clear();
    munit_assert(0 == module.checkActions(now + 1 + resend));
    munit_assert_int(sentEndedState(), ==, bsx::SwapStates::COMPLETED);
    munit_assert_size(loadActions(swap_id).size(), ==, 0);

    // Sent but not acked, with the glue gone again: one retry a minute is logged, not one a pass
    const int64_t later = module.getTime() + resend + 1;
    const int64_t logged = retriesLogged();
    module.m_fail_sends = true;
    checkActiveSwaps(later);
    munit_assert(0 == module.checkActions(later));
    munit_assert_int64(retriesLogged(), ==, logged + 2);
    checkActiveSwaps(later + 6);
    munit_assert(0 == module.checkActions(later + 6));
    munit_assert_int64(retriesLogged(), ==, logged + 2);
    munit_assert_size(loadActions(swap_id).size(), ==, 1);
    module.m_fail_sends = false;

    munit_assert(0 == module.removeSwap(swap_id));
    munit_assert_size(loadActions(swap_id).size(), ==, 0);
    return MUNIT_OK;
}

static int64_t refusedSpend(unsigned char marker, int action_type, int tx_type,
                            const char *refusal) NO_THREAD_SAFETY_ANALYSIS
{
    const std::vector<unsigned char> swap_id(28, marker), txid(32, marker);
    bsx::Action action;
    action.m_linked_type = bsx::Concepts::SWAP;
    action.m_linked_id = swap_id;
    action.m_created_at = module.getTime();
    action.m_trigger_at = action.m_created_at;
    action.m_action_type = action_type;
    bsx::SwapTx stx;
    stx.m_swap_id = swap_id;
    stx.m_coin_type = bsx::Coins::PART;
    stx.m_tx_type = tx_type;
    stx.m_txid = txid;
    stx.m_state = bsx::TxStates::CREATED;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        int64_t rowid;
        munit_assert(0 == module.saveAction(rowid, action));
        munit_assert(0 == module.saveSwapTx(rowid, stx));
        munit_assert(0 == module.closeDB());
    }
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = bsx::Coins::PART;
    response->m_client_id = 0;
    response->m_request.m_message_type = bsx::ElectrumMessageTypes::BROADCAST_TRANSACTION;
    response->m_request.m_watched_id = loadActions(swap_id)[0].m_action_id;
    response->m_request.m_txid = txid;
    response->m_jdata = {{"error", {{"message", refusal}}}};
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.processBroadcastTx(response);
}

MunitResult test_refused_lock_b_spend_is_watched(const MunitParameter params[],
                                                 void *data) NO_THREAD_SAFETY_ANALYSIS
{
    munit_assert_int(1, ==,
                     refusedSpend(0x81, bsx::ActionTypes::SEND_LOCK_TXB_SPEND_TX,
                                  bsx::TxTypes::B_LOCK_SPEND,
                                  "sendrawtransaction RPC error: bad-txns-inputs-missingorspent"));
    munit_assert_true(watchingTx(std::vector<unsigned char>(32, 0x81)));

    munit_assert_int(1, ==,
                     refusedSpend(0x82, bsx::ActionTypes::SEND_LOCK_TXB_SPEND_TX,
                                  bsx::TxTypes::B_LOCK_SPEND, "min relay fee not met"));
    munit_assert_false(watchingTx(std::vector<unsigned char>(32, 0x82)));

    munit_assert_int(1, ==,
                     refusedSpend(0x83, bsx::ActionTypes::SEND_LOCK_TXB_REFUND_TX,
                                  bsx::TxTypes::B_LOCK_REFUND, "Missing inputs"));
    munit_assert_true(watchingTx(std::vector<unsigned char>(32, 0x83)));

    munit_assert_int(1, ==,
                     refusedSpend(0x84, bsx::ActionTypes::SEND_LOCK_TXA_SPEND_TX,
                                  bsx::TxTypes::A_LOCK_SPEND, "bad-txns-inputs-missingorspent"));
    munit_assert_false(watchingTx(std::vector<unsigned char>(32, 0x84)));
    return MUNIT_OK;
}

// The SMSG id begins with the hub's send time, big-endian
static std::vector<unsigned char> msgIdAt(int64_t sent_at)
{
    std::vector<unsigned char> id(28, 0x42);
    for (int i = 0; i < 8; ++i) {
        id[i] = (sent_at >> (8 * (7 - i))) & 0xff;
    }
    return id;
}

static int coreTokensHandshake(int version, int64_t balance,
                               int64_t sent_at) NO_THREAD_SAFETY_ANALYSIS;
static int coreTokensMessage(int64_t balance, int64_t sent_at) NO_THREAD_SAFETY_ANALYSIS;

static int coreTokensHandshake(int version, int64_t balance, int64_t sent_at)
{
    bsx::npb::Handshake handshake;
    handshake.version = version;
    handshake.chain = bsx::ChainParams::REGTEST;
    handshake.core_tokens = balance;
    std::vector<unsigned char> msg{bsx::npb::GLUE_HANDSHAKE};
    munit_assert(0 == handshake.to_bytes(msg, true));
    return module.processHandshake(msgIdAt(sent_at), msg);
}

static int coreTokensMessage(int64_t balance, int64_t sent_at)
{
    bsx::npb::CoreTokens tokens;
    tokens.balance = balance;
    std::vector<unsigned char> msg{bsx::npb::GLUE_CORE_TOKENS};
    munit_assert(0 == tokens.to_bytes(msg, true));
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.dispatchMessage(msgIdAt(sent_at), msg);
}

MunitResult test_core_tokens_balance(const MunitParameter params[], void *data)
{
    const auto balance = [&]() {
        nlohmann::json jr;
        munit_assert(0 == module.getCoreTokens(jr));
        return jr;
    };
    const auto shown = [](const char *amount, int64_t at) {
        return nlohmann::json{{"balance", amount}, {"updated_at", at}};
    };
    module.m_notified.clear();
    munit_assert(balance() == nlohmann::json::object());

    // Stored with the hub's time, and the app told
    munit_assert(0 == coreTokensHandshake(MBSX_PROTOCOL_VERSION, 150000000, 2000));
    munit_assert(balance() == shown("1.50000000", 2000));
    munit_assert_size(module.m_notified.size(), ==, 1);
    munit_assert(module.m_notified[0].first == "core_tokens");
    munit_assert(nlohmann::json::parse(module.m_notified[0].second) == shown("1.50000000", 2000));

    munit_assert(0 == coreTokensMessage(100000000, 3000));
    munit_assert(balance() == shown("1.00000000", 3000));
    munit_assert_size(module.m_notified.size(), ==, 2);

    // A balance the hub sent earlier, arriving late, changes nothing
    munit_assert(0 == coreTokensMessage(900000000, 2500));
    munit_assert(balance() == shown("1.00000000", 3000));
    munit_assert_size(module.m_notified.size(), ==, 2);

    // The same balance later: newer, but nothing to tell
    munit_assert(0 == coreTokensMessage(100000000, 4000));
    munit_assert(balance() == shown("1.00000000", 4000));
    munit_assert_size(module.m_notified.size(), ==, 2);
    return MUNIT_OK;
}

// Answers the node client's calls from the headers it is given, keyed by height
struct FakeChainNode {
    std::shared_ptr<bsx::CoinInterface> c_i;
    int tip_height{0};
    std::map<int, std::shared_ptr<bsx::BlockHeader>> headers;

    static std::string hashOf(const std::shared_ptr<bsx::BlockHeader> &header)
    {
        uint256 hash;
        munit_assert(0 == header->getBlockHash(hash));
        return hash.ToString();
    }
    std::string handle(const Received &request)
    {
        const nlohmann::json call = nlohmann::json::parse(request.body);
        const std::string method = call["method"];
        const nlohmann::json params = call["params"];
        nlohmann::json result;
        if (method == "getblockhash") {
            const int height = params[0];
            if (height == 0) {
                result = c_i->chainParams()->m_genesis_hash.ToString();
            } else if (headers.count(height)) {
                result = hashOf(headers[height]);
            }
        } else if (method == "getblockchaininfo") {
            result = {
                {"blocks", tip_height}, {"bestblockhash", "none"}, {"initialblockdownload", false}};
        } else if (method == "getblockheader") {
            for (const auto &[height, header] : headers) {
                if (params[0] != hashOf(header)) {
                    continue;
                }
                if (params[1].get<bool>()) {
                    result = {{"height", height}, {"chainwork", std::string(64, '1')}};
                    if (headers.count(height - 1)) {
                        result["previousblockhash"] = hashOf(headers[height - 1]);
                    }
                } else {
                    std::vector<unsigned char> bytes;
                    munit_assert(0 < header->to_bytes(bytes));
                    result = bsx::hex_str(bytes);
                }
            }
        }
        nlohmann::json body{{"result", result}, {"error", nullptr}, {"id", call["id"]}};
        if (result.is_null()) {
            body["error"] = {{"code", -5}, {"message", "Block not found"}};
        }
        return reply(body.dump());
    }
};

static bool waitUntil(const std::function<bool()> &done)
{
    for (int i = 0; i < 400; ++i) {
        if (done()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    return false;
}

static std::shared_ptr<bsx::NodeClient> nodeFor(std::shared_ptr<bsx::CoinInterface> c_i,
                                                const std::string &url, int id)
{
    auto node = std::make_shared<bsx::NodeClient>(std::make_shared<bsx::TimeKeeper>());
    munit_assert_int(0, ==, node->initialise(url, c_i.get(), id, ""));
    node->setLogin("user", bsx::SecureString("password"));
    c_i->setNodeClient(node);
    c_i->setVerifyStake(false);
    return node;
}

MunitResult test_node_skips_the_glue_anchor(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    nodeFor(c_i, "http://127.0.0.1:1", 9);
    auto parent = anchorParent(c_i);
    std::vector<unsigned char> parent_bytes;
    munit_assert(0 < parent->to_bytes(parent_bytes));
    const std::vector<unsigned char> tip_bytes = anchorBytes(parent, 0x11);
    std::vector<unsigned char> record;
    bsx::npb::push_varint(record, bsx::Coins::PART);
    bsx::npb::push_varint(record, TX_HEIGHT);
    record.insert(record.end(), 32, 0x01);
    record.insert(record.end(), tip_bytes.begin(), tip_bytes.end());
    record.insert(record.end(), parent_bytes.begin(), parent_bytes.end());
    munit_assert_int(0, ==, sendHandshake(record));
    munit_assert_false(checkingAnchor());
    munit_assert_int(c_i->anchorHeight(), <, 0);
    return MUNIT_OK;
}

MunitResult test_node_anchors_the_chain(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    FakeChainNode chain{.c_i = c_i, .tip_height = TX_HEIGHT + 30};
    const int anchor_height = c_i->anchorHeightForTip(chain.tip_height);
    auto parent = anchorParent(c_i);
    auto anchor = c_i->getBlockHeader();
    const std::vector<unsigned char> anchor_bytes = anchorBytes(parent, 0x11);
    munit_assert(0 < anchor->from_bytes(anchor_bytes.data(), anchor_bytes.size()));
    chain.headers = {{anchor_height - 1, parent}, {anchor_height, anchor}};
    FakeHttpServer server([&](const Received &request) { return chain.handle(request); });
    auto node = nodeFor(c_i, server.url(), 9);
    munit_assert_int(0, ==, node->start(0));
    munit_assert(waitUntil([&] { return c_i->anchorHeight() >= 0; }));
    node->stop();
    munit_assert_int(c_i->anchorHeight(), ==, anchor_height);
    bsx::BlockIndex *anchored = c_i->getBlockIndexAtHeight(anchor_height);
    munit_assert(anchored != nullptr);
    const std::string anchored_hash = anchored->m_pblock_hash->ToString();
    const std::string anchor_hash = FakeChainNode::hashOf(anchor);
    munit_assert_string_equal(anchored_hash.c_str(), anchor_hash.c_str());
    return MUNIT_OK;
}

MunitResult test_node_confirms_without_merkle(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    nodeFor(c_i, "http://127.0.0.1:1", 9);
    munit_assert(module.m_settings.m_require_tx_merkle_proof);
    bsx::SwapTx swap_tx = anchoredTx(c_i);
    swap_tx.m_merkle_hash.clear();
    munit_assert_false(confirms(swap_tx));
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    munit_assert(nullptr !=
                 c_i->newBlockHeaderDBLock(TX_HEIGHT + 1, childHeader(c_i, anchor, 0x21)));
    munit_assert_true(confirms(swap_tx));
    return MUNIT_OK;
}

MunitResult test_node_refuses_a_stored_anchor(const MunitParameter params[],
                                              void *data) NO_THREAD_SAFETY_ANALYSIS
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    auto c_i = module.ci(bsx::Coins::LTC);
    const uint32_t anchor_bits = 0x2000ffff, easier_bits = 0x207fffff;
    auto parent = minedHeader(c_i, uint256(), anchor_bits, 0x20);
    uint256 parent_hash;
    munit_assert(0 == parent->getBlockHash(parent_hash));
    auto anchor = minedHeader(c_i, parent_hash, anchor_bits, 0x21);
    auto cheap = minedHeader(c_i, parent_hash, easier_bits, 0x22);
    munit_assert_false(c_i->dissentCarriesWork(TX_HEIGHT, cheap, *anchor));
    munit_assert(nullptr != c_i->newChainAnchorDBLock(TX_HEIGHT, uint256(), anchor, parent));

    FakeChainNode chain{.c_i = c_i, .tip_height = TX_HEIGHT + 1};
    chain.headers = {{TX_HEIGHT - 1, parent}, {TX_HEIGHT, cheap}};
    FakeHttpServer server([&](const Received &request) { return chain.handle(request); });
    auto node = nodeFor(c_i, server.url(), 9);
    munit_assert_int(0, ==, node->start(0));
    munit_assert(waitUntil([&] { return node->live(node->getTime()); }));
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        module.recheckChainAnchor(*c_i);
        module.checkChainAnchors(module.getTime());
    }
    std::shared_ptr<bsx::ElectrumResponse> response;
    munit_assert(waitUntil([&] {
        BSX_SCOPED_LOCK lock(node->m_mtx_response);
        if (node->m_responses.empty()) {
            return false;
        }
        response = node->m_responses.front();
        node->m_responses.pop_front();
        return true;
    }));
    node->stop();
    module.processElectrumResponse(response);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert_false(module.checkingChainAnchor(bsx::Coins::LTC));
    }
    munit_assert_false(c_i->chainSynced(module.getTime()));
    nlohmann::json info;
    munit_assert(0 == module.getInfo(info));
    const std::string url = server.url();
    const std::string dispute_url =
        info["coins"]["LTC"]["anchor_dispute"]["url"].get<std::string>();
    munit_assert_string_equal(dispute_url.c_str(), url.c_str());
    bool notified = false;
    for (const auto &[type, message] : module.m_notified) {
        notified |=
            type == "error" && message.find("does not match the node at") != std::string::npos;
    }
    munit_assert(notified);
    return MUNIT_OK;
}

MunitResult test_node_tip_extends_the_chain(const MunitParameter params[], void *data)
{
    auto c_i = module.ci(bsx::Coins::PART);
    munit_assert(c_i != nullptr);
    c_i->setVerifyStake(false);
    anchoredTx(c_i);
    bsx::BlockIndex *anchor = c_i->getBlockIndexAtHeight(TX_HEIGHT);
    munit_assert(anchor != nullptr);
    const std::vector<unsigned char> child = childHeaderBytes(anchor, 0x31, stakeTarget(anchor));
    uint256 child_hash;
    munit_assert(0 == headerFromBytes(c_i, child)->getBlockHash(child_hash));
    const std::string genesis = c_i->chainParams()->m_genesis_hash.ToString();
    const std::string tip = child_hash.ToString();

    FakeHttpServer node([&](const Received &request) {
        const nlohmann::json call = nlohmann::json::parse(request.body);
        const std::string method = call["method"];
        nlohmann::json result;
        if (method == "getblockhash") {
            result = genesis;
        } else if (method == "getblockchaininfo") {
            result = {
                {"blocks", TX_HEIGHT + 1}, {"bestblockhash", tip}, {"initialblockdownload", false}};
        } else if (method == "getblockheader" && call["params"][0] == tip) {
            result = bsx::hex_str(child);
        }
        return reply(
            nlohmann::json{{"result", result}, {"error", nullptr}, {"id", call["id"]}}.dump());
    });
    bsx::NodeClient client(std::make_shared<bsx::TimeKeeper>());
    munit_assert_int(0, ==, client.initialise(node.url(), c_i.get(), 9, ""));
    client.setLogin("user", bsx::SecureString("password"));
    munit_assert_int(0, ==, client.start(0));
    bsx::BlockIndex *extended = nullptr;
    for (int i = 0; i < 400 && !extended; ++i) {
        extended = c_i->getBlockIndexAtHeight(TX_HEIGHT + 1);
        if (!extended) {
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
    }
    client.stop();
    munit_assert(extended != nullptr);
    munit_assert(*extended->m_pblock_hash == child_hash);
    munit_assert(client.lastError().empty());
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"core_tokens_balance", test_core_tokens_balance, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"unsettled_swap_keeps_a_sent_lock", test_unsettled_swap_keeps_a_sent_lock,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"swap_txns_count_confirms", test_swap_txns_count_confirms, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"swap_info_refund_times", test_swap_info_refund_times, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"broadcast_lock_never_times_out", test_broadcast_lock_never_times_out,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"a_late_swap_error_keeps_the_swap_active",
     test_a_late_swap_error_keeps_the_swap_active, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"abandon_stops_a_swap", test_abandon_stops_a_swap, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"accept_stamped_with_key_time", test_accept_stamped_with_key_time, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"handshake_agrees_version", test_handshake_agrees_version, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_confirm_depth", test_confirm_depth, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_confirm_best_chain_only", test_confirm_best_chain_only, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_confirm_stake", test_confirm_stake, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_stake_state_kept_before_headers", test_stake_state_kept_before_headers,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_stake_target_from_index", test_stake_target_from_index, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_part_header_bits_follow_the_target", test_part_header_bits_follow_the_target,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_stake_source_must_be_verified", test_stake_source_must_be_verified,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_stake_empty_reply", test_stake_empty_reply, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_stake_rejection_backoff", test_stake_rejection_backoff, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_stake_status", test_stake_status, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_stake_proofs_for_a_replaced_block", test_stake_proofs_for_a_replaced_block,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_stake_queued_reply_is_not_a_drop", test_stake_queued_reply_is_not_a_drop,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_stake_state_index_reload", test_stake_state_index_reload, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_confirm_proof_reply", test_confirm_proof_reply, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_proof_reply_height_needs_our_header", test_proof_reply_height_needs_our_header,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_header_root_request", test_header_root_request, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_header_root_committed", test_header_root_committed, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_header_root_reply", test_header_root_reply, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_stake_request_after_drop", test_stake_request_after_drop, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_swipe_must_spend_the_refund_output", test_swipe_must_spend_the_refund_output,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_mercy_must_spend_the_swipe_payout", test_mercy_must_spend_the_swipe_payout,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_refund_spend_resubmits_until_confirmed",
     test_refund_spend_resubmits_until_confirmed, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_refund_resubmits_until_confirmed", test_refund_resubmits_until_confirmed,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_lock_spend_resubmits_until_confirmed", test_lock_spend_resubmits_until_confirmed,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_lock_spend_resubmits_until_refund_confirmed",
     test_lock_spend_resubmits_until_refund_confirmed, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_follower_sends_no_refund_after_its_lock_spend",
     test_follower_sends_no_refund_after_its_lock_spend, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_lock_spend_is_publishing_once_sent", test_lock_spend_is_publishing_once_sent,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_lock_a_is_publishing_once_sent", test_lock_a_is_publishing_once_sent,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_lock_refund_is_publishing_once_sent", test_lock_refund_is_publishing_once_sent,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_publishing_refund_resumes_as_unseen", test_publishing_refund_resumes_as_unseen,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_swipe_resubmits_until_confirmed", test_swipe_resubmits_until_confirmed,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_swipe_resubmits_until_refund_spend_confirmed",
     test_swipe_resubmits_until_refund_spend_confirmed, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_swipe_waits_for_lock_time_2", test_swipe_waits_for_lock_time_2,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_follower_swipes_only_with_lock_b", test_follower_swipes_only_with_lock_b,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_in_chain_follows_the_best_chain", test_in_chain_follows_the_best_chain,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_rejected_spenders_are_bounded", test_rejected_spenders_are_bounded,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_lock_margins", test_lock_margins, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_chain_synced", test_chain_synced, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_anchor_confirmed_by_every_live_server",
     test_anchor_confirmed_by_every_live_server, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_anchor_refused_on_a_mismatch", test_anchor_refused_on_a_mismatch,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_anchor_from_one_server_warns", test_anchor_from_one_server_warns,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_anchor_waits_for_a_live_server", test_anchor_waits_for_a_live_server,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_anchor_silent_server_times_out", test_anchor_silent_server_times_out,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_reloaded_anchor_disputed", test_reloaded_anchor_disputed, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_reloaded_anchor_tie_stands", test_reloaded_anchor_tie_stands, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_unbacked_tip_claim", test_unbacked_tip_claim, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_electrum_servers_selected", test_electrum_servers_selected, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_electrum_server_rotation", test_electrum_server_rotation, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_electrum_bad_replies_move_requests", test_electrum_bad_replies_move_requests,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_stored_watched_tx_asks_history_directly",
     test_stored_watched_tx_asks_history_directly, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_electrum_live_during_restart", test_electrum_live_during_restart,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_anchor_by_majority", test_anchor_by_majority, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_handshake_rejects_malformed_coins", test_handshake_rejects_malformed_coins,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_dispute_cleared_on_restart", test_dispute_cleared_on_restart, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_anchor_dissent_without_work", test_anchor_dissent_without_work,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_broadcast_reaches_every_server", test_broadcast_reaches_every_server,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_stake_header_times_on_acceptance", test_stake_header_times_on_acceptance,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_stake_failed_block_leaves_the_best_chain",
     test_stake_failed_block_leaves_the_best_chain, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_watch_asks_each_server_for_the_merkle_path",
     test_watch_asks_each_server_for_the_merkle_path, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_watch_asks_each_server_in_turn", test_watch_asks_each_server_in_turn,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_broadcast_refused_by_every_server", test_broadcast_refused_by_every_server,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_electrum_server_failover", test_electrum_server_failover, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_commitment_confirmed_by_every_live_server",
     test_commitment_confirmed_by_every_live_server, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_commitment_refused_on_a_mismatch", test_commitment_refused_on_a_mismatch,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_commitment_by_majority", test_commitment_by_majority, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_commitment_from_one_server_warns", test_commitment_from_one_server_warns,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_commitment_parent_time_must_match", test_commitment_parent_time_must_match,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_commitment_needs_the_anchor_parent", test_commitment_needs_the_anchor_parent,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_offers_estimate_round_trip", test_offers_estimate_round_trip, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"bad_tx_reply_closes_db", test_bad_tx_reply_closes_db, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"refund_handover", test_refund_handover, setup_test_confirm, teardown_test_confirm,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"refund_handover_is_queued_for_a_leader", test_refund_handover_is_queued_for_a_leader,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"swap_ended_reported_until_acked", test_swap_ended_reported_until_acked,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"swap_ended_report_outlives_the_swap", test_swap_ended_report_outlives_the_swap,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"claim_reported_when_accepted", test_claim_reported_when_accepted, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"refused_lock_b_spend_is_watched", test_refused_lock_b_spend_is_watched,
     setup_test_confirm, teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_tip_extends_the_chain", test_node_tip_extends_the_chain, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_skips_the_glue_anchor", test_node_skips_the_glue_anchor, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_anchors_the_chain", test_node_anchors_the_chain, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_confirms_without_merkle", test_node_confirms_without_merkle, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_refuses_a_stored_anchor", test_node_refuses_a_stored_anchor, setup_test_confirm,
     teardown_test_confirm, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_confirm_tests() { return tests; }
