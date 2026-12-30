/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "glue_config.h"
#include "mock_echo.h"
#include "munit.h"
#include "sent_messages.h"

#include "BSXModule.h"
#include "arith_uint256.h"
#include "bsx/types.h"
#include "coins/btc_base/interface.h"
#include "coins/btc_base/primitives.h"
#include "electrum.h"
#include "util/str.h"
#include "version.h"

#include <algorithm>
#include <filesystem>
#include <string>

namespace fs = std::filesystem;

static const std::string TEST_DIR = "/tmp/mbsx_unittests/resume";

static bsx::BSXModule module;

void *setup_test_resume(const MunitParameter params[], void *user_data)
{
    fs::create_directories(TEST_DIR);
    fs::remove(TEST_DIR + "/db.sqlite");

    module.setDataDir(TEST_DIR);
    module.setDataChainType(bsx::ChainParams::REGTEST);
    module.m_bridge_enabled = false;
    writeGlueKey(TEST_DIR);
    munit_assert(0 == module.initialise(/* start_thread */ false));
    return nullptr;
}

void teardown_test_resume(void *fixture) { module.finalise(); }

static bool has_swaps()
{
    bool has{false};
    munit_assert(0 == module.hasActiveSwaps(has));
    return has;
}

static bool resumable(bsx::SwapInfo &swap_info, int state)
{
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.setSwapState(swap_info, state));
    munit_assert(0 == module.closeDB());
    return has_swaps();
}

// Whether a swap is resumed after a restart is decided by the swapstates table,
// and a state missing from it, or carrying the wrong flags, is silent: the swap
// is skipped at startup and its watches are never re-added.
MunitResult test_resume(const MunitParameter params[], void *data)
{
    munit_assert_false(has_swaps());

    bsx::SwapInfo swap_info;
    munit_assert(0 == bsx::decode_hex(swap_info.m_swap_id,
                                      "00000000697528480000000000000000000000000000000000000001"));
    munit_assert(0 == module.openDB());
    int64_t record_id;
    munit_assert(0 == module.saveSwapInfo(record_id, swap_info));
    munit_assert(0 == module.closeDB());

    const int resume[] = {
        bsx::SwapStates::ACCEPTED,
        bsx::SwapStates::AWAITING_LOCK_SIGS,
        bsx::SwapStates::SCRIPT_COIN_LOCKED,
        bsx::SwapStates::NOSCRIPT_COIN_LOCKED,
        bsx::SwapStates::SCRIPT_COIN_LOCK_RELEASED,
        bsx::SwapStates::SCRIPT_COIN_LOCK_PREREFUND,
        // Set before the mercy keyshare is spent, and the spend is carried by a
        // queued action, so this must outlive a restart.
        bsx::SwapStates::FAILED_SWIPED_USING_MERCY,
    };
    for (int state : resume) {
        if (!resumable(swap_info, state)) {
            munit_errorf("state %s is not resumed", bsx::SwapStates::to_str(state));
        }
    }

    const int finished[] = {
        bsx::SwapStates::COMPLETED,
        bsx::SwapStates::FAILED,
        bsx::SwapStates::FAILED_REFUNDED,
        bsx::SwapStates::FAILED_SWIPED,
        bsx::SwapStates::FAILED_SWIPED_USED_MERCY,
        bsx::SwapStates::FAILED_SWIPED_MERCY_UNUSED,
        bsx::SwapStates::FAILED_NOTHING_TO_RECOVER,
        bsx::SwapStates::TIMEDOUT,
        bsx::SwapStates::ABANDONED,
        bsx::SwapStates::REJECTED,
        bsx::SwapStates::EXPIRED,
        bsx::SwapStates::ERROR,
    };
    for (int state : finished) {
        if (resumable(swap_info, state)) {
            munit_errorf("state %s is resumed after it ended", bsx::SwapStates::to_str(state));
        }
    }

    // Every state has a row, or getStateInfo answers "no row" for it and the
    // swap it belongs to is neither resumed nor removable.
    for (int state : resume) {
        bsx::StateData state_info;
        munit_assert(0 == module.openDB());
        int rv = module.getStateInfo(state_info, state);
        munit_assert(0 == module.closeDB());
        if (0 != rv) {
            munit_errorf("state %s has no swapstates row", bsx::SwapStates::to_str(state));
        }
    }
    for (int state : finished) {
        bsx::StateData state_info;
        munit_assert(0 == module.openDB());
        int rv = module.getStateInfo(state_info, state);
        munit_assert(0 == module.closeDB());
        if (0 != rv) {
            munit_errorf("state %s has no swapstates row", bsx::SwapStates::to_str(state));
        }
        // removeSwap refuses anything not marked ended, so these two have to
        // agree: a state that is finished but not ended can never be removed.
        if (!state_info.m_swap_ended) {
            munit_errorf("state %s is finished but not swap_ended", bsx::SwapStates::to_str(state));
        }
    }

    // A swap is only resumable if its chain can be too, and that turns on the
    // anchor: only an anchor row carries chain_work, so returning the highest
    // row below the height leaves the module unable to verify a block that
    // confirmed while it was down.
    {
        munit_assert(0 == module.openDB());
        bsx::BlockIndexData bi;
        bi.m_header_data.assign(80, 0x11);
        bi.m_chain_work.assign(32, 0x01);
        bi.m_block_height = 588;
        munit_assert(0 == module.insertBlockIndex(bsx::Coins::BTC, bi));

        bi.m_chain_work.clear();
        bi.m_header_data.assign(80, 0x22);
        bi.m_block_height = 600;
        munit_assert(0 == module.insertBlockIndex(bsx::Coins::BTC, bi));
        bi.m_block_height = 627;
        munit_assert(0 == module.insertBlockIndex(bsx::Coins::BTC, bi));

        bsx::BlockIndexData anchor;
        munit_assert(0 == module.getAnchorHeader(anchor, bsx::Coins::BTC, 627));
        munit_assert(588 == anchor.m_block_height);
        munit_assert(32 == anchor.m_chain_work.size());

        // No anchor at all beats the wrong one: the caller takes a fresh anchor
        // from the bridge rather than trusting a header it cannot chain.
        bsx::BlockIndexData none;
        munit_assert(0 != module.getAnchorHeader(none, bsx::Coins::BTC, 587));
        munit_assert(0 == module.closeDB());
    }

    // Asked before the module has ever run there is no db, and asking must not
    // create one.
    const std::string empty_dir = TEST_DIR + "/empty";
    fs::create_directories(empty_dir);
    fs::remove(empty_dir + "/db.sqlite");
    module.setDataDir(empty_dir);
    munit_assert_false(has_swaps());
    munit_assert_false(fs::exists(empty_dir + "/db.sqlite"));

    module.setDataDir(TEST_DIR);
    return MUNIT_OK;
}

// The accept has no ack of its own on the wire, so what stops the resend is
// what proves delivery: the server's ack, or - participating only - the
// counterparty publishing lock tx a, which it does only on receiving the accept.
MunitResult test_accept_resend(const MunitParameter params[], void *data)
{
    const int64_t now = module.getTime();

    auto save_accepted = [&](bsx::SwapInfo &swap_info, const char *id_hex, bool participating) {
        munit_assert(0 == bsx::decode_hex(swap_info.m_swap_id, id_hex));
        swap_info.m_state = bsx::SwapStates::ACCEPTED;
        swap_info.m_expire_at = now + 3600;
        swap_info.m_participating = participating;
        swap_info.m_initiating = !participating;
        int64_t record_id;
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.saveSwapInfo(record_id, swap_info));
        module.logSentMessage(swap_info.m_swap_id, bsx::npb::MessageTypes::GLUE_SWAP_SIGN,
                              testSmsgId(swap_info.m_swap_id, bsx::npb::GLUE_SWAP_SIGN));
        munit_assert(0 == module.closeDB());
    };

    // A cutoff ahead of now makes every sent event old enough, leaving the
    // delivery conditions as the only thing under test
    auto resending = [&](const bsx::SwapInfo &swap_info) {
        std::vector<std::vector<unsigned char>> swap_ids;
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.getSwapIdsForSignResend(swap_ids, now, now + 60, 6));
        munit_assert(0 == module.closeDB());
        return std::find(swap_ids.begin(), swap_ids.end(), swap_info.m_swap_id) != swap_ids.end();
    };

    bsx::SwapInfo leader;
    save_accepted(leader, "00000000697528480000000000000000000000000000000000000002", false);
    munit_assert(resending(leader));

    bsx::npb::Ack ack;
    ack.message_id = testSmsgId(leader.m_swap_id, bsx::npb::GLUE_SWAP_SIGN);
    ack.code = bsx::AckCodes::RECEIVED;
    std::vector<unsigned char> msg = {bsx::npb::MessageTypes::GLUE_ACK};
    munit_assert(0 == ack.to_bytes(msg, true));
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.processAck({}, msg));
    }
    munit_assert_false(resending(leader));

    // The leader publishes lock tx a itself, so its own broadcast proves nothing
    bsx::SwapInfo published;
    save_accepted(published, "00000000697528480000000000000000000000000000000000000003", false);
    bsx::SwapTx stx;
    stx.m_swap_id = published.m_swap_id;
    stx.m_coin_type = bsx::Coins::LTC;
    stx.m_tx_type = bsx::TxTypes::A_LOCK;
    stx.m_state = bsx::TxStates::IN_MEMPOOL;
    stx.m_txid.assign(32, 0x22);
    int64_t tx_rowid;
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.saveSwapTx(tx_rowid, stx));
    munit_assert(0 == module.closeDB());
    munit_assert(resending(published));

    bsx::SwapInfo follower;
    save_accepted(follower, "00000000697528480000000000000000000000000000000000000004", true);
    munit_assert(resending(follower));

    stx.m_swap_id = follower.m_swap_id;
    stx.m_txid.assign(32, 0x33);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.saveSwapTx(tx_rowid, stx));
    munit_assert(0 == module.closeDB());
    munit_assert_false(resending(follower));

    // The row exists from the offer, so only a state the network confirms counts
    bsx::SwapInfo unpublished;
    save_accepted(unpublished, "00000000697528480000000000000000000000000000000000000005", true);
    stx.m_swap_id = unpublished.m_swap_id;
    stx.m_state = bsx::TxStates::CREATED;
    stx.m_txid.assign(32, 0x44);
    munit_assert(0 == module.openDB());
    munit_assert(0 == module.saveSwapTx(tx_rowid, stx));
    munit_assert(0 == module.closeDB());
    munit_assert(resending(unpublished));

    return MUNIT_OK;
}

bool check_header_pow(std::shared_ptr<bsx::CoinInterface> c_i,
                      std::shared_ptr<bsx::btc_base::BlockHeader> bh);

// A setup waits for both chains' heights
static void anchorChains()
{
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        auto c_i = module.ci(coin);
        auto bh = std::dynamic_pointer_cast<bsx::btc_base::BlockHeader>(c_i->getBlockHeader());
        bh->m_version = 1;
        bh->m_bits = 0x207fffff;
        bh->m_time = module.getTime();
        while (!check_header_pow(c_i, bh)) {
            ++bh->m_nonce;
        }
        const std::vector<unsigned char> chain_work(32, 0x01);
        munit_assert(nullptr != c_i->newChainAnchorDBLock(100, uint256(chain_work.data(), 32), bh));
    }
}

static std::shared_ptr<bsx::ElectrumClient> syncLtcChain(const char *port, int id)
{
    auto c_i = module.ci(bsx::Coins::LTC);
    const int64_t now = module.getTime();
    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise(std::string("tcp://127.0.0.1:") + port, c_i.get(), 1, id));
    c_i->addElectrumServer(client);
    munit_assert(0 == client->start(now));
    c_i->setServerTipHeight(id, c_i->getChainHeight());
    munit_assert(c_i->chainSynced(now));
    return client;
}

static int saveRequest(const bsx::RequestId &request_id, int state, int coin_from = bsx::Coins::LTC,
                       int coin_to = bsx::Coins::BTC, int64_t valid_for = 3600)
{
    std::vector<unsigned char> smsg_id(request_id);
    bsx::db::SwapRequestData data;
    data.m_protocol_version = MBSX_PROTOCOL_VERSION;
    data.m_created_at = module.getTime();
    data.m_state = state;
    data.m_request_id = smsg_id.data();
    bsx::npb::SwapRequest sr;
    sr.expire_at = module.getTime() + valid_for;
    sr.coin_type_from = coin_from;
    sr.coin_type_to = coin_to;
    sr.amount_from = 100000100;
    sr.min_amount_to = 50000000;
    int64_t rowid;
    return module.saveSwapRequest(rowid, data, sr, {});
}

// No module thread runs, so nothing contends for the private m_mtx_swap_state
static int processSetup(const std::vector<unsigned char> &msg_id,
                        const std::vector<unsigned char> &data) NO_THREAD_SAFETY_ANALYSIS;

static int processSetup(const std::vector<unsigned char> &msg_id,
                        const std::vector<unsigned char> &data)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.tryProcessSwapSetup(msg_id, data);
}

static int processHeldSetup(const std::vector<unsigned char> &msg_id,
                            const std::vector<unsigned char> &data) NO_THREAD_SAFETY_ANALYSIS;

static int processHeldSetup(const std::vector<unsigned char> &msg_id,
                            const std::vector<unsigned char> &data)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.processSwapSetup(msg_id, data);
}

// The held setup's next try, or -1 once it is no longer held
static int64_t heldSetupRetryAt(const std::vector<unsigned char> &msg_id,
                                bool retry) NO_THREAD_SAFETY_ANALYSIS;

static int64_t heldSetupRetryAt(const std::vector<unsigned char> &msg_id, bool retry)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    if (retry) {
        module.retryHeldSwapSetups(module.getTime());
    }
    auto held = module.m_held_swap_setups.find(msg_id);
    return held == module.m_held_swap_setups.end() ? -1 : held->second.m_retry_at;
}

static int activate(bsx::SwapInfo &swap_info) NO_THREAD_SAFETY_ANALYSIS;

static int activate(bsx::SwapInfo &swap_info)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    int rv = module.activateSwap(swap_info);
    munit_assert(0 == module.closeDB());
    return rv;
}

static int processLockSigs(const std::vector<unsigned char> &data) NO_THREAD_SAFETY_ANALYSIS;

static int processLockSigs(const std::vector<unsigned char> &data)
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    return module.tryProcessSwapLockSigs({}, data);
}

// No module thread runs, so nothing contends for the private m_mtx_accept
static int recordAccept(nlohmann::json &ai,
                        const std::vector<unsigned char> &offer_id) NO_THREAD_SAFETY_ANALYSIS;

static int recordAccept(nlohmann::json &ai, const std::vector<unsigned char> &offer_id)
{
    bsx::OfferData offer;
    return module.recordAccept(ai, offer, offer_id);
}

MunitResult test_accepted_offer(const MunitParameter params[], void *data)
{
    const int64_t now = module.getTime();
    const int64_t dust = 1000, max_money = 2100000000000000LL;

    bsx::SwapRequestInfo request;
    request.m_coin_from = bsx::Coins::LTC;
    request.m_coin_to = bsx::Coins::BTC;
    request.m_amount_from = 100000100;
    request.m_min_amount_to = 50000000;

    // Mirrored: the offerer gives BTC and wants two LTC for each.
    bsx::OfferData bridged;
    bridged.m_kind = bsx::OfferKinds::BRIDGED;
    bridged.m_coin_from = bsx::Coins::BTC;
    bridged.m_coin_to = bsx::Coins::LTC;
    bridged.m_amount_from = 200000000;
    bridged.m_amount_to = 400000000;
    bridged.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    bridged.m_lock_time_1 = 48 * 60 * 60;
    bridged.m_lock_time_2 = 48 * 60 * 60;
    bridged.m_fee_rate_from = 1000;
    bridged.m_fee_rate_to = 1000;

    // The bid is sized from the lease, so the swap is a fraction of the offer at its rate
    bsx::SwapInfo swap;
    swap.m_coin_from = bsx::Coins::BTC;
    swap.m_coin_to = bsx::Coins::LTC;
    swap.m_amount_from = 50000000;
    swap.m_amount_to = 100000000;
    swap.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    swap.m_lock_time_1 = 48 * 60 * 60;
    swap.m_lock_time_2 = 48 * 60 * 60;
    swap.m_fee_rate_from = 1000;
    swap.m_fee_rate_to = 1000;

    std::string str_error;
    auto match = [&](const bsx::SwapInfo &swap_info, const bsx::OfferData &offer) {
        return bsx::BSXModule::matchesAcceptedOffer(swap_info, offer, request, dust, max_money,
                                                    str_error);
    };
    munit_assert(match(swap, bridged));
    munit_assert(str_error.empty());

    // Drift allowed: max(20, amount_to / 1e6) plus one unit of amount_from, worth 2 here
    {
        bsx::SwapInfo drifted = swap;
        drifted.m_amount_to = 100000100;
        munit_assert(match(drifted, bridged));
        drifted.m_amount_to = 99999899;
        munit_assert(match(drifted, bridged));
        drifted.m_amount_to = 100000102;
        munit_assert(!match(drifted, bridged));
        munit_assert(str_error.rfind("floor: ", 0) == 0);
    }
    {
        bsx::SwapInfo dearer = swap;
        dearer.m_amount_to = 100000103;
        munit_assert(!match(dearer, bridged));
        munit_assert_string_equal(str_error.c_str(), "rate");

        bsx::SwapInfo cheaper = swap;
        cheaper.m_amount_to = 99999898;
        munit_assert(!match(cheaper, bridged));
        munit_assert_string_equal(str_error.c_str(), "rate");
    }
    {
        bsx::SwapInfo wrong_coin = swap;
        wrong_coin.m_coin_to = bsx::Coins::PART;
        munit_assert(!match(wrong_coin, bridged));
        munit_assert_string_equal(str_error.c_str(), "coins");
    }
    for (int field = 0; field < 3; field++) {
        bsx::SwapInfo wrong_lock = swap;
        (field == 0 ? wrong_lock.m_lock_type
                    : (field == 1 ? wrong_lock.m_lock_time_1 : wrong_lock.m_lock_time_2)) += 1;
        munit_assert(!match(wrong_lock, bridged));
        munit_assert_string_equal(str_error.c_str(), "lock terms");
    }
    {
        bsx::SwapInfo dear_fees = swap;
        dear_fees.m_fee_rate_to += 1;
        munit_assert(!match(dear_fees, bridged));
        munit_assert_string_equal(str_error.c_str(), "fee rates above the offer's");
        dear_fees = swap;
        dear_fees.m_fee_rate_from += 1;
        munit_assert(!match(dear_fees, bridged));

        bsx::SwapInfo cheap_fees = swap;
        cheap_fees.m_fee_rate_from -= 1;
        munit_assert(match(cheap_fees, bridged));
        for (int field = 0; field < 2; field++) {
            cheap_fees = swap;
            (field == 0 ? cheap_fees.m_fee_rate_from : cheap_fees.m_fee_rate_to) -= 20;
            munit_assert(!match(cheap_fees, bridged));
            munit_assert_string_equal(str_error.c_str(), "fee rates below the offer's");
        }
    }
    {
        // At the offer's rate, but under min_amount_to
        bsx::SwapInfo short_swap = swap;
        short_swap.m_amount_from = 49999999;
        short_swap.m_amount_to = 99999998;
        munit_assert(!match(short_swap, bridged));
        munit_assert(str_error.rfind("floor: ", 0) == 0);
    }

    // Private: the request's own orientation, and amounts held exactly
    bsx::OfferData private_offer = bridged;
    private_offer.m_kind = bsx::OfferKinds::PRIVATE;
    private_offer.m_coin_from = bsx::Coins::LTC;
    private_offer.m_coin_to = bsx::Coins::BTC;
    private_offer.m_amount_from = 100000000;
    private_offer.m_amount_to = 50000000;
    bsx::SwapInfo private_swap = swap;
    private_swap.m_coin_from = bsx::Coins::LTC;
    private_swap.m_coin_to = bsx::Coins::BTC;
    private_swap.m_amount_from = 100000000;
    private_swap.m_amount_to = 50000000;
    munit_assert(match(private_swap, private_offer));
    for (int field = 0; field < 2; field++) {
        bsx::SwapInfo moved = private_swap;
        (field == 0 ? moved.m_amount_from : moved.m_amount_to) -= 1;
        munit_assert(!match(moved, private_offer));
        munit_assert_string_equal(str_error.c_str(), "amounts");
    }
    {
        // Accepted below the minimum: the setup is held to the offer, not to min_amount_to
        bsx::OfferData low = private_offer;
        low.m_amount_to = 49999999;
        bsx::SwapInfo low_swap = private_swap;
        low_swap.m_amount_to = 49999999;
        munit_assert(match(low_swap, low));
    }
    {
        // 1.9 BTC for 4 LTC gives 0.47500047 BTC for the lease, under the 0.5 minimum
        bsx::OfferData cheap = bridged;
        cheap.m_amount_from = 190000000;
        bsx::SwapInfo cheap_swap = swap;
        cheap_swap.m_amount_from = 47500000;
        cheap_swap.m_amount_to = 100000000;
        munit_assert(match(cheap_swap, cheap));
        cheap_swap.m_amount_from = 47025000;
        cheap_swap.m_amount_to = 99000000;
        munit_assert(!match(cheap_swap, cheap));
        munit_assert(str_error.rfind("floor: ", 0) == 0);
    }

    // Reverse bridged: the offer in the request's orientation, so the app pays amount_from
    bsx::SwapRequestInfo request_r = request;
    request_r.m_coin_to = bsx::Coins::FIRO;
    request_r.m_min_amount_to = 49000000;
    bsx::OfferData reversed = bridged;
    reversed.m_coin_from = bsx::Coins::LTC;
    reversed.m_coin_to = bsx::Coins::FIRO;
    reversed.m_amount_from = 400000000;
    reversed.m_amount_to = 200000000;
    bsx::SwapInfo swap_r = swap;
    swap_r.m_coin_from = bsx::Coins::LTC;
    swap_r.m_coin_to = bsx::Coins::FIRO;
    swap_r.m_amount_from = 100000000;
    swap_r.m_amount_to = 50000000;
    auto match_r = [&](int64_t amount_from, int64_t amount_to) {
        bsx::SwapInfo swap_info = swap_r;
        swap_info.m_amount_from = amount_from;
        swap_info.m_amount_to = amount_to;
        return bsx::BSXModule::matchesAcceptedOffer(swap_info, reversed, request_r, dust, max_money,
                                                    str_error);
    };
    munit_assert(match_r(100000000, 50000000));
    munit_assert(match_r(100000000, 50000050));
    munit_assert(match_r(100000000, 49999951));
    munit_assert(!match_r(100000000, 50000051));
    munit_assert_string_equal(str_error.c_str(), "rate");
    munit_assert(!match_r(100000000, 49999950));
    munit_assert_string_equal(str_error.c_str(), "rate");
    munit_assert(!match_r(96000000, 48000000));
    munit_assert(str_error.rfind("floor: ", 0) == 0);
    munit_assert(!match_r(100000200, 50000100));
    munit_assert(str_error.rfind("floor: ", 0) == 0);
    {
        bsx::SwapInfo mirrored = swap_r;
        std::swap(mirrored.m_coin_from, mirrored.m_coin_to);
        std::swap(mirrored.m_amount_from, mirrored.m_amount_to);
        munit_assert(!match(mirrored, reversed));
        munit_assert_string_equal(str_error.c_str(), "coins");
    }

    // The first pair is mainnet's LTC -> BTC rate, where one sat is worth ~1318 litoshis
    const std::vector<std::pair<int64_t, int64_t>> rates{{3120000, 4111759013},
                                                         {4111759013, 3120000},
                                                         {98765431, 123456791},
                                                         {200000000, 400000000}};
    for (bool reverse : {false, true}) {
        for (const auto &[offer_from, offer_to] : rates) {
            for (int64_t lease : {50000000LL, 98999999LL, 123456789LL, 199999999LL}) {
                bsx::SwapRequestInfo sized_request = reverse ? request_r : request;
                sized_request.m_amount_from = lease;
                sized_request.m_min_amount_to = 1;
                bsx::OfferData offer = reverse ? reversed : bridged;
                offer.m_amount_from = offer_from;
                offer.m_amount_to = offer_to;
                const int64_t gives = reverse ? offer_to : offer_from;
                const int64_t wants = reverse ? offer_from : offer_to;
                const int64_t sized =
                    (int64_t)(arith_uint256((uint64_t)lease) * arith_uint256((uint64_t)gives) /
                              arith_uint256((uint64_t)wants))
                        .GetLow64();
                bsx::SwapInfo swap_info = reverse ? swap_r : swap;
                swap_info.m_amount_from = reverse ? lease : sized;
                swap_info.m_amount_to = reverse ? sized : lease;
                munit_assert(bsx::BSXModule::matchesAcceptedOffer(swap_info, offer, sized_request,
                                                                  dust, max_money, str_error));

                (reverse ? swap_info.m_amount_to : swap_info.m_amount_from) = sized * 999 / 1000;
                munit_assert(!bsx::BSXModule::matchesAcceptedOffer(swap_info, offer, sized_request,
                                                                   dust, max_money, str_error));
                munit_assert_string_equal(str_error.c_str(), "rate");
            }
        }
    }

    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }
    const bsx::RequestId request_a(28, 0xa1), request_b(28, 0xa2);
    const std::vector<unsigned char> offer_a(28, 0xb1), offer_b(28, 0xb2);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveRequest(request_a, bsx::SwapRequestStates::ACCEPT_SENT));
        munit_assert(0 == saveRequest(request_b, bsx::SwapRequestStates::OFFER_RECEIVED));
        bsx::OfferData row = private_offer;
        row.m_offer_id = offer_a;
        row.m_request_id = request_a;
        row.m_expire_at = now + 3600;
        munit_assert(0 == module.saveOffer(row));
        munit_assert(0 == module.setOfferChosen(offer_a, true));
        row.m_offer_id = offer_b;
        row.m_request_id = request_b;
        munit_assert(0 == module.saveOffer(row));
        munit_assert(0 == module.setOfferChosen(offer_b, true));

        bsx::OfferData loaded;
        bsx::SwapRequestInfo loaded_request;
        munit_assert(0 == module.loadAcceptedOffer(loaded, loaded_request, offer_a, request_a));
        munit_assert(loaded_request.m_request_id == request_a);
        // Field 23 naming another request's offer
        munit_assert(0 != module.loadAcceptedOffer(loaded, loaded_request, offer_b, request_a));
        // A request not waiting on its accept
        munit_assert(0 != module.loadAcceptedOffer(loaded, loaded_request, offer_b, request_b));
        munit_assert(0 == module.closeDB());
    }

    // A swap that waited in RECEIVED across a restart is judged again at signing.
    auto save_swap = [&](unsigned char id, const bsx::SwapInfo &terms) {
        bsx::SwapInfo swap_info = terms;
        swap_info.m_swap_id.assign(28, id);
        swap_info.m_request_id = request_a;
        swap_info.m_offer_id = offer_a;
        swap_info.m_initiating = true;
        swap_info.m_state = bsx::SwapStates::RECEIVED;
        swap_info.m_expire_at = now + 3600;
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        int64_t rowid;
        munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
        munit_assert(0 == module.closeDB());
        return swap_info.m_swap_id;
    };
    auto swap_state = [&](const std::vector<unsigned char> &swap_id) {
        bsx::SwapInfo swap_info;
        std::vector<std::string> fields = {"state"};
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.loadSwapInfo(swap_info, swap_id, &fields));
        munit_assert(0 == module.closeDB());
        return swap_info.m_state;
    };
    bsx::SwapInfo dear_swap = private_swap;
    dear_swap.m_fee_rate_from += 1;
    const auto matching = save_swap(0xc1, private_swap), dear = save_swap(0xc2, dear_swap);

    munit_assert(0 == module.finalise());
    munit_assert(0 == module.initialise(/* start_thread */ false));
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }

    nlohmann::json ai;
    munit_assert(0 != module.signSwapSetup(ai, dear));
    munit_assert(ai["error"] == "The swap does not match the accepted offer");
    munit_assert_int(swap_state(dear), ==, bsx::SwapStates::REJECTED);

    // Past the re-check, the empty txs are what stop it
    ai.clear();
    munit_assert(0 != module.signSwapSetup(ai, matching));
    munit_assert(ai["error"] == "The offer failed verification");
    munit_assert_int(swap_state(matching), ==, bsx::SwapStates::RECEIVED);

    // A request past its expiry whose state has not caught up, under a swap with time left
    const bsx::RequestId request_x(28, 0xae);
    const std::vector<unsigned char> offer_x(28, 0xbe), late(28, 0xce);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveRequest(request_x, bsx::SwapRequestStates::ACCEPT_SENT,
                                      bsx::Coins::LTC, bsx::Coins::BTC, /* valid_for */ 0));
        bsx::OfferData row = private_offer;
        row.m_offer_id = offer_x;
        row.m_request_id = request_x;
        row.m_expire_at = now + 3600;
        munit_assert(0 == module.saveOffer(row));
        munit_assert(0 == module.setOfferChosen(offer_x, true));
        bsx::SwapInfo swap_info = private_swap;
        swap_info.m_swap_id = late;
        swap_info.m_request_id = request_x;
        swap_info.m_offer_id = offer_x;
        swap_info.m_initiating = true;
        swap_info.m_state = bsx::SwapStates::RECEIVED;
        swap_info.m_expire_at = now + 3600;
        int64_t rowid;
        munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
        munit_assert(0 == module.closeDB());
    }
    ai.clear();
    munit_assert(0 != module.signSwapSetup(ai, late));
    munit_assert(ai["error"] == "The offer has expired");
    munit_assert_int(swap_state(late), ==, bsx::SwapStates::RECEIVED);

    // An accept released since the setup arrived holds nothing to sign against
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.setOfferChosen(offer_a, false));
        munit_assert(0 == module.closeDB());
    }
    ai.clear();
    munit_assert(0 != module.signSwapSetup(ai, matching));
    munit_assert(ai["error"] == "The swap does not match the accepted offer");

    // Through the handler: a setup past every refusal fails next on its empty
    // change script, which is 5 where the refusals are 4.
    module.m_settings.m_debug = true;
    const bsx::RequestId request_c(28, 0xa3);
    const std::vector<unsigned char> offer_c(28, 0xb3);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveRequest(request_c, bsx::SwapRequestStates::ACCEPT_SENT));
        bsx::OfferData row = private_offer;
        row.m_offer_id = offer_c;
        row.m_request_id = request_c;
        row.m_expire_at = now + 3600;
        munit_assert(0 == module.saveOffer(row));
        munit_assert(0 == module.setOfferChosen(offer_c, true));
        munit_assert(0 == module.setOfferChosen(offer_a, true));
        munit_assert(0 == module.closeDB());
    }
    auto setup = [&](const bsx::RequestId &request_id, const std::vector<unsigned char> &offer_id,
                     unsigned char msg_id, bool reversed = false,
                     const std::vector<unsigned char> &provider_key = {},
                     int protocol_version = MBSX_PROTOCOL_VERSION) {
        bsx::npb::SwapSetup msg;
        msg.protocol_version = protocol_version;
        msg.swap_request_id = request_id;
        msg.offer_id = offer_id;
        msg.coin_type_from = reversed ? bsx::Coins::BTC : bsx::Coins::LTC;
        msg.coin_type_to = reversed ? bsx::Coins::LTC : bsx::Coins::BTC;
        msg.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
        msg.lock_time_1 = 48 * 60 * 60;
        msg.lock_time_2 = 48 * 60 * 60;
        msg.expire_at = now + 600;
        if (!provider_key.empty()) {
            std::vector<unsigned char> pubkey, context;
            unsigned char hash[32];
            munit_assert(0 == module.getPubkey(pubkey, provider_key));
            munit_assert(0 == bsx::npb::providerSetupContext(context, msg));
            munit_assert(0 == bsx::npb::providerProofHash(hash, bsx::npb::PROVIDER_SETUP_PROOF,
                                                          pubkey, context));
            munit_assert(0 == module.signCompact(msg.provider_sig, hash, provider_key.data()));
        }
        std::vector<unsigned char> data{bsx::npb::GLUE_SWAP_SETUP};
        munit_assert(0 == msg.to_bytes(data, true));
        return processSetup(std::vector<unsigned char>(28, msg_id), data);
    };
    anchorChains();
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15130"));
    auto client = syncLtcChain("15130", 0);
    munit_assert_int(bsx::RefusalCodes::PROTOCOL_VERSION, ==,
                     setup(request_c, offer_c, 0xd0, false, {}, MBSX_PROTOCOL_VERSION - 1));
    munit_assert_int(bsx::RefusalCodes::CHANGE_ADDRESS, ==, setup(request_c, offer_c, 0xd1));

    // A provider's offer takes only a setup that provider signed
    const bsx::RequestId request_p(28, 0xa8);
    const std::vector<unsigned char> offer_p(28, 0xb8), provider_key(32, 0x51);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveRequest(request_p, bsx::SwapRequestStates::ACCEPT_SENT));
        bsx::OfferData row = private_offer;
        row.m_offer_id = offer_p;
        row.m_request_id = request_p;
        row.m_expire_at = now + 3600;
        munit_assert(0 == module.getPubkey(row.m_provider_key, provider_key));
        row.m_provider_label = "Papa";
        munit_assert(0 == module.saveOffer(row));
        munit_assert(0 == module.setOfferChosen(offer_p, true));
        munit_assert(0 == module.closeDB());
    }
    munit_assert_int(bsx::RefusalCodes::PROVIDER_SIGNATURE, ==, setup(request_p, offer_p, 0xf1));
    munit_assert_int(bsx::RefusalCodes::PROVIDER_SIGNATURE, ==,
                     setup(request_p, offer_p, 0xf2, false, std::vector<unsigned char>(32, 0x52)));
    munit_assert_int(bsx::RefusalCodes::CHANGE_ADDRESS, ==,
                     setup(request_p, offer_p, 0xf3, false, provider_key));
    munit_assert_int(bsx::RefusalCodes::NO_ACCEPTED_OFFER, ==, setup(request_c, offer_a, 0xd2));
    munit_assert_int(bsx::RefusalCodes::NO_ACCEPTED_OFFER, ==, setup(request_c, {}, 0xd3));
    // request_a already holds a swap under its one accept
    save_swap(0xc3, private_swap);
    munit_assert_int(bsx::RefusalCodes::REQUEST_HAS_SWAP, ==, setup(request_a, offer_a, 0xd4));

    // A setup other than the offer spends that offer and reopens the request
    munit_assert_int(bsx::RefusalCodes::COINS, ==,
                     setup(request_c, offer_c, 0xd5, /* reversed */ true));
    const std::vector<unsigned char> offer_e(28, 0xb5);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        bsx::OfferData rejected;
        munit_assert(0 == module.loadOffer(rejected, offer_c));
        munit_assert_int(rejected.m_state, ==, bsx::OfferStates::REJECTED);
        munit_assert(!rejected.m_chosen);
        std::vector<bsx::SwapRequestInfo> requests;
        munit_assert(0 == module.getSwapRequestList(requests, &request_c));
        munit_assert_size(requests.size(), ==, 1);
        munit_assert_int(requests[0].m_state, ==, bsx::SwapRequestStates::OFFER_RECEIVED);
        munit_assert(0 == module.closeDB());
    }
    ai.clear();
    munit_assert_int(1, ==, recordAccept(ai, offer_c));
    munit_assert(ai["error"] == "The server's swap did not match this offer");

    // Another offer accepted: the rejected swap left on the request holds nothing
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        bsx::OfferData row = private_offer;
        row.m_offer_id = offer_e;
        row.m_request_id = request_c;
        row.m_expire_at = now + 3600;
        munit_assert(0 == module.saveOffer(row));
        munit_assert(0 == module.setOfferChosen(offer_e, true));
        munit_assert(0 ==
                     module.updateSwapRequestState(request_c, bsx::SwapRequestStates::ACCEPT_SENT));
        bsx::SwapInfo rejected_swap = private_swap;
        rejected_swap.m_swap_id.assign(28, 0xd6);
        rejected_swap.m_request_id = request_c;
        rejected_swap.m_offer_id = offer_c;
        rejected_swap.m_state = bsx::SwapStates::REJECTED;
        rejected_swap.m_expire_at = now + 3600;
        int64_t rowid;
        munit_assert(0 == module.saveSwapInfo(rowid, rejected_swap));
        munit_assert(0 == module.closeDB());
    }
    munit_assert_int(bsx::RefusalCodes::CHANGE_ADDRESS, ==, setup(request_c, offer_e, 0xd7));
    // Resent after the refusal, it is refused again rather than ignored
    munit_assert_int(bsx::RefusalCodes::REFUSED_BEFORE, ==, setup(request_c, offer_e, 0xd6));

    // Only a private offer the app follows takes the reverse lock time 1
    module.m_settings.m_debug = false;
    auto lock_setup = [&](unsigned char tag, bool reverse, int lock_time_1,
                          int kind = bsx::OfferKinds::PRIVATE) {
        const bsx::RequestId request_id(28, tag);
        const std::vector<unsigned char> offer_id(28, tag + 1);
        {
            BSX_SCOPED_LOCK lock(module.m_mtx_db);
            munit_assert(0 == module.openDB());
            munit_assert(0 == saveRequest(request_id, bsx::SwapRequestStates::ACCEPT_SENT));
            bsx::OfferData row = private_offer;
            row.m_offer_id = offer_id;
            row.m_request_id = request_id;
            row.m_expire_at = now + 3600;
            row.m_lock_time_1 = lock_time_1;
            row.m_kind = kind;
            row.m_fee_rate_from = 10000;
            row.m_fee_rate_to = 10000;
            if (reverse) {
                std::swap(row.m_coin_from, row.m_coin_to);
                std::swap(row.m_amount_from, row.m_amount_to);
            }
            munit_assert(0 == module.saveOffer(row));
            munit_assert(0 == module.setOfferChosen(offer_id, true));
            munit_assert(0 == module.closeDB());
        }
        bsx::npb::SwapSetup msg;
        msg.protocol_version = MBSX_PROTOCOL_VERSION;
        msg.swap_request_id = request_id;
        msg.offer_id = offer_id;
        msg.coin_type_from = reverse ? bsx::Coins::BTC : bsx::Coins::LTC;
        msg.coin_type_to = reverse ? bsx::Coins::LTC : bsx::Coins::BTC;
        msg.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
        msg.lock_time_1 = lock_time_1;
        msg.lock_time_2 = 48 * 60 * 60;
        msg.fee_rate_from = 10000;
        msg.fee_rate_to = 10000;
        msg.expire_at = now + 600;
        if (kind == bsx::OfferKinds::BRIDGED) {
            msg.bsx_bid_id.assign(28, tag + 3);
        }
        std::vector<unsigned char> data{bsx::npb::GLUE_SWAP_SETUP};
        munit_assert(0 == msg.to_bytes(data, true));
        return processSetup(std::vector<unsigned char>(28, tag + 2), data);
    };
    munit_assert_int(bsx::RefusalCodes::LOCK_TERMS, ==, lock_setup(0xe0, true, 48 * 60 * 60));
    munit_assert_int(4, !=, lock_setup(0xe4, true, 12 * 60 * 60));
    munit_assert_int(bsx::RefusalCodes::LOCK_TERMS, ==, lock_setup(0xe8, false, 12 * 60 * 60));
    munit_assert_int(4, !=, lock_setup(0xec, false, 48 * 60 * 60));
    munit_assert_int(bsx::RefusalCodes::LOCK_TERMS, ==,
                     lock_setup(0xf0, true, 60 * 60, bsx::OfferKinds::BRIDGED));
    munit_assert_int(4, !=, lock_setup(0xf4, true, 48 * 60 * 60, bsx::OfferKinds::BRIDGED));
    munit_assert_int(4, !=, lock_setup(0xf8, true, 12 * 60 * 60, bsx::OfferKinds::BRIDGED));

    // Refused while the BTC chain isn't synced, a setup is held and tried again on the update tick
    // until a try gives a final answer or the hold runs out
    auto held_setup = [&](unsigned char tag) {
        const bsx::RequestId request_id(28, tag);
        const std::vector<unsigned char> offer_id(28, tag + 1);
        {
            BSX_SCOPED_LOCK lock(module.m_mtx_db);
            munit_assert(0 == module.openDB());
            munit_assert(0 == saveRequest(request_id, bsx::SwapRequestStates::ACCEPT_SENT));
            bsx::OfferData row = private_offer;
            row.m_offer_id = offer_id;
            row.m_request_id = request_id;
            row.m_expire_at = now + 3600;
            row.m_lock_time_1 = 12 * 60 * 60;
            row.m_fee_rate_from = 10000;
            row.m_fee_rate_to = 10000;
            std::swap(row.m_coin_from, row.m_coin_to);
            std::swap(row.m_amount_from, row.m_amount_to);
            munit_assert(0 == module.saveOffer(row));
            munit_assert(0 == module.setOfferChosen(offer_id, true));
            munit_assert(0 == module.closeDB());
        }
        bsx::npb::SwapSetup msg;
        msg.protocol_version = MBSX_PROTOCOL_VERSION;
        msg.swap_request_id = request_id;
        msg.offer_id = offer_id;
        msg.coin_type_from = bsx::Coins::BTC;
        msg.coin_type_to = bsx::Coins::LTC;
        msg.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
        msg.lock_time_1 = 12 * 60 * 60;
        msg.lock_time_2 = 48 * 60 * 60;
        msg.fee_rate_from = 10000;
        msg.fee_rate_to = 10000;
        msg.expire_at = now + 600;
        std::vector<unsigned char> data{bsx::npb::GLUE_SWAP_SETUP};
        munit_assert(0 == msg.to_bytes(data, true));
        const std::vector<unsigned char> msg_id(28, tag + 2);
        munit_assert_int(bsx::ReturnTypes::RETRY, ==, processHeldSetup(msg_id, data));
        return std::pair{msg_id, offer_id};
    };
    munit_assert_int(
        bsx::RefusalCodes::MALFORMED, ==,
        processHeldSetup(std::vector<unsigned char>(28, 0xc7), {bsx::npb::GLUE_SWAP_SETUP, 0x80}));
    const int64_t clock_offset = module.m_time->m_offset;
    const auto [held_id, held_offer] = held_setup(0xc8);
    const int64_t first_try = heldSetupRetryAt(held_id, false);
    munit_assert_int64(first_try, ==,
                       module.getTime() + bsx::BSXModule::HELD_SWAP_SETUP_RETRY_SECONDS);
    munit_assert_int64(heldSetupRetryAt(held_id, true), ==, first_try);
    module.m_time->m_offset += bsx::BSXModule::HELD_SWAP_SETUP_RETRY_SECONDS;
    munit_assert_int64(heldSetupRetryAt(held_id, true), ==,
                       module.getTime() + bsx::BSXModule::HELD_SWAP_SETUP_RETRY_SECONDS);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.setOfferChosen(held_offer, false));
        munit_assert(0 == module.closeDB());
    }
    module.m_time->m_offset += bsx::BSXModule::HELD_SWAP_SETUP_RETRY_SECONDS;
    munit_assert_int64(heldSetupRetryAt(held_id, true), ==, -1);

    const auto [stale_id, stale_offer] = held_setup(0xcc);
    module.m_time->m_offset += bsx::BSXModule::HELD_SWAP_SETUP_SECONDS + 1;
    munit_assert_int64(heldSetupRetryAt(stale_id, true), ==, -1);
    module.m_time->m_offset = clock_offset;
    module.m_settings.m_debug = true;
    client->stop();
    server.stop();

    return MUNIT_OK;
}

MunitResult test_lock_sigs(const MunitParameter params[], void *data)
{
    const int64_t now = module.getTime();
    module.m_settings.m_debug = true;
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }
    anchorChains();
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15131"));
    auto client = syncLtcChain("15131", 1);

    // In the request's orientation, so the app leads whatever the kind
    auto accepted_offer = [&](unsigned char id, int kind) {
        bsx::OfferData row;
        row.m_offer_id.assign(28, id + 1);
        row.m_request_id.assign(28, id);
        row.m_kind = kind;
        row.m_coin_from = bsx::Coins::LTC;
        row.m_coin_to = bsx::Coins::BTC;
        row.m_amount_from = 100000000;
        row.m_amount_to = 50000000;
        row.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
        row.m_lock_time_1 = 48 * 60 * 60;
        row.m_lock_time_2 = 48 * 60 * 60;
        row.m_fee_rate_from = 1000;
        row.m_fee_rate_to = 1000;
        row.m_expire_at = now + 3600;
        row.m_change_script.assign(20, 0x11);
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == saveRequest(row.m_request_id, bsx::SwapRequestStates::ACCEPT_SENT));
        munit_assert(0 == module.saveOffer(row));
        munit_assert(0 == module.saveOfferAccept(row));
        munit_assert(0 == module.closeDB());
        return row;
    };
    auto setup = [&](const bsx::OfferData &offer, unsigned char msg_id, bool sig_f, bool otves_f,
                     bool bid = true) {
        bsx::npb::SwapSetup msg;
        msg.protocol_version = MBSX_PROTOCOL_VERSION;
        msg.swap_request_id = offer.m_request_id;
        msg.offer_id = offer.m_offer_id;
        if (bid && offer.m_kind == bsx::OfferKinds::BRIDGED) {
            msg.bsx_bid_id.assign(28, 0x77);
        }
        msg.coin_type_from = bsx::Coins::LTC;
        msg.coin_type_to = bsx::Coins::BTC;
        msg.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
        msg.lock_time_1 = 48 * 60 * 60;
        msg.lock_time_2 = 48 * 60 * 60;
        msg.expire_at = now + 600;
        if (sig_f) {
            msg.lock_tx_a_refund_sig_f.assign(71, 0xaa);
        }
        if (otves_f) {
            msg.lock_tx_a_refund_spend_otves_f.assign(196, 0xbb);
        }
        std::vector<unsigned char> data{bsx::npb::GLUE_SWAP_SETUP};
        munit_assert(0 == msg.to_bytes(data, true));
        return processSetup(std::vector<unsigned char>(28, msg_id), data);
    };

    // Past the signature check its missing chain b pubkey fails it: 1, where the check gives 4
    const auto private_row = accepted_offer(0xa0, bsx::OfferKinds::PRIVATE);
    const auto bridged_row = accepted_offer(0xa2, bsx::OfferKinds::BRIDGED);
    munit_assert_int(bsx::RefusalCodes::REFUND_SIGS, ==, setup(private_row, 0xd1, false, false));
    munit_assert_int(bsx::RefusalCodes::KEYS, ==, setup(private_row, 0xd2, true, true));
    munit_assert_int(bsx::RefusalCodes::KEYS, ==, setup(bridged_row, 0xd3, false, false));
    munit_assert_int(bsx::RefusalCodes::REFUND_SIGS, ==, setup(bridged_row, 0xd4, true, false));
    munit_assert_int(bsx::RefusalCodes::REFUND_SIGS, ==, setup(bridged_row, 0xd5, false, true));
    munit_assert_int(bsx::RefusalCodes::NO_NETWORK_BID, ==,
                     setup(bridged_row, 0xd8, false, false, /* bid */ false));

    auto save_swap = [&](unsigned char id, int state, size_t sig_f_size) {
        bsx::SwapInfo swap_info;
        swap_info.m_swap_id.assign(28, id);
        swap_info.m_request_id = bridged_row.m_request_id;
        swap_info.m_offer_id = bridged_row.m_offer_id;
        swap_info.m_coin_from = bsx::Coins::LTC;
        swap_info.m_coin_to = bsx::Coins::BTC;
        swap_info.m_initiating = true;
        swap_info.m_state = state;
        swap_info.m_expire_at = now + 600;
        swap_info.m_lock_tx_refund_a_sig_f.assign(sig_f_size, 0xaa);
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        int64_t rowid;
        munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
        module.logSentMessage(swap_info.m_swap_id, bsx::npb::MessageTypes::GLUE_SWAP_SIGN,
                              testSmsgId(swap_info.m_swap_id, bsx::npb::GLUE_SWAP_SIGN));
        munit_assert(0 == module.closeDB());
        return swap_info.m_swap_id;
    };
    auto lock_sigs = [&](const std::vector<unsigned char> &swap_id, unsigned char sig_f,
                         bool otves_f) {
        bsx::npb::SwapLockSigs msg;
        msg.swap_id = swap_id;
        msg.lock_tx_a_refund_sig_f.assign(71, sig_f);
        if (otves_f) {
            msg.lock_tx_a_refund_spend_otves_f.assign(196, 0xbb);
        }
        std::vector<unsigned char> data{bsx::npb::GLUE_SWAP_LOCK_SIGS};
        munit_assert(0 == msg.to_bytes(data, true));
        return processLockSigs(data);
    };
    auto load = [&](const std::vector<unsigned char> &swap_id) {
        bsx::SwapInfo swap_info;
        std::vector<std::string> fields = {"state", "lock_tx_refund_a_sig_f"};
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.loadSwapInfo(swap_info, swap_id, &fields));
        munit_assert(0 == module.closeDB());
        return swap_info;
    };

    const auto received = save_swap(0xc1, bsx::SwapStates::RECEIVED, 0);
    const auto awaiting = save_swap(0xc2, bsx::SwapStates::AWAITING_LOCK_SIGS, 0);
    const auto accepted = save_swap(0xc3, bsx::SwapStates::ACCEPTED, 71);

    munit_assert_int(bsx::RefusalCodes::MALFORMED, ==, lock_sigs(awaiting, 0xaa, false));
    munit_assert_int(bsx::RefusalCodes::SWAP_STATE, ==, lock_sigs(received, 0xaa, true));
    munit_assert_int(bsx::RefusalCodes::UNKNOWN_SWAP, ==,
                     lock_sigs(std::vector<unsigned char>(28, 0xc9), 0xaa, true));
    munit_assert_int(bsx::ReturnTypes::DUPLICATE, ==, lock_sigs(accepted, 0xaa, true));
    munit_assert_int(bsx::RefusalCodes::SWAP_STATE, ==, lock_sigs(accepted, 0xab, true));
    // Its txs are empty here, so the signatures cannot verify and are not kept
    munit_assert_int(bsx::RefusalCodes::REFUND_SIGS, ==, lock_sigs(awaiting, 0xaa, true));
    const auto unchanged = load(awaiting);
    munit_assert_int(unchanged.m_state, ==, bsx::SwapStates::AWAITING_LOCK_SIGS);
    munit_assert(unchanged.m_lock_tx_refund_a_sig_f.empty());

    auto apply_actions = [&](const std::vector<unsigned char> &swap_id) {
        std::vector<bsx::Action> actions;
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.getActions(actions, {bsx::FilterData("linked_id", swap_id)}));
        munit_assert(0 == module.closeDB());
        return std::count_if(actions.begin(), actions.end(), [](const bsx::Action &a) {
            return bsx::ActionTypes::APPLY_LOCK_SIGS == a.m_action_type;
        });
    };
    const auto stranded = save_swap(0xc4, bsx::SwapStates::AWAITING_LOCK_SIGS, 71);
    munit_assert_int(0, ==, apply_actions(stranded));
    munit_assert_int(bsx::ReturnTypes::DUPLICATE, ==, lock_sigs(stranded, 0xaa, true));
    munit_assert_int(1, ==, apply_actions(stranded));
    munit_assert_int(bsx::ReturnTypes::DUPLICATE, ==, lock_sigs(stranded, 0xaa, true));
    munit_assert_int(1, ==, apply_actions(stranded));
    munit_assert_int(0, ==, apply_actions(accepted));

    const auto restarted = save_swap(0xc5, bsx::SwapStates::AWAITING_LOCK_SIGS, 71);
    bsx::SwapInfo restarted_info;
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.loadSwapInfo(restarted_info, restarted));
        munit_assert(0 == module.closeDB());
    }
    activate(restarted_info);
    munit_assert_int(1, ==, apply_actions(restarted));

    auto resending = [&](const std::vector<unsigned char> &swap_id) {
        std::vector<std::vector<unsigned char>> swap_ids;
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.getSwapIdsForSignResend(swap_ids, now, now + 60, 6));
        munit_assert(0 == module.closeDB());
        return std::find(swap_ids.begin(), swap_ids.end(), swap_id) != swap_ids.end();
    };
    munit_assert(resending(awaiting));
    bsx::npb::Ack ack;
    ack.message_id = testSmsgId(awaiting, bsx::npb::GLUE_SWAP_SIGN);
    ack.code = bsx::AckCodes::RECEIVED;
    std::vector<unsigned char> msg = {bsx::npb::MessageTypes::GLUE_ACK};
    munit_assert(0 == ack.to_bytes(msg, true));
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.processAck({}, msg));
    }
    munit_assert_false(resending(awaiting));

    auto timed_out = [&](int64_t at) {
        std::vector<std::vector<unsigned char>> swap_ids;
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.getSwapIdsForAcceptTimeout(swap_ids, at, 3600, 7200, 3600));
        munit_assert(0 == module.closeDB());
        return std::find(swap_ids.begin(), swap_ids.end(), awaiting) != swap_ids.end();
    };
    munit_assert_false(timed_out(now + 599));
    munit_assert(timed_out(now + 600));
    std::vector<unsigned char> id(28, 0x01);
    WriteBE64(id.data(), now - 100);
    munit_assert_int64(bsx::BSXModule::lockSigsTime(id, now), ==, now - 100);
    WriteBE64(id.data(), now + 100);
    munit_assert_int64(bsx::BSXModule::lockSigsTime(id, now), ==, now);
    client->stop();
    server.stop();

    return MUNIT_OK;
}

MunitResult test_sign_ack_sends_lock_a(const MunitParameter params[],
                                       void *data) NO_THREAD_SAFETY_ANALYSIS
{
    const int64_t now = module.getTime();
    auto save_swap = [&](unsigned char id, int lock_a_state, bool initiating = true,
                         int64_t lock_sigs_at = 0) {
        bsx::SwapInfo swap_info;
        swap_info.m_swap_id.assign(28, id);
        swap_info.m_request_id.assign(28, 0x51);
        swap_info.m_created_at = now;
        swap_info.m_lock_sigs_at = lock_sigs_at;
        swap_info.m_coin_from = bsx::Coins::LTC;
        swap_info.m_coin_to = bsx::Coins::BTC;
        swap_info.m_initiating = initiating;
        swap_info.m_state = bsx::SwapStates::ACCEPTED;
        swap_info.m_expire_at = now + 600;
        swap_info.m_lock_tx_refund_a_sig_f.assign(71, 0xaa);
        bsx::SwapTx lock_a;
        lock_a.m_swap_id = swap_info.m_swap_id;
        lock_a.m_coin_type = bsx::Coins::LTC;
        lock_a.m_tx_type = bsx::TxTypes::A_LOCK;
        lock_a.m_state = lock_a_state;
        lock_a.m_txid.assign(32, id);
        lock_a.m_tx_data.assign(60, id);
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        int64_t rowid;
        munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
        if (lock_a_state > 0) {
            munit_assert(0 == module.saveSwapTx(rowid, lock_a));
        }
        module.logSentMessage(swap_info.m_swap_id, bsx::npb::GLUE_SWAP_SIGN,
                              testSmsgId(swap_info.m_swap_id, bsx::npb::GLUE_SWAP_SIGN));
        munit_assert(0 == module.closeDB());
        return swap_info.m_swap_id;
    };
    auto ack = [&](const std::vector<unsigned char> &swap_id, int code) {
        bsx::npb::Ack ack;
        ack.message_id = testSmsgId(swap_id, bsx::npb::GLUE_SWAP_SIGN);
        ack.code = code;
        if (code != bsx::AckCodes::RECEIVED) {
            ack.error_code = bsx::RejectCodes::OFFER_EXPIRED;
        }
        std::vector<unsigned char> msg = {bsx::npb::MessageTypes::GLUE_ACK};
        munit_assert(0 == ack.to_bytes(msg, true));
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.processAck({}, msg));
    };
    auto actions = [&](const std::vector<unsigned char> &swap_id, int action_type) {
        std::vector<bsx::Action> actions;
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.getActions(actions, {bsx::FilterData("linked_id", swap_id)}));
        munit_assert(0 == module.closeDB());
        return std::count_if(actions.begin(), actions.end(),
                             [&](const bsx::Action &a) { return action_type == a.m_action_type; });
    };
    auto state = [&](const std::vector<unsigned char> &swap_id) {
        bsx::SwapInfo swap_info;
        std::vector<std::string> fields = {"state"};
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.loadSwapInfo(swap_info, swap_id, &fields));
        munit_assert(0 == module.closeDB());
        return swap_info.m_state;
    };

    const auto acked = save_swap(0xe1, bsx::TxStates::CREATED);
    munit_assert_int(0, ==, actions(acked, bsx::ActionTypes::SEND_LOCK_TXA));
    ack(acked, bsx::AckCodes::RECEIVED);
    munit_assert_int(1, ==, actions(acked, bsx::ActionTypes::SEND_LOCK_TXA));
    ack(acked, bsx::AckCodes::RECEIVED);
    munit_assert_int(1, ==, actions(acked, bsx::ActionTypes::SEND_LOCK_TXA));

    const auto refused = save_swap(0xe2, bsx::TxStates::CREATED);
    ack(refused, bsx::AckCodes::REJECTED);
    munit_assert_int(state(refused), ==, bsx::SwapStates::REJECTED);
    munit_assert_int(1, ==, actions(refused, bsx::ActionTypes::DEACTIVATE_SWAP));
    munit_assert_int(0, ==, actions(refused, bsx::ActionTypes::SEND_LOCK_TXA));

    const auto publishing = save_swap(0xe3, bsx::TxStates::PUBLISHING);
    ack(publishing, bsx::AckCodes::REJECTED);
    munit_assert_int(state(publishing), ==, bsx::SwapStates::ACCEPTED);
    munit_assert_int(0, ==, actions(publishing, bsx::ActionTypes::DEACTIVATE_SWAP));
    ack(publishing, bsx::AckCodes::RECEIVED);
    munit_assert_int(0, ==, actions(publishing, bsx::ActionTypes::SEND_LOCK_TXA));

    const auto ended = save_swap(0xe4, bsx::TxStates::CREATED);
    ack(ended, bsx::AckCodes::RECEIVED);
    ack(ended, bsx::AckCodes::REJECTED);
    munit_assert_int(state(ended), ==, bsx::SwapStates::REJECTED);
    munit_assert_int(1, ==, actions(ended, bsx::ActionTypes::DEACTIVATE_SWAP));
    auto send_queued = [&](const std::vector<unsigned char> &swap_id) {
        std::vector<bsx::Action> queued;
        {
            BSX_SCOPED_LOCK lock(module.m_mtx_db);
            munit_assert(0 == module.openDB());
            munit_assert(0 == module.getActions(
                                  queued, {bsx::FilterData("linked_id", swap_id),
                                           bsx::FilterData("action_type",
                                                           int(bsx::ActionTypes::SEND_LOCK_TXA))}));
            munit_assert(0 == module.closeDB());
        }
        munit_assert_size(queued.size(), ==, 1);
        munit_assert_int(module.sendSwapLockATx(queued[0]), ==, bsx::ReturnTypes::REMOVE);
        bsx::SwapTx lock_a;
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.loadSwapTx(
                              lock_a, {bsx::FilterData("swap_id", swap_id),
                                       bsx::FilterData("tx_type", int(bsx::TxTypes::A_LOCK))}));
        munit_assert(0 == module.closeDB());
        return lock_a.m_state;
    };
    munit_assert_int(send_queued(ended), ==, bsx::TxStates::CREATED);
    // Its lock sigs came 16 minutes ago: past the 20 its counterparty waits, less the margin
    const auto late = save_swap(0xe7, bsx::TxStates::CREATED, true, now - 16 * 60);
    ack(late, bsx::AckCodes::RECEIVED);
    munit_assert_int(send_queued(late), ==, bsx::TxStates::CREATED);

    const auto followed = save_swap(0xe5, 0, false);
    ack(followed, bsx::AckCodes::REJECTED);
    munit_assert_int(state(followed), ==, bsx::SwapStates::REJECTED);
    munit_assert_int(1, ==, actions(followed, bsx::ActionTypes::DEACTIVATE_SWAP));
    const auto seen = save_swap(0xe6, bsx::TxStates::IN_MEMPOOL, false);
    ack(seen, bsx::AckCodes::REJECTED);
    munit_assert_int(state(seen), ==, bsx::SwapStates::ACCEPTED);
    munit_assert_int(0, ==, actions(seen, bsx::ActionTypes::DEACTIVATE_SWAP));

    return MUNIT_OK;
}

MunitResult test_unchecked_lock_rewatched_by_script(const MunitParameter params[],
                                                    void *data) NO_THREAD_SAFETY_ANALYSIS
{
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }
    bsx::SwapInfo swap;
    swap.m_swap_id.assign(28, 0xd1);
    swap.m_request_id.assign(28, 0xd1);
    swap.m_state = bsx::SwapStates::ACCEPTED;
    swap.m_coin_from = bsx::Coins::LTC;
    swap.m_coin_to = bsx::Coins::BTC;
    swap.m_amount_from = 100000000;
    swap.m_amount_to = 50000000;
    swap.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    swap.m_lock_time_1 = 48 * 60 * 60;
    swap.m_lock_time_2 = 48 * 60 * 60;
    swap.m_lock_tx_a_script = {0x51};
    munit_assert(
        0 == bsx::decode_hex(swap.m_Kbl,
                             "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
    munit_assert(
        0 == bsx::decode_hex(swap.m_Kbf,
                             "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"));
    {
        int64_t rowid;
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 == module.saveSwapInfo(rowid, swap));
        munit_assert(0 == module.closeDB());
    }
    auto save_locks = [&](bool fetched) {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 ==
                     module.removeRows("swaptxns", {bsx::FilterData("swap_id", swap.m_swap_id)}));
        for (int tx_type : {bsx::TxTypes::A_LOCK, bsx::TxTypes::B_LOCK}) {
            bsx::SwapTx stx;
            stx.m_swap_id = swap.m_swap_id;
            stx.m_coin_type = tx_type == bsx::TxTypes::A_LOCK ? swap.m_coin_from : swap.m_coin_to;
            stx.m_tx_type = tx_type;
            stx.m_txid.assign(32, tx_type == bsx::TxTypes::A_LOCK ? 0xa1 : 0xb1);
            stx.m_state = bsx::TxStates::IN_CHAIN;
            if (fetched) {
                stx.m_tx_data.assign(60, 0xee);
            }
            int64_t tx_rowid;
            munit_assert(0 == module.saveSwapTx(tx_rowid, stx));
        }
        munit_assert(0 == module.closeDB());
    };
    auto watches = [&]() {
        nlohmann::json ji;
        munit_assert(0 == module.getMemStats(ji));
        return std::make_pair(ji["watched_scripts"].get<size_t>(),
                              ji["watched_txns"].get<size_t>());
    };
    auto added = [&]() {
        const auto before = watches();
        activate(swap);
        const auto after = watches();
        munit_assert(0 == module.deactivateSwap(swap.m_swap_id));
        return std::make_pair(after.first - before.first, after.second - before.second);
    };

    save_locks(false);
    const auto unchecked = added();
    save_locks(true);
    const auto fetched = added();
    munit_assert_size(unchecked.first, ==, fetched.first + 2);
    munit_assert_size(fetched.second, ==, unchecked.second + 2);

    // Lock B confirmed first, no A_LOCK row: still watch lock A by script.
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(0 ==
                     module.removeRows("swaptxns", {bsx::FilterData("swap_id", swap.m_swap_id)}));
        munit_assert(0 == module.closeDB());
    }
    swap.m_state = bsx::SwapStates::NOSCRIPT_COIN_LOCKED;
    const auto missing = added();
    munit_assert_size(missing.first, >=, 1);
    return MUNIT_OK;
}

MunitResult test_offer_orientation(const MunitParameter params[], void *data)
{
    const int64_t now = module.getTime();
    for (int coin : {bsx::Coins::LTC, bsx::Coins::BTC}) {
        if (!module.ci(coin)) {
            munit_assert(0 == module.addCi(coin));
        }
    }

    unsigned char next_id = 0x10;
    auto offer = [&](int request_from, int request_to, bool bridged, int coin_from, int coin_to,
                     int64_t amount_from, int64_t amount_to) {
        const bsx::RequestId request_id(28, next_id++);
        const std::vector<unsigned char> msg_id(28, next_id++);
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        munit_assert(
            0 == saveRequest(request_id, bsx::SwapRequestStates::SENT, request_from, request_to));
        munit_assert(0 == module.closeDB());
        std::vector<unsigned char> data;
        auto fill = [&](auto &msg) {
            msg.protocol_version = MBSX_PROTOCOL_VERSION;
            msg.swap_request_id = request_id;
            msg.coin_type_from = coin_from;
            msg.coin_type_to = coin_to;
            msg.amount_from = amount_from;
            msg.amount_to = amount_to;
            msg.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
            msg.lock_time_1 = 48 * 60 * 60;
            msg.lock_time_2 = 48 * 60 * 60;
            msg.fee_rate_from = 1000;
            msg.fee_rate_to = 1000;
            msg.expire_at = now + 600;
        };
        if (bridged) {
            bsx::npb::BridgedOffer msg;
            fill(msg);
            msg.bsx_offer_id = msg_id;
            const std::string address = "PfHdLHqRjJ7Rc7qfkq8rQ4FYSgbLLd6kMv";
            msg.offerer_address.assign(address.begin(), address.end());
            msg.offerer_reliability = 50;
            data = {bsx::npb::GLUE_BRIDGED_OFFER};
            munit_assert(0 == msg.to_bytes(data, true));
        } else {
            bsx::npb::PrivateOffer msg;
            fill(msg);
            data = {bsx::npb::GLUE_PRIVATE_OFFER};
            munit_assert(0 == msg.to_bytes(data, true));
        }
        return module.tryProcessOffer(msg_id, data);
    };
    const int LTC = bsx::Coins::LTC, BTC = bsx::Coins::BTC;

    munit_assert_int(0, ==, offer(LTC, BTC, true, BTC, LTC, 100000000, 200000000));
    munit_assert_int(bsx::RefusalCodes::COINS, ==,
                     offer(LTC, BTC, true, LTC, BTC, 200000000, 100000000));
    munit_assert_int(0, ==, offer(LTC, BTC, false, LTC, BTC, 100000000, 50000000));
    munit_assert_int(bsx::RefusalCodes::COINS, ==,
                     offer(LTC, BTC, false, BTC, LTC, 50000000, 100000000));

    const int FIRO = bsx::Coins::FIRO;
    if (!module.ci(FIRO) && 0 != module.addCi(FIRO)) {
        return MUNIT_OK;
    }
    // Firo cannot hold lock tx a, so a bridged offer for it comes reversed
    munit_assert_int(0, ==, offer(LTC, FIRO, true, LTC, FIRO, 200000000, 100000000));
    munit_assert_int(bsx::RefusalCodes::COINS, ==,
                     offer(LTC, FIRO, true, FIRO, LTC, 100000000, 200000000));
    munit_assert_int(0, ==, offer(LTC, FIRO, false, LTC, FIRO, 100000000, 50000000));
    munit_assert_int(bsx::RefusalCodes::COINS, ==,
                     offer(FIRO, LTC, false, FIRO, LTC, 100000000, 50000000));

    return MUNIT_OK;
}

MunitResult test_dead_requests(const MunitParameter params[], void *data)
{
    const int64_t now = module.getTime();
    const bsx::RequestId rejected(28, 0xe1), expired(28, 0xe2), live(28, 0xe3), sent(28, 0xe4),
        swapping(28, 0xe5);
    {
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert(0 == module.openDB());
        for (const auto &request_id : {rejected, expired, live, swapping}) {
            munit_assert(0 == saveRequest(request_id, bsx::SwapRequestStates::OFFER_RECEIVED));
        }
        munit_assert(0 == saveRequest(sent, bsx::SwapRequestStates::SENT));
        const struct {
            bsx::RequestId request_id;
            unsigned char id;
            int state;
            int64_t expire_at;
        } offers[] = {
            {rejected, 0xf1, bsx::OfferStates::REJECTED, now + 600},
            {expired, 0xf2, bsx::OfferStates::RECEIVED, now - 1},
            {live, 0xf3, bsx::OfferStates::REJECTED, now + 600},
            {live, 0xf4, bsx::OfferStates::RECEIVED, now + 600},
            {swapping, 0xf5, bsx::OfferStates::REJECTED, now + 600},
        };
        for (const auto &o : offers) {
            bsx::OfferData offer;
            offer.m_offer_id.assign(28, o.id);
            offer.m_request_id = o.request_id;
            offer.m_kind = bsx::OfferKinds::PRIVATE;
            offer.m_coin_from = bsx::Coins::LTC;
            offer.m_coin_to = bsx::Coins::BTC;
            offer.m_amount_from = 100000000;
            offer.m_amount_to = 50000000;
            offer.m_expire_at = o.expire_at;
            offer.m_state = o.state;
            munit_assert(0 == module.saveOffer(offer));
        }
        bsx::SwapInfo swap_info;
        swap_info.m_swap_id.assign(28, 0xf6);
        swap_info.m_request_id = swapping;
        swap_info.m_offer_id.assign(28, 0xf5);
        swap_info.m_coin_from = bsx::Coins::LTC;
        swap_info.m_coin_to = bsx::Coins::BTC;
        swap_info.m_amount_from = 100000000;
        swap_info.m_amount_to = 50000000;
        swap_info.m_state = bsx::SwapStates::RECEIVED;
        swap_info.m_expire_at = now + 600;
        int64_t rowid;
        munit_assert(0 == module.saveSwapInfo(rowid, swap_info));
        munit_assert(0 == module.closeDB());
    }

    munit_assert(0 == module.revokeDeadRequests(now));

    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    const std::pair<bsx::RequestId, int> expected[] = {
        {rejected, bsx::SwapRequestStates::REVOKED},
        {expired, bsx::SwapRequestStates::REVOKED},
        {live, bsx::SwapRequestStates::OFFER_RECEIVED},
        {sent, bsx::SwapRequestStates::SENT},
        {swapping, bsx::SwapRequestStates::OFFER_RECEIVED},
    };
    for (const auto &[request_id, state] : expected) {
        std::vector<bsx::SwapRequestInfo> requests;
        munit_assert(0 == module.getSwapRequestList(requests, &request_id));
        munit_assert_size(requests.size(), ==, 1);
        munit_assert_int(requests[0].m_state, ==, state);
    }
    munit_assert(0 == module.closeDB());
    return MUNIT_OK;
}

static MunitTest tests[] = {{(char *)"test_resume", test_resume, setup_test_resume,
                             teardown_test_resume, MUNIT_TEST_OPTION_NONE, NULL},
                            {(char *)"test_accept_resend", test_accept_resend, setup_test_resume,
                             teardown_test_resume, MUNIT_TEST_OPTION_NONE, NULL},
                            {(char *)"test_accepted_offer", test_accepted_offer, setup_test_resume,
                             teardown_test_resume, MUNIT_TEST_OPTION_NONE, NULL},
                            {(char *)"test_lock_sigs", test_lock_sigs, setup_test_resume,
                             teardown_test_resume, MUNIT_TEST_OPTION_NONE, NULL},
                            {(char *)"test_sign_ack_sends_lock_a", test_sign_ack_sends_lock_a,
                             setup_test_resume, teardown_test_resume, MUNIT_TEST_OPTION_NONE, NULL},
                            {(char *)"test_unchecked_lock_rewatched_by_script",
                             test_unchecked_lock_rewatched_by_script, setup_test_resume,
                             teardown_test_resume, MUNIT_TEST_OPTION_NONE, NULL},
                            {(char *)"test_offer_orientation", test_offer_orientation,
                             setup_test_resume, teardown_test_resume, MUNIT_TEST_OPTION_NONE, NULL},
                            {(char *)"test_dead_requests", test_dead_requests, setup_test_resume,
                             teardown_test_resume, MUNIT_TEST_OPTION_NONE, NULL},
                            {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_resume_tests() { return tests; }
