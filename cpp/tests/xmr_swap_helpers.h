/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "glue_config.h"
#include "mock_echo.h"
#include "munit.h"

#include "BSXModule.h"
#include "coins/btc_base/primitives.h"
#include "coins/xmr/xmr.h"
#include "crypto/extkey.h"
#include "electrum.h"
#include "mnemonic/mnemonic.h"
#include "util/random.h"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <utility>
#include <vector>

bool check_header_pow(std::shared_ptr<bsx::CoinInterface> c_i,
                      std::shared_ptr<bsx::btc_base::BlockHeader> bh);

namespace {

// LTC holds lock A; XMR's daemons are the urls. No module thread runs.
inline void initialiseXmrModule(bsx::BSXModule &m, const std::string &dir,
                                const std::vector<std::string> &monerod_urls,
                                const nlohmann::json &xmr_settings = nlohmann::json::object(),
                                const std::string &restore_birthday = "",
                                const std::map<int, std::string> &restore_refunds = {})
{
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    nlohmann::json daemons = nlohmann::json::array();
    for (const auto &url : monerod_urls) {
        daemons.push_back({{"url", url}});
    }
    nlohmann::json xmr = {{"enabled", true}, {"monerod", daemons}};
    xmr.update(xmr_settings);
    std::ofstream f(dir + "/config.json");
    f << nlohmann::json({{"chain", "regtest"},
                         {"client", "test"},
                         {"coins", {{"ltc", {{"enabled", true}}}, {"xmr", xmr}}}})
             .dump();
    f.close();
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::REGTEST);
    m.m_bridge_enabled = false;
    writeGlueKey(dir);
    if (!restore_birthday.empty()) {
        bsx::secure_bytes entropy(32);
        munit_assert_int(0, ==, bsx::get_strong_random_bytes(entropy.data(), entropy.size()));
        bsx::SecureString phrase;
        std::string error;
        munit_assert_int(0, ==,
                         bsx::mnemonic::Encode(bsx::mnemonic::WLL_ENGLISH, entropy, phrase, error));
        munit_assert_int(0, ==, m.setRestoreMnemonic(phrase, restore_birthday, "", false));
        for (const auto &[coin_type, address] : restore_refunds) {
            munit_assert_int(0, ==, m.setRestoreRefundAddress(coin_type, address));
        }
        munit_assert_int(0, ==, m.initialise(/* start_thread */ false));
        return;
    }
    munit_assert_int(0, ==, m.initialise(/* start_thread */ false));
    bsx::ExtKey main_key(m);
    unsigned char seed[32], serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.encodeV(serialised));
    munit_assert_int(0, ==, m.setMainExtkey(serialised));
}

// No module thread runs, so nothing contends for the private locks
inline void checkViewKeyLocks(bsx::BSXModule &m) NO_THREAD_SAFETY_ANALYSIS;

inline void checkViewKeyLocks(bsx::BSXModule &m)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    m.checkViewKeyLocks();
}

inline bsx::SwapInfo loadSwap(bsx::BSXModule &m,
                              const bsx::SwapId &swap_id) NO_THREAD_SAFETY_ANALYSIS;

inline bsx::SwapInfo loadSwap(bsx::BSXModule &m, const bsx::SwapId &swap_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    bsx::SwapInfo swap_info;
    munit_assert_int(0, ==, m.loadSwapInfo(swap_info, swap_id));
    munit_assert_int(0, ==, m.closeDB());
    return swap_info;
}

inline bool loadSwapTx(bsx::SwapTx &stx, bsx::BSXModule &m, const bsx::SwapId &swap_id,
                       int tx_type) NO_THREAD_SAFETY_ANALYSIS;

inline bool loadSwapTx(bsx::SwapTx &stx, bsx::BSXModule &m, const bsx::SwapId &swap_id, int tx_type)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<bsx::FilterData> filters = {bsx::FilterData("swap_id", swap_id),
                                            bsx::FilterData("tx_type", tx_type)};
    const bool found = 0 == m.loadSwapTx(stx, filters);
    munit_assert_int(0, ==, m.closeDB());
    return found;
}

inline bool hasAction(bsx::BSXModule &m, const bsx::SwapId &swap_id,
                      int action_type) NO_THREAD_SAFETY_ANALYSIS;

inline bool hasAction(bsx::BSXModule &m, const bsx::SwapId &swap_id, int action_type)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<bsx::Action> actions;
    std::vector<bsx::FilterData> filters = {bsx::FilterData("linked_id", swap_id)};
    munit_assert_int(0, ==, m.getActions(actions, filters));
    munit_assert_int(0, ==, m.closeDB());
    return std::any_of(actions.begin(), actions.end(),
                       [&](const bsx::Action &a) { return a.m_action_type == action_type; });
}

inline bsx::secure_bytes randomXmrKey()
{
    bsx::secure_bytes k(32);
    do {
        munit_assert_int(0, ==, bsx::get_strong_random_bytes(k.data(), k.size()));
    } while (!bsx::xmr::Interface::verifyKey(k));
    return k;
}

struct LeadingSwap {
    bsx::SwapInfo info;
    bsx::secure_bytes kbsf;
    std::vector<unsigned char> lock_dest;
};

// A swap the module leads into XMR, its lock A confirmed, as the setup and lock A would leave it.
inline LeadingSwap
saveLeadingSwap(bsx::BSXModule &m, bsx::xmr::Interface &ci, uint64_t height, int64_t amount_to,
                const std::vector<unsigned char> &script_to) NO_THREAD_SAFETY_ANALYSIS;

inline LeadingSwap saveLeadingSwap(bsx::BSXModule &m, bsx::xmr::Interface &ci, uint64_t height,
                                   int64_t amount_to, const std::vector<unsigned char> &script_to)
{
    LeadingSwap s;
    bsx::SwapInfo &si = s.info;
    si.m_swap_id.resize(28);
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(si.m_swap_id.data(), 28));
    si.m_protocol_version = 2;
    si.m_created_at = m.getTime();
    si.m_day_key_count = 1;
    si.m_coin_from = bsx::Coins::LTC;
    si.m_coin_to = bsx::Coins::XMR;
    si.m_initiating = true;
    si.m_amount_from = 100000000;
    si.m_amount_to = amount_to;
    si.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    si.m_lock_time_1 = 48 * 60 * 60;
    si.m_lock_time_2 = 48 * 60 * 60;
    si.m_script_to = script_to;
    si.m_chain_to_height = (int)height;
    si.m_state = bsx::SwapStates::SCRIPT_COIN_LOCKED;
    const auto path = [&](int key_no) {
        return bsx::BSXModule::swapKeyPath(si.m_created_at, si.m_day_key_count, key_no);
    };
    bsx::secure_bytes kbsl, kbvl, view_key;
    std::vector<unsigned char> pk_kbvl, spend_pubkey;
    munit_assert_int(
        0, ==, m.getWalletlessSwapKey(kbsl, si.m_Kbl, bsx::Coins::XMR, path(bsx::KeyTypes::KBSL)));
    munit_assert_int(
        0, ==, m.getWalletlessSwapKey(kbvl, pk_kbvl, bsx::Coins::XMR, path(bsx::KeyTypes::KBVL)));
    s.kbsf = randomXmrKey();
    const bsx::secure_bytes kbvf = randomXmrKey();
    munit_assert_int(0, ==, ci.getPubkey(si.m_Kbf, s.kbsf));
    munit_assert_int(0, ==, ci.sumKeys(view_key, kbvl, kbvf));
    munit_assert_int(0, ==, ci.sumPubkeys(spend_pubkey, si.m_Kbl, si.m_Kbf));
    munit_assert_int(0, ==, ci.subaddressDest(s.lock_dest, view_key, spend_pubkey, 0, 0));

    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    int64_t rowid;
    munit_assert_int(0, ==, m.saveSwapInfo(rowid, si));
    std::vector<unsigned char> sealed;
    munit_assert_int(0, ==, m.sealSwapKey(sealed, kbvf, si.m_swap_id, bsx::KeyTypes::KBVF));
    munit_assert_int(0, ==, m.saveSwapKey(sealed, si.m_swap_id, bsx::KeyTypes::KBVF));
    m.activateSwap(si);
    munit_assert_int(0, ==, m.closeDB());
    return s;
}

// An action as the module queues it, saved
inline bsx::Action savedAction(bsx::BSXModule &m, const bsx::SwapId &swap_id,
                               int action_type) NO_THREAD_SAFETY_ANALYSIS;

inline bsx::Action savedAction(bsx::BSXModule &m, const bsx::SwapId &swap_id, int action_type)
{
    bsx::Action action;
    action.m_linked_type = bsx::Concepts::SWAP;
    action.m_linked_id = swap_id;
    action.m_created_at = m.getTime();
    action.m_trigger_at = action.m_created_at;
    action.m_action_type = action_type;
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    munit_assert_int(0, ==, m.saveAction(action.m_action_id, action));
    munit_assert_int(0, ==, m.closeDB());
    return action;
}

struct FollowingSwap {
    bsx::SwapInfo info;
    bsx::secure_bytes kbsl;
    bsx::secure_bytes lock_view_key;
    std::vector<unsigned char> lock_dest;
};

// Chain A's headers up to now and a live server, so lock A's refund timelock can be read
struct SyncedChainA {
    explicit SyncedChainA(bsx::BSXModule &m)
    {
        auto c_i = m.ci(bsx::Coins::LTC);
        const int64_t now = m.getTime();
        const int num_blocks{20};
        bsx::BlockIndex *tip{nullptr};
        for (int i = 0; i <= num_blocks; ++i) {
            auto header = c_i->getBlockHeader();
            auto bh = std::dynamic_pointer_cast<bsx::btc_base::BlockHeader>(header);
            bh->m_version = 1;
            bh->m_bits = 0x207fffff;
            bh->m_time = (uint32_t)(now - (num_blocks - i) * c_i->targetSpacing());
            memset(bh->m_hash_prev_block, 0, 32);
            memset(bh->m_hash_merkle_root, 0, 32);
            if (tip) {
                memcpy(bh->m_hash_prev_block, tip->m_pblock_hash->begin(), 32);
            }
            while (!check_header_pow(c_i, bh)) {
                ++bh->m_nonce;
            }
            if (tip) {
                tip = c_i->newBlockHeaderDBLock(tip->m_height + 1, header);
            } else {
                const std::vector<unsigned char> chain_work(32, 0x01);
                tip = c_i->newChainAnchorDBLock(100, uint256(chain_work.data(), 32), header);
            }
            munit_assert_not_null(tip);
        }
        m_lock_a_height = tip->m_height - 2;
        munit_assert_true(m_server.start("15150"));
        m_client = std::make_shared<bsx::ElectrumClient>(m.m_time);
        munit_assert_int(0, ==, m_client->initialise("tcp://127.0.0.1:15150", c_i.get(), 1, 0));
        c_i->addElectrumServer(m_client);
        munit_assert_int(0, ==, m_client->start(now));
        c_i->setServerTipHeight(m_client->m_client_id, tip->m_height);
        munit_assert_true(c_i->chainSynced(m.getTime()));
    }
    ~SyncedChainA() { m_server.stop(); }
    mock::EchoServer m_server{/* echo */ false};
    std::shared_ptr<bsx::ElectrumClient> m_client;
    int m_lock_a_height{0};
};

// A swap the module follows, selling XMR from the deposit behind request_id, its lock A confirmed,
// as the accept, setup and lock A would leave it.
inline FollowingSwap
saveFollowingSwap(bsx::BSXModule &m, bsx::xmr::Interface &ci, const SyncedChainA &chain_a,
                  uint64_t height, int64_t amount_to, const bsx::RequestId &request_id,
                  const std::vector<bsx::npb::FeeOutput> &fees) NO_THREAD_SAFETY_ANALYSIS;

inline FollowingSwap saveFollowingSwap(bsx::BSXModule &m, bsx::xmr::Interface &ci,
                                       const SyncedChainA &chain_a, uint64_t height,
                                       int64_t amount_to, const bsx::RequestId &request_id,
                                       const std::vector<bsx::npb::FeeOutput> &fees)
{
    FollowingSwap s;
    bsx::SwapInfo &si = s.info;
    si.m_swap_id.resize(28);
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(si.m_swap_id.data(), 28));
    si.m_offer_id.resize(28);
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(si.m_offer_id.data(), 28));
    si.m_request_id = request_id;
    si.m_protocol_version = 2;
    si.m_created_at = m.getTime();
    si.m_day_key_count = 1;
    si.m_coin_from = bsx::Coins::LTC;
    si.m_coin_to = bsx::Coins::XMR;
    si.m_initiating = false;
    si.m_participating = true;
    si.m_amount_from = 100000000;
    si.m_amount_to = amount_to;
    si.m_lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    si.m_lock_time_1 = 48 * 60 * 60;
    si.m_lock_time_2 = 48 * 60 * 60;
    si.m_chain_to_height = (int)height;
    si.m_state = bsx::SwapStates::SCRIPT_COIN_LOCKED;
    const auto path = [&](int key_no) {
        return bsx::BSXModule::swapKeyPath(si.m_created_at, si.m_day_key_count, key_no);
    };
    bsx::secure_bytes kbsf, kbvf;
    std::vector<unsigned char> pk_kbvf, spend_pubkey;
    munit_assert_int(
        0, ==, m.getWalletlessSwapKey(kbsf, si.m_Kbf, bsx::Coins::XMR, path(bsx::KeyTypes::KBSF)));
    munit_assert_int(
        0, ==, m.getWalletlessSwapKey(kbvf, pk_kbvf, bsx::Coins::XMR, path(bsx::KeyTypes::KBVF)));
    s.kbsl = randomXmrKey();
    const bsx::secure_bytes kbvl = randomXmrKey();
    auto ci_ltc = m.ci(bsx::Coins::LTC);
    munit_assert_int(0, ==, ci.getPubkey(si.m_Kbl, s.kbsl));
    munit_assert_int(0, ==, ci_ltc->getPubkey(si.m_Kbl_a, s.kbsl));
    munit_assert_int(0, ==, ci_ltc->getPubkey(si.m_Kbf_a, kbsf));
    munit_assert_int(0, ==, ci.sumKeys(s.lock_view_key, kbvl, kbvf));
    munit_assert_int(0, ==, ci.sumPubkeys(spend_pubkey, si.m_Kbl, si.m_Kbf));
    munit_assert_int(0, ==, ci.subaddressDest(s.lock_dest, s.lock_view_key, spend_pubkey, 0, 0));

    bsx::OfferData offer;
    offer.m_offer_id = si.m_offer_id;
    offer.m_request_id = request_id;
    offer.m_chosen = true;
    munit_assert_int(0, ==, bsx::npb::packFeeOutputs(offer.m_fee_outputs, fees));
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    munit_assert_int(0, ==, m.saveOffer(offer));
    std::string str_error;
    munit_assert_int(0, ==, m.snapshotSwapFees(si, offer, str_error));
    int64_t rowid;
    munit_assert_int(0, ==, m.saveSwapInfo(rowid, si));
    bsx::SwapTx lock_a;
    lock_a.m_swap_id = si.m_swap_id;
    lock_a.m_coin_type = bsx::Coins::LTC;
    lock_a.m_tx_type = bsx::TxTypes::A_LOCK;
    lock_a.m_state = bsx::TxStates::CONFIRMED;
    lock_a.m_txid.resize(32);
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(lock_a.m_txid.data(), 32));
    lock_a.m_block_height = chain_a.m_lock_a_height;
    munit_assert_int(0, ==, m.saveSwapTx(rowid, lock_a));
    std::vector<unsigned char> sealed;
    munit_assert_int(0, ==, m.sealSwapKey(sealed, kbvl, si.m_swap_id, bsx::KeyTypes::KBVL));
    munit_assert_int(0, ==, m.saveSwapKey(sealed, si.m_swap_id, bsx::KeyTypes::KBVL));
    m.activateSwap(si);
    munit_assert_int(0, ==, m.closeDB());
    return s;
}

// The request a deposit sent, accepted: the deposit is REQUESTED and the request ACCEPT_SENT
inline void depositRequested(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id,
                             const bsx::RequestId &request_id) NO_THREAD_SAFETY_ANALYSIS;

inline void depositRequested(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id,
                             const bsx::RequestId &request_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<bsx::DepositInfo> rows;
    munit_assert_int(0, ==, m.loadDeposits(rows, {bsx::FilterData("deposit_id", deposit_id)}));
    munit_assert_size(rows.size(), ==, 1);
    std::vector<unsigned char> id(request_id);
    bsx::db::SwapRequestData data;
    data.m_protocol_version = 2;
    data.m_created_at = m.getTime();
    data.m_state = bsx::SwapRequestStates::ACCEPT_SENT;
    data.m_request_id = id.data();
    bsx::npb::SwapRequest sr;
    sr.expire_at = m.getTime() + 3600;
    sr.coin_type_from = bsx::Coins::XMR;
    sr.coin_type_to = bsx::Coins::LTC;
    sr.amount_from = rows[0].m_amount_due;
    sr.min_amount_to = 100000;
    sr.spend_all = 1;
    int64_t rowid;
    munit_assert_int(0, ==, m.saveSwapRequest(rowid, data, sr, {}));
    rows[0].m_state = bsx::DepositStates::REQUESTED;
    rows[0].m_request_id = request_id;
    munit_assert_int(0, ==, m.updateDeposit(rows[0]));
    munit_assert_int(0, ==, m.closeDB());
}

// What swapLockASpendTxSeen or a mercy output leaves: kbsf recovered, and the sweep queued.
inline bsx::Action recoverKbsf(bsx::BSXModule &m, const LeadingSwap &s, int state,
                               int action_type) NO_THREAD_SAFETY_ANALYSIS;

inline bsx::Action recoverKbsf(bsx::BSXModule &m, const LeadingSwap &s, int state, int action_type)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<unsigned char> sealed;
    munit_assert_int(0, ==, m.sealSwapKey(sealed, s.kbsf, s.info.m_swap_id, bsx::KeyTypes::KBSF));
    munit_assert_int(0, ==, m.saveSwapKey(sealed, s.info.m_swap_id, bsx::KeyTypes::KBSF));
    munit_assert_int(0, ==, m.setSwapState(s.info.m_swap_id, state));
    bsx::Action action;
    action.m_linked_type = bsx::Concepts::SWAP;
    action.m_linked_id = s.info.m_swap_id;
    action.m_created_at = m.getTime();
    action.m_trigger_at = action.m_created_at;
    action.m_action_type = action_type;
    munit_assert_int(0, ==, m.saveAction(action.m_action_id, action));
    munit_assert_int(0, ==, m.closeDB());
    return action;
}

inline void depositPass(bsx::BSXModule &m) NO_THREAD_SAFETY_ANALYSIS;

inline void depositPass(bsx::BSXModule &m)
{
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        m.checkDepositWatches(m.getTime());
    }
    m.checkDeposits(m.getTime());
}

inline bsx::DepositInfo loadDeposit(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id)
    NO_THREAD_SAFETY_ANALYSIS;

inline bsx::DepositInfo loadDeposit(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<bsx::DepositInfo> rows;
    munit_assert_int(0, ==, m.loadDeposits(rows, {bsx::FilterData("deposit_id", deposit_id)}));
    munit_assert_int(0, ==, m.closeDB());
    munit_assert_size(rows.size(), ==, 1);
    return rows[0];
}

inline int
depositViewKeyIdOf(bsx::BSXModule &m, int64_t &view_key_id,
                   const std::vector<unsigned char> &deposit_id) NO_THREAD_SAFETY_ANALYSIS;

inline int depositViewKeyIdOf(bsx::BSXModule &m, int64_t &view_key_id,
                              const std::vector<unsigned char> &deposit_id)
{
    return m.depositViewKeyId(view_key_id, deposit_id);
}

// The deposit's spend and view keys
inline std::pair<bsx::secure_bytes, bsx::secure_bytes>
depositKeys(bsx::BSXModule &m, const bsx::DepositInfo &deposit) NO_THREAD_SAFETY_ANALYSIS;

inline std::pair<bsx::secure_bytes, bsx::secure_bytes> depositKeys(bsx::BSXModule &m,
                                                                   const bsx::DepositInfo &deposit)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    bsx::secure_bytes spend_key, view_key;
    munit_assert_int(0, ==, m.viewKeyDepositKeys(spend_key, view_key, deposit));
    munit_assert_int(0, ==, m.closeDB());
    return {spend_key, view_key};
}

// Selling XMR for LTC, refunded to refund_dest
inline bsx::DepositOptions xmrDepositOptions(bsx::BSXModule &m, bsx::xmr::Interface &ci,
                                             const std::vector<unsigned char> &refund_dest,
                                             int64_t amount_from)
{
    bsx::DepositOptions options;
    options.m_coin_from = bsx::Coins::XMR;
    options.m_amount_from = amount_from;
    options.m_coin_to = bsx::Coins::LTC;
    options.m_min_amount_to = 100000;
    auto ci_ltc = m.ci(bsx::Coins::LTC);
    std::vector<unsigned char> ltc_script;
    munit_assert_int(0, ==,
                     ci_ltc->getScriptForPubkeyHash(ltc_script, std::vector<unsigned char>(20, 3)));
    munit_assert_int(0, ==, ci_ltc->getAddressForScript(options.m_address_to, ltc_script));
    munit_assert_int(0, ==, ci.encodeAddress(options.m_refund_address, refund_dest));
    return options;
}

} // namespace
