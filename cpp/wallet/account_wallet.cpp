/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "wallet/account_wallet.h"

#include "coins/block_index.h"
#include "coins/interface.h"
#include "electrum.h"
#include "uint256.h"
#include "util/log.h"
#include "util/str.h"

#include <algorithm>

namespace bsx {

int AccountWallet::chainPurpose() const { return m_ci ? (int)m_ci->accountPurpose() : 0; }

int AccountWallet::setChainAccountKey(const ExtKey &account)
{
    m_chain_account = account;
    m_have_chain_account = true;
    return 0;
}

const ExtKey *AccountWallet::accountKey(int purpose) const
{
    if (purpose != BIP44_PURPOSE && purpose == chainPurpose()) {
        return m_have_chain_account ? &m_chain_account : nullptr;
    }
    return NativeWallet::accountKey(purpose);
}

int AccountWallet::getBalance(int64_t &balance)
{
    BSX_SCOPED_LOCK lock(m_db->m_mtx_db);
    if (0 != m_db->openDB()) {
        return 1;
    }
    WalletBalance figures;
    const int rv = m_db->getWalletBalance(figures, coinType());
    m_db->closeDB();
    if (rv == 0) {
        balance = figures.m_confirmed;
    }
    return rv;
}

bool AccountWallet::synced() const
{
    if (!m_loaded_stored_keys || !m_tx_wanted.empty() || !m_proof_wanted.empty()) {
        return false;
    }
    return std::all_of(m_watched.begin(), m_watched.end(), [](const auto &entry) {
        return entry.second.m_status_known &&
               (entry.second.m_refused || !entry.second.m_history_wanted);
    });
}

ChainClient *AccountWallet::subscribedClient() const
{
    for (const auto &client : m_ci->chainClients()) {
        if (client->m_client_id == m_client_id) {
            return client.get();
        }
    }
    return nullptr;
}

int AccountWallet::chainScript(std::vector<unsigned char> &script,
                               std::vector<unsigned char> &key_id, int chain, uint32_t index) const
{
    ExtKey child(*m_ctx);
    std::vector<unsigned char> pubkey(ExtKey::PUBKEY_SIZE);
    if (0 != deriveChild(child, {(uint32_t)chain, index}, chainPurpose()) ||
        0 != child.getPubkey(pubkey.data()) || 0 != m_ci->getPubkeyHash(key_id, pubkey) ||
        0 != m_ci->getScriptForPubkeyHash(script, key_id)) {
        LOGE("%s wallet: unable to derive chain %d index %u", m_ci->coinTicker(), chain, index);
        return 1;
    }
    return 0;
}

int AccountWallet::receiveAddress(std::string &address, bool new_address)
{
    BSX_SCOPED_LOCK lock(m_db->m_mtx_db);
    if (0 != m_db->openDB()) {
        return 1;
    }
    std::vector<unsigned char> script;
    int next{0};
    int rv = m_db->getNextWalletKeyIndex(next, coinType(), 0, chainPurpose());
    for (int index = 0; rv == 0 && !new_address && script.empty() && index < next; ++index) {
        std::vector<unsigned char> candidate, key_id;
        std::vector<WalletOutput> paid;
        rv = chainScript(candidate, key_id, 0, (uint32_t)index);
        if (rv == 0) {
            rv = m_db->loadWalletOutputsForKey(paid, coinType(), key_id);
        }
        if (rv == 0 && paid.empty()) {
            script = std::move(candidate);
        }
    }
    if (rv == 0 && script.empty()) {
        std::vector<unsigned char> pubkey, key_id;
        rv = getNewKeyLocked(pubkey, key_id, 0);
        if (rv == 0) {
            rv = m_ci->getScriptForPubkeyHash(script, key_id);
        }
    }
    m_db->closeDB();
    return rv == 0 ? m_ci->getAddressForScript(address, script) : rv;
}

int AccountWallet::historyHeight(const std::vector<unsigned char> &txid) const
{
    auto it = m_history_heights.find(txid);
    return it == m_history_heights.end() ? -1 : it->second;
}

int AccountWallet::widenWindow()
{
    if (m_scan_since < 0 && 0 != m_db->loadKeyBirthday(m_scan_since)) {
        m_scan_since = -1;
        return 1;
    }
    for (int chain : {0, 1}) {
        int next{0};
        if (0 != m_db->getNextWalletKeyIndex(next, coinType(), chain, chainPurpose())) {
            return 1;
        }
        const uint32_t end = (uint32_t)next + m_gap_limit;
        while (m_window[chain] < end) {
            const uint32_t index = m_window[chain];
            Watched watched;
            watched.m_chain = chain;
            watched.m_index = index;
            if (0 != chainScript(watched.m_script, watched.m_key_id, chain, index)) {
                return 1;
            }
            const int64_t watched_id = m_next_watched_id++;
            m_watched_by_script[watched.m_script] = watched_id;
            m_watched_by_key[watched.m_key_id] = watched_id;
            m_watched.emplace(watched_id, std::move(watched));
            ++m_window[chain];
        }
    }
    return 0;
}

void AccountWallet::subscribe(ChainClient &client)
{
    for (auto &[watched_id, watched] : m_watched) {
        if (!watched.m_subscribed) {
            client.watchSince(watched.m_script, m_scan_since);
            client.subscribeScripthash(watched_id, watched.m_script,
                                       ElectrumMessageTypes::WALLET_STATUS);
            watched.m_subscribed = true;
        }
    }
}

void AccountWallet::sendHistory(ChainClient &client, int64_t watched_id, const Watched &watched)
{
    if (!client.waitingForResponse(watched_id, ElectrumMessageTypes::WALLET_HISTORY)) {
        client.watchSince(watched.m_script, m_scan_since);
        client.getHistory(watched_id, watched.m_script, ElectrumMessageTypes::WALLET_HISTORY);
    }
}

void AccountWallet::sendFetches(ChainClient &client, int64_t now)
{
    for (const auto &[txid, fetch] : m_tx_wanted) {
        if (now >= fetch.m_not_before &&
            !client.waitingForResponse(fetch.m_watched_id, ElectrumMessageTypes::WALLET_TX)) {
            client.getTransaction(fetch.m_watched_id, txid, ElectrumMessageTypes::WALLET_TX);
        }
    }
    m_headers_wanted.clear();
    std::vector<std::pair<std::vector<unsigned char>, int>> in_node_blocks;
    for (const auto &[txid, fetch] : m_proof_wanted) {
        BlockIndex *block = m_ci->getBlockIndexAtHeight(fetch.m_height);
        if (!block || !block->m_pblock_hash) {
            m_headers_wanted.insert(fetch.m_height);
            continue;
        }
        if (m_ci->nodeClient()) {
            in_node_blocks.emplace_back(txid, fetch.m_height);
            continue;
        }
        if (now >= fetch.m_not_before &&
            !client.waitingForResponse(fetch.m_watched_id, ElectrumMessageTypes::WALLET_PROOF)) {
            client.getMerklePath(fetch.m_watched_id, txid, fetch.m_height,
                                 ElectrumMessageTypes::WALLET_PROOF);
        }
    }
    for (const auto &[txid, height] : in_node_blocks) {
        const uint256 *hash = m_ci->getBlockIndexAtHeight(height)->m_pblock_hash;
        processProof(m_client_id, txid, height,
                     std::vector<unsigned char>(hash->begin(), hash->end()), now);
    }
}

void AccountWallet::wantProof(const std::vector<unsigned char> &txid, int height)
{
    auto it = m_proof_wanted.find(txid);
    if (it == m_proof_wanted.end()) {
        m_proof_wanted[txid] = Fetch{m_next_watched_id++, height, 0};
    } else if (it->second.m_height != height) {
        it->second.m_height = height;
        it->second.m_not_before = 0;
    }
}

int AccountWallet::update(int64_t now)
{
    if (!accountKey(chainPurpose())) {
        return 0;
    }
    ChainClient *main = m_ci->getElectrumClient();
    if (!main) {
        return 0;
    }
    if (0 != m_db->openDB()) {
        return 1;
    }
    if (m_started_at < 0) {
        m_started_at = now;
    }
    int rv = 0;
    if (!m_loaded_stored_keys) {
        std::vector<WalletOutput> outputs;
        if (0 != m_db->loadWalletOutputs(outputs, coinType())) {
            m_db->closeDB();
            return 1;
        }
        for (const auto &output : outputs) {
            m_stored_keys.insert(output.m_key_id);
        }
        m_loaded_stored_keys = true;
    }
    if (0 != widenWindow()) {
        rv = 1;
    }
    if (main->m_client_id != m_client_id) {
        if (ChainClient *old = subscribedClient()) {
            for (const auto &[watched_id, watched] : m_watched) {
                old->forgetScripthash(watched.m_script);
            }
        }
        LOGI("%s wallet: watching through %s", m_ci->coinTicker(), main->m_url.c_str());
        m_client_id = main->m_client_id;
        for (auto &[watched_id, watched] : m_watched) {
            watched.m_subscribed = false;
            watched.m_refused = false;
        }
        m_gap_limit = m_set_gap_limit;
        if (0 != widenWindow()) {
            rv = 1;
        }
    }
    subscribe(*main);
    for (auto &[watched_id, watched] : m_watched) {
        if (watched.m_refused && now >= watched.m_poll_at) {
            watched.m_history_wanted = true;
            watched.m_poll_at = now + RECHECK_SECONDS;
        }
    }
    for (const auto &[watched_id, watched] : m_watched) {
        if (watched.m_history_wanted) {
            sendHistory(*main, watched_id, watched);
        }
    }
    if (0 != checkTip() || 0 != releaseStaleHolds()) {
        rv = 1;
    }
    sendFetches(*main, now);
    m_db->closeDB();
    return rv;
}

int AccountWallet::processStatus(int client_id, int64_t watched_id, const std::string &status,
                                 int64_t now)
{
    auto it = m_watched.find(watched_id);
    if (client_id != m_client_id || it == m_watched.end()) {
        return 0;
    }
    Watched &watched = it->second;
    if (watched.m_status_known && watched.m_status == status) {
        return 0;
    }
    watched.m_status_known = true;
    watched.m_status = status;
    if (!status.empty()) {
        watched.m_history_wanted = true;
        if (ChainClient *client = subscribedClient()) {
            sendHistory(*client, watched_id, watched);
        }
        return 0;
    }
    if (!m_stored_keys.count(watched.m_key_id)) {
        return 0;
    }
    if (0 != m_db->openDB()) {
        return 1;
    }
    const int rv = reconcile(watched, {});
    m_db->closeDB();
    return rv;
}

int AccountWallet::processHistory(int client_id, int64_t watched_id, const History &history,
                                  int64_t now)
{
    auto it = m_watched.find(watched_id);
    if (client_id != m_client_id || it == m_watched.end()) {
        return 0;
    }
    if (0 != m_db->openDB()) {
        return 1;
    }
    const int rv = reconcile(it->second, history);
    m_db->closeDB();
    if (rv == 0) {
        it->second.m_history_wanted = false;
        if (it->second.m_refused) {
            it->second.m_status_known = true;
        }
    }
    if (ChainClient *client = subscribedClient()) {
        sendFetches(*client, now);
    }
    return rv;
}

int AccountWallet::processRefused(int client_id, int64_t watched_id, const std::string &reason,
                                  int64_t now)
{
    auto it = m_watched.find(watched_id);
    if (client_id != m_client_id || it == m_watched.end()) {
        return 0;
    }
    int next[2]{0, 0};
    if (0 != m_db->openDB()) {
        return 1;
    }
    int rv = 0;
    for (int chain : {0, 1}) {
        if (0 != m_db->getNextWalletKeyIndex(next[chain], coinType(), chain, chainPurpose())) {
            rv = 1;
        }
    }
    m_db->closeDB();
    if (rv != 0) {
        return 1;
    }
    ChainClient *client = subscribedClient();
    const char *url = client ? client->m_url.c_str() : "the server";
    Watched &refused = it->second;
    const uint32_t issued = (uint32_t)next[refused.m_chain];
    if (refused.m_index > issued) {
        m_gap_limit = refused.m_index - issued;
        LOGW("%s wallet: %s refused a subscription (%s), the gap limit is now %u",
             m_ci->coinTicker(), url, reason.c_str(), m_gap_limit);
        for (auto w = m_watched.begin(); w != m_watched.end();) {
            const Watched &watched = w->second;
            if (watched.m_index < (uint32_t)next[watched.m_chain] + m_gap_limit) {
                ++w;
                continue;
            }
            if (client) {
                client->unsubscribeScripthash(watched.m_script);
            }
            m_watched_by_script.erase(watched.m_script);
            m_watched_by_key.erase(watched.m_key_id);
            w = m_watched.erase(w);
        }
        for (int chain : {0, 1}) {
            m_window[chain] = std::min(m_window[chain], (uint32_t)next[chain] + m_gap_limit);
        }
        return 0;
    }
    if (!refused.m_refused) {
        LOGW("%s wallet: %s refused a subscription (%s), polling %d/%u every %d seconds",
             m_ci->coinTicker(), url, reason.c_str(), refused.m_chain, refused.m_index,
             (int)RECHECK_SECONDS);
        refused.m_refused = true;
        refused.m_poll_at = now;
        if (client) {
            client->forgetScripthash(refused.m_script);
        }
    }
    return 0;
}

int AccountWallet::reconcile(const Watched &watched, const History &history)
{
    std::set<std::vector<unsigned char>> listed;
    for (const auto &[txid, height] : history) {
        listed.insert(txid);
        m_history_heights[txid] = height;
    }
    std::vector<WalletOutput> stored;
    if (m_stored_keys.count(watched.m_key_id) &&
        0 != m_db->loadWalletOutputsForKey(stored, coinType(), watched.m_key_id)) {
        return 1;
    }
    std::set<std::vector<unsigned char>> dropped;
    for (const auto &output : stored) {
        for (const auto *txid : {&output.m_txid, &output.m_spend_txid}) {
            if (!txid->empty() && !listed.count(*txid) && dropped.insert(*txid).second &&
                0 != dropTx(*txid)) {
                return 1;
            }
        }
    }
    for (const auto &[txid, height] : history) {
        bool known{false};
        if (0 != m_db->isWalletTxKnown(known, coinType(), txid)) {
            return 1;
        }
        if (!known) {
            auto [fetch, added] = m_tx_wanted.try_emplace(txid, Fetch{m_next_watched_id, height});
            if (added) {
                ++m_next_watched_id;
            } else {
                fetch->second.m_height = height;
            }
            continue;
        }
        auto output = std::find_if(stored.begin(), stored.end(),
                                   [&](const WalletOutput &o) { return o.m_txid == txid; });
        if (output == stored.end()) {
            continue;
        }
        if (height > 0 && (output->m_state != WalletOutputStates::CONFIRMED ||
                           output->m_block_height != height)) {
            wantProof(txid, height);
        } else if (height <= 0 && output->m_state == WalletOutputStates::CONFIRMED) {
            if (0 !=
                m_db->setWalletTxBlock(coinType(), txid, {}, -1, WalletOutputStates::PENDING)) {
                return 1;
            }
            m_balance_changed = true;
            m_proof_wanted.erase(txid);
        }
    }
    return 0;
}

int AccountWallet::dropTx(const std::vector<unsigned char> &txid)
{
    LOGI("%s wallet: tx %s left the server's history", m_ci->coinTicker(), hex_str(txid).c_str());
    if (0 != m_db->dropWalletTx(coinType(), txid)) {
        return 1;
    }
    m_balance_changed = true;
    m_proof_wanted.erase(txid);
    m_history_heights.erase(txid);
    std::erase_if(m_unmatched_spends, [&](const auto &entry) { return entry.second == txid; });
    return 0;
}

int AccountWallet::processTx(int client_id, const std::vector<unsigned char> &txid,
                             const Transaction *tx, int64_t now)
{
    auto it = m_tx_wanted.find(txid);
    if (client_id != m_client_id || it == m_tx_wanted.end()) {
        return 0;
    }
    if (!tx) {
        LOGW("%s wallet: the server sent no tx %s", m_ci->coinTicker(), hex_str(txid).c_str());
        it->second.m_not_before = now + RECHECK_SECONDS;
        return 0;
    }
    const int height = it->second.m_height;
    if (0 != m_db->openDB()) {
        return 1;
    }
    std::set<std::vector<unsigned char>> paid_keys;
    std::vector<std::pair<std::vector<unsigned char>, int>> matched, unmatched;
    int rv = 0;
    bool known{false};
    {
        Savepoint step(*m_db, "wallet_tx");
        rv = step.isOpen() && 0 == m_db->isWalletTxKnown(known, coinType(), txid) ? 0 : 1;
        for (size_t n = 0; rv == 0 && !known && n < tx->m_vout.size(); ++n) {
            const auto *script = tx->m_vout[n]->script();
            auto by_script = script ? m_watched_by_script.find(*script) : m_watched_by_script.end();
            if (by_script == m_watched_by_script.end()) {
                continue;
            }
            const Watched &watched = m_watched.at(by_script->second);
            WalletOutput output;
            output.m_coin_type = coinType();
            output.m_txid = txid;
            output.m_txout_n = (int)n;
            output.m_txout_value = tx->m_vout[n]->value();
            output.m_txout_script = *script;
            output.m_key_id = watched.m_key_id;
            output.m_chain = watched.m_chain;
            std::vector<unsigned char> pubkey, key_id;
            if (0 != m_db->saveWalletOutput(output) ||
                0 != getPathKeyLocked(pubkey, key_id, {(uint32_t)watched.m_chain, watched.m_index},
                                      chainPurpose())) {
                rv = 1;
                break;
            }
            paid_keys.insert(watched.m_key_id);
            auto spend = m_unmatched_spends.find({txid, (int)n});
            if (spend != m_unmatched_spends.end()) {
                if (0 != m_db->setWalletOutputSpent(coinType(), txid, (int)n, spend->second)) {
                    rv = 1;
                    break;
                }
                matched.push_back(spend->first);
            }
        }
        for (size_t i = 0; rv == 0 && !known && i < tx->m_vin.size(); ++i) {
            const unsigned char *prev = tx->m_vin[i]->txid();
            if (!prev) {
                continue;
            }
            std::vector<unsigned char> prev_txid(prev, prev + 32);
            std::reverse(prev_txid.begin(), prev_txid.end());
            const int vout = tx->m_vin[i]->vout();
            const int rv_spent = m_db->setWalletOutputSpent(coinType(), prev_txid, vout, txid);
            if (rv_spent == 2) {
                unmatched.emplace_back(std::move(prev_txid), vout);
            } else if (rv_spent != 0) {
                rv = 1;
            }
        }
        int released{0};
        if (rv == 0 &&
            (0 != m_db->releaseWalletHolds(released, coinType(), txid) || 0 != step.release())) {
            rv = 1;
        }
    }
    m_db->closeDB();
    if (rv != 0) {
        it->second.m_not_before = now + RECHECK_SECONDS;
        return rv;
    }
    m_tx_wanted.erase(it);
    m_balance_changed = true;
    m_stored_keys.insert(paid_keys.begin(), paid_keys.end());
    for (const auto &key : matched) {
        m_unmatched_spends.erase(key);
    }
    for (auto &key : unmatched) {
        m_unmatched_spends[std::move(key)] = txid;
    }
    if (!paid_keys.empty() && height > 0) {
        wantProof(txid, height);
        if (ChainClient *client = subscribedClient()) {
            sendFetches(*client, now);
        }
    }
    return 0;
}

int AccountWallet::processProof(int client_id, const std::vector<unsigned char> &txid, int height,
                                const std::vector<unsigned char> &block_hash, int64_t now)
{
    auto it = m_proof_wanted.find(txid);
    if (client_id != m_client_id || it == m_proof_wanted.end() || it->second.m_height != height) {
        return 0;
    }
    if (0 != m_db->openDB()) {
        return 1;
    }
    m_ci->assertDbLockHeld();
    const int tip = m_ci->verifiesStake() ? m_ci->verifiedHeight() : m_ci->getChainHeight();
    int rv = 0;
    if (block_hash.empty() || height > tip) {
        it->second.m_not_before = now + RECHECK_SECONDS;
    } else if (0 == (rv = m_db->setWalletTxBlock(coinType(), txid, block_hash, height,
                                                 WalletOutputStates::CONFIRMED))) {
        m_balance_changed = true;
        m_proof_wanted.erase(it);
    }
    m_db->closeDB();
    return rv;
}

int AccountWallet::releaseStaleHolds()
{
    if (m_released_stale_holds || !synced()) {
        return 0;
    }
    std::vector<WalletHold> holds;
    std::vector<WalletOutput> unspent;
    if (0 != m_db->loadWalletHolds(holds, coinType()) ||
        0 != m_db->loadUnspentWalletOutputs(unspent, coinType())) {
        return 1;
    }
    for (const auto &hold : holds) {
        const bool still_unspent =
            std::any_of(unspent.begin(), unspent.end(), [&](const WalletOutput &output) {
                return output.m_txid == hold.m_txid && output.m_txout_n == hold.m_txout_n;
            });
        // A request's hold ends with the request or its swaps, not with the run that made it
        if (hold.m_held_for_type == WalletHoldTypes::REQUEST) {
            std::vector<SwapRequestInfo> requests;
            if (0 != m_db->getSwapRequestList(requests, &hold.m_held_for)) {
                return 1;
            }
            if (!requests.empty()) {
                continue;
            }
        }
        if (hold.m_held_at < m_started_at && still_unspent) {
            LOGI("%s wallet: releasing %s:%d, held by a send that never went out",
                 m_ci->coinTicker(), hex_str(hold.m_txid).c_str(), hold.m_txout_n);
            if (0 != m_db->releaseWalletHold(coinType(), hold.m_txid, hold.m_txout_n)) {
                return 1;
            }
        }
    }
    m_released_stale_holds = true;
    return 0;
}

int AccountWallet::checkTip()
{
    const int tip = m_ci->getChainHeight();
    BlockIndex *best = m_ci->getBlockIndexAtHeight(tip);
    if (!best || !best->m_pblock_hash) {
        return 0;
    }
    std::vector<unsigned char> tip_hash(best->m_pblock_hash->begin(), best->m_pblock_hash->end());
    if (tip == m_checked_tip_height && tip_hash == m_checked_tip) {
        return 0;
    }
    std::vector<WalletOutput> outputs;
    if (0 != m_db->loadWalletOutputs(outputs, coinType())) {
        return 1;
    }
    const int anchor = m_ci->anchorHeight();
    for (const auto &output : outputs) {
        if (output.m_state != WalletOutputStates::CONFIRMED || output.m_block_hash.size() != 32) {
            continue;
        }
        BlockIndex *block = m_ci->getBestChainBlockIndex(uint256(output.m_block_hash.data(), 32));
        if (block && block->m_height == output.m_block_height) {
            continue;
        }
        // Only a different block at its height is a reorg, not a missing header
        BlockIndex *held = m_ci->getBlockIndexAtHeight(output.m_block_height);
        if (!held || !held->m_pblock_hash) {
            if (output.m_block_height < anchor &&
                m_ci->lowerAnchorHeight(output.m_block_height) <= output.m_block_height) {
                wantProof(output.m_txid, output.m_block_height);
            }
            continue;
        }
        LOGI("%s wallet: tx %s is no longer in block %d", m_ci->coinTicker(),
             hex_str(output.m_txid).c_str(), output.m_block_height);
        if (0 != m_db->setWalletTxBlock(coinType(), output.m_txid, {}, -1,
                                        WalletOutputStates::PENDING)) {
            return 1;
        }
        m_balance_changed = true;
        m_proof_wanted.erase(output.m_txid);
        auto by_key = m_watched_by_key.find(output.m_key_id);
        if (by_key != m_watched_by_key.end()) {
            m_watched.at(by_key->second).m_history_wanted = true;
        }
    }
    m_checked_tip_height = tip;
    m_checked_tip = std::move(tip_hash);
    return 0;
}

} // namespace bsx
