/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "wallet/xmr/pool.h"

#include "util/log.h"
#include "util/str.h"

#include <algorithm>
#include <cstring>
#include <functional>

namespace bsx {
namespace xmr {

// How far past the chain's height a gone tx's block may be: its daemon can be ahead of the others
static constexpr int64_t KEEP_GONE_BLOCKS = 2;

void Pool::clear()
{
    m_request = 0;
    m_missing.clear();
    m_txs.clear();
    m_found.clear();
    m_reads = 0;
}

void Pool::refresh()
{
    m_request = 0;
    m_missing.clear();
    m_refresh_at = 0;
}

void Pool::fail(int64_t now, const std::string &error)
{
    LOGW("Pool: daemon %d failed: %s", m_daemons[m_daemon]->id(), error.c_str());
    m_request = 0;
    m_missing.clear();
    m_daemon = (m_daemon + 1) % m_daemons.size();
    m_refresh_at = now + RETRY_SECONDS;
}

void Pool::update(int64_t now, int64_t tip, int64_t scanned)
{
    if (m_asked) {
        m_asked = false;
        if (now > m_wanted_until) {
            m_refresh_at = 0;
        }
        m_wanted_until = now + WANTED_SECONDS;
    }
    if (now > m_wanted_until) {
        if (m_reads > 0 || !m_txs.empty() || m_request != 0) {
            clear();
        }
        return;
    }
    for (auto it = m_txs.begin(); it != m_txs.end();) {
        const auto here = it++;
        if (here->second.m_gone_at && scanned > *here->second.m_gone_at + KEEP_GONE_BLOCKS) {
            forget(here->first);
        }
    }
    if (m_request != 0 || now < m_refresh_at || tip < 0 || m_daemons.empty()) {
        return;
    }
    m_request = m_daemons[m_daemon]->getTransactionPoolHashes(0);
    m_refresh_at = now + REFRESH_SECONDS;
}

void Pool::forget(TxId id)
{
    for (auto &[watch, found] : m_found) {
        found.m_looked_at.erase(id);
        found.m_outputs.erase(id);
    }
    m_txs.erase(id);
}

void Pool::askTxs(int64_t now)
{
    if (m_missing.empty()) {
        m_request = 0;
        m_reads += !m_partial;
        return;
    }
    const size_t count = std::min(m_missing.size(), DaemonClient::MAX_TRANSACTIONS);
    const std::vector<std::vector<unsigned char>> txids(m_missing.end() - count, m_missing.end());
    m_missing.resize(m_missing.size() - count);
    m_batch = {txids.begin(), txids.end()};
    m_request = m_daemons[m_daemon]->getTransactions(0, txids, /* prune */ true);
    if (m_request == 0) {
        fail(now, "not queued");
    }
}

bool Pool::handleResponse(const DaemonResponse &response, int64_t now, int64_t tip)
{
    if (m_request == 0 || response.m_request_id != m_request ||
        response.m_client_id != m_daemons[m_daemon]->id()) {
        return false;
    }
    if (!response.m_error.empty() || !response.m_result.is_object()) {
        fail(now, response.m_error.empty() ? "malformed reply" : response.m_error);
        return true;
    }
    if (response.m_request == DaemonRequests::GET_TRANSACTION_POOL_HASHES) {
        std::set<TxId> pooled;
        // Left out of an empty pool's reply
        const auto hashes = response.m_result.find("tx_hashes");
        if (hashes != response.m_result.end()) {
            if (!hashes->is_array()) {
                fail(now, "malformed pool");
                return true;
            }
            for (const auto &hash : *hashes) {
                std::vector<unsigned char> txid;
                if (!hash.is_string() || 0 != decode_hex(txid, hash.get<std::string>()) ||
                    txid.size() != 32) {
                    fail(now, "malformed pool");
                    return true;
                }
                TxId id;
                std::copy(txid.begin(), txid.end(), id.begin());
                pooled.insert(id);
            }
        }
        for (auto &[id, entry] : m_txs) {
            if (pooled.count(id)) {
                entry.m_gone_at.reset();
            } else if (!entry.m_gone_at) {
                entry.m_gone_at = tip;
            }
        }
        m_missing.clear();
        m_partial = false;
        // Kept while the scan catches up with their blocks; at the cap the oldest go first
        std::vector<std::pair<int64_t, TxId>> gone;
        for (const auto &[id, entry] : m_txs) {
            if (entry.m_gone_at) {
                gone.emplace_back(*entry.m_gone_at, id);
            }
        }
        std::sort(gone.begin(), gone.end(), std::greater<>());
        for (const auto &id : pooled) {
            if (m_txs.count(id) > 0) {
                continue;
            }
            if (m_txs.size() + m_missing.size() >= m_max_txs && !gone.empty()) {
                forget(gone.back().second);
                gone.pop_back();
            }
            if (m_txs.size() + m_missing.size() >= m_max_txs) {
                LOGW("Pool: %zu txs, more than the %zu that are read", pooled.size(), m_max_txs);
                m_partial = true;
                break;
            }
            m_missing.emplace_back(id.begin(), id.end());
        }
        askTxs(now);
        return true;
    }
    const auto txs = response.m_result.find("txs");
    // Txs gone since the hashes were read are left out
    if (txs != response.m_result.end() && txs->is_array()) {
        if (txs->size() > m_batch.size()) {
            fail(now, "more txs than asked for");
            return true;
        }
        for (const auto &entry : *txs) {
            std::vector<unsigned char> data, prunable_hash, txid;
            Tx tx;
            if (!entry.is_object() || !entry.contains("pruned_as_hex") ||
                !entry["pruned_as_hex"].is_string() || !entry.contains("prunable_hash") ||
                !entry["prunable_hash"].is_string() ||
                0 != decode_hex(data, entry["pruned_as_hex"].get<std::string>()) ||
                0 != decode_hex(prunable_hash, entry["prunable_hash"].get<std::string>()) ||
                0 != m_ci.parsePrunedTx(tx, data, prunable_hash, &txid) || txid.size() != 32) {
                LOGW("Pool: daemon %d sent a tx that doesn't parse", m_daemons[m_daemon]->id());
                continue;
            }
            if (m_batch.erase(txid) == 0) {
                fail(now, "a tx it wasn't asked for");
                return true;
            }
            TxId id;
            std::copy(txid.begin(), txid.end(), id.begin());
            m_txs[id].m_tx = std::move(tx);
        }
    }
    askTxs(now);
    return true;
}

std::vector<ViewKeyOutput> Pool::payments(int64_t id, std::span<const unsigned char> view_key,
                                          const std::vector<std::vector<unsigned char>> &pubkeys,
                                          int64_t scanned_height)
{
    m_asked = true;
    Found &found = m_found[id];
    if (found.m_n_pubkeys != pubkeys.size()) {
        found = Found();
        found.m_n_pubkeys = pubkeys.size();
    }
    std::vector<ViewKeyOutput> rv;
    for (const auto &[txid, entry] : m_txs) {
        if (found.m_looked_at.insert(txid).second) {
            std::vector<OwnedOutput> owned;
            if (0 == m_ci.findOwnedOutputs(owned, entry.m_tx, view_key, pubkeys)) {
                for (const auto &o : owned) {
                    ViewKeyOutput output;
                    output.m_txid.assign(txid.begin(), txid.end());
                    output.m_index = (uint32_t)o.index;
                    output.m_amount = o.amount;
                    output.m_unlock_time = entry.m_tx.unlock_time;
                    output.m_address = (uint32_t)o.spend_pubkey_index;
                    found.m_outputs[txid].push_back(output);
                }
            }
        }
        const auto it = found.m_outputs.find(txid);
        if (it != found.m_outputs.end() &&
            (!entry.m_gone_at || scanned_height <= *entry.m_gone_at + KEEP_GONE_BLOCKS)) {
            rv.insert(rv.end(), it->second.begin(), it->second.end());
        }
    }
    return rv;
}

} // namespace xmr
} // namespace bsx
