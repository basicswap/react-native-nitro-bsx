/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "wallet/native_wallet.h"

#include <atomic>
#include <set>
#include <string>
#include <utility>

namespace bsx {

class ChainClient;
class ElectrumClient;
class Transaction;

// The user's own coins, on the chains standard wallets restore for the coin's script type
class AccountWallet : public NativeWallet {
  public:
    AccountWallet(const BSXContext &ctx, std::shared_ptr<CoinInterface> ci, BSXDB &db)
        : NativeWallet(ctx, ci, db), m_chain_account(ctx)
    {
    }
    static constexpr uint32_t DEFAULT_GAP_LIMIT{64};
    static constexpr int64_t RECHECK_SECONDS{60};
    using History = std::vector<std::pair<std::vector<unsigned char>, int>>;

    int walletType() const override { return WalletTypes::ACCOUNT; }
    int chainPurpose() const override;
    // m/{chainPurpose}'/{slip44}'/0', when that is not the BIP44 account
    int setChainAccountKey(const ExtKey &account);
    void setGapLimit(uint32_t gap_limit) { m_gap_limit = m_set_gap_limit = gap_limit; }
    // Lower than set while the main server refuses more subscriptions
    uint32_t gapLimit() const { return m_gap_limit; }
    int getBalance(int64_t &balance) override LOCKS_EXCLUDED(m_db->m_mtx_db);
    bool synced() const REQUIRES(m_db->m_mtx_db);
    // The first issued receive address nothing has paid, or with new_address the next one
    int receiveAddress(std::string &address, bool new_address) LOCKS_EXCLUDED(m_db->m_mtx_db);
    // As the main server last listed it: 0 unconfirmed, -1 when no history has
    int historyHeight(const std::vector<unsigned char> &txid) const REQUIRES(m_db->m_mtx_db);
    // Set by every write to the wallet's outputs
    bool takeBalanceChanged() { return m_balance_changed.exchange(false); }

    // Each takes the db lock held and the db closed; other servers' replies are ignored
    int update(int64_t now) REQUIRES(m_db->m_mtx_db);
    // An empty status is an address with no history
    int processStatus(int client_id, int64_t watched_id, const std::string &status, int64_t now)
        REQUIRES(m_db->m_mtx_db);
    // The gap ends before a refused unused address; any other refused address is polled
    int processRefused(int client_id, int64_t watched_id, const std::string &reason, int64_t now)
        REQUIRES(m_db->m_mtx_db);
    int processHistory(int client_id, int64_t watched_id, const History &history, int64_t now)
        REQUIRES(m_db->m_mtx_db);
    // tx is null when the server sent none that matches txid
    int processTx(int client_id, const std::vector<unsigned char> &txid, const Transaction *tx,
                  int64_t now) REQUIRES(m_db->m_mtx_db);
    // block_hash is empty when the path did not prove the tx in the block at height
    int processProof(int client_id, const std::vector<unsigned char> &txid, int height,
                     const std::vector<unsigned char> &block_hash, int64_t now)
        REQUIRES(m_db->m_mtx_db);
    const std::set<int> &headersWanted() const { return m_headers_wanted; }

    struct Watched {
        int m_chain{0};
        uint32_t m_index{0};
        std::vector<unsigned char> m_script;
        std::vector<unsigned char> m_key_id;
        bool m_subscribed{false};
        bool m_status_known{false};
        std::string m_status;
        bool m_history_wanted{false};
        bool m_refused{false};
        int64_t m_poll_at{0};
    };
    struct Fetch {
        int64_t m_watched_id{0};
        int m_height{0};
        int64_t m_not_before{0};
    };
    const std::map<int64_t, Watched> &watched() const { return m_watched; }
    const std::map<std::vector<unsigned char>, Fetch> &txsWanted() const { return m_tx_wanted; }
    const std::map<std::vector<unsigned char>, Fetch> &proofsWanted() const
    {
        return m_proof_wanted;
    }

  protected:
    const ExtKey *accountKey(int purpose) const override;

  private:
    ChainClient *subscribedClient() const;
    int chainScript(std::vector<unsigned char> &script, std::vector<unsigned char> &key_id,
                    int chain, uint32_t index) const;
    int widenWindow() REQUIRES(m_db->m_mtx_db);
    void subscribe(ChainClient &client);
    void sendHistory(ChainClient &client, int64_t watched_id, const Watched &watched);
    void sendFetches(ChainClient &client, int64_t now) REQUIRES(m_db->m_mtx_db);
    void wantProof(const std::vector<unsigned char> &txid, int height);
    int reconcile(const Watched &watched, const History &history) REQUIRES(m_db->m_mtx_db);
    int dropTx(const std::vector<unsigned char> &txid) REQUIRES(m_db->m_mtx_db);
    int checkTip() REQUIRES(m_db->m_mtx_db);
    int releaseStaleHolds() REQUIRES(m_db->m_mtx_db);

    ExtKey m_chain_account;
    bool m_have_chain_account{false};
    // When its scripts could first be paid, for a node's block scan; -1 until read
    int64_t m_scan_since{-1};
    uint32_t m_gap_limit{DEFAULT_GAP_LIMIT};
    uint32_t m_set_gap_limit{DEFAULT_GAP_LIMIT};

    int m_client_id{-1};
    int64_t m_next_watched_id{1};
    uint32_t m_window[2]{0, 0};
    std::map<int64_t, Watched> m_watched;
    std::map<std::vector<unsigned char>, int64_t> m_watched_by_script;
    std::map<std::vector<unsigned char>, int64_t> m_watched_by_key;
    std::set<std::vector<unsigned char>> m_stored_keys;
    bool m_loaded_stored_keys{false};
    std::map<std::vector<unsigned char>, Fetch> m_tx_wanted;
    std::map<std::vector<unsigned char>, Fetch> m_proof_wanted;
    // Inputs seen before the output they spend was stored
    std::map<std::pair<std::vector<unsigned char>, int>, std::vector<unsigned char>>
        m_unmatched_spends;
    std::set<int> m_headers_wanted;
    std::map<std::vector<unsigned char>, int> m_history_heights;
    int m_checked_tip_height{-1};
    std::vector<unsigned char> m_checked_tip;
    std::atomic<bool> m_balance_changed{false};
    int64_t m_started_at{-1};
    bool m_released_stale_holds{false};
};

} // namespace bsx
