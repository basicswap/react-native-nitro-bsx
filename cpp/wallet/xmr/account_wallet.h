/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "bsx/swap.h"
#include "bsx_db.h"
#include "coins/xmr/xmr.h"
#include "crypto/secure_bytes.h"
#include "view_key_chain.h"
#include "wallet/xmr/builder.h"
#include "wallet/xmr/wallet_store.h"

#include <contrib/nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace bsx {
namespace xmr {

// The module's own Monero wallet, and the engine's; each call takes the store's lock held
class AccountWallet {
  public:
    using OutPoint = std::pair<std::vector<unsigned char>, int>;
    // Which outputs a reserve proof takes. A subaddress's output reveals that subaddress to its
    // verifier; the proof links whatever it names to the main address either way.
    enum class ProofOutputs { ALL, MAIN_FIRST, MAIN };
    static constexpr uint32_t DEFAULT_GAP_LIMIT{64};
    // A restart scans again from this far below the height last scanned, for a reorg
    static constexpr int64_t RESCAN_DEPTH{10};
    static constexpr int64_t SEARCH_RETRY_SECONDS{60};
    // A spend's height while its tx waits in a pool
    static constexpr int64_t PENDING_HEIGHT{-1};

    // restore_time is the restored phrase's birthday, 0 for a new wallet
    AccountWallet(std::unique_ptr<WalletStore> store, const Interface &ci, int64_t watch_id,
                  int64_t search_id, const secure_bytes &view_key, const secure_bytes &spend_key,
                  int64_t restore_time, std::function<int64_t()> next_id);
    void assertDbLockHeld() const ASSERT_CAPABILITY(m_store->m_mtx) {}
    void setGapLimit(uint32_t gap_limit) { m_gap_limit = gap_limit; }
    // Scanned from instead of searching for the birthday, unless a start is already stored
    void setRestoreHeight(int64_t height) { m_restore_height = height; }
    int coinType() const { return m_ci.coinType(); }
    int64_t watchId() const { return m_watch_id; }

    int update(ViewKeyChain &chain, int64_t now) REQUIRES(m_store->m_mtx);
    void balance(WalletBalance &balance) const;
    bool synced() const { return m_synced; }
    // Outputs kept out of the balance, sends, estimates and proofs, as wallet2's frozen ones; only
    // a sendOneTx given them spends them. The engine stores them, the wallet doesn't
    void setFrozen(std::set<OutPoint> outpoints) { m_frozen = std::move(outpoints); }
    const std::set<OutPoint> &frozen() const { return m_frozen; }
    int64_t frozenAmount() const;
    // The frozen ones whose spend is mined at height or below
    std::vector<OutPoint> frozenSpentBy(int64_t height) const;
    // Unspent, and in no send
    bool isFree(const OutPoint &outpoint) const;
    // A tx of its own, whose change balance already counts
    bool isOwnSend(const std::vector<unsigned char> &txid) const;
    // The first subaddress given out that nothing has paid, or with new_address the next one
    int receiveAddress(std::string &address, bool new_address) REQUIRES(m_store->m_mtx);
    int primaryAddress(std::string &address) const { return addressOf(address, 0); }
    // One of the subaddresses it scans for, the primary address included
    bool ownsAddress(const std::string &address) const;
    // Each unspent output: txid, index, amount, subaddress, key_image, global_index, height, spendable
    void unspentOutputs(nlohmann::json &outputs) const;
    // One entry per tx, newest first: what it paid the wallet less what it spent; "time" is its
    // block's, or for a send without change its sent_at
    void history(nlohmann::json &transactions) const;
    // An unfinished send to address, stored or not yet
    bool sendingTo(const std::string &address) const;
    // -1 until the chain has given it
    int64_t startHeight() const { return m_start_height; }
    bool takeBalanceChanged() { return std::exchange(m_balance_changed, false); }
    // Builds and sends over the updates that follow; each outcome comes from takeSendEvents
    // key, if given, takes the send's key; with keep it stays for sendParts until dropSend
    int send(nlohmann::json &jr, ViewKeyChain &chain, const std::string &address, int64_t amount,
             bool subtract_fee, bool spend_all, uint32_t priority, bool dry_run,
             int64_t *key = nullptr, bool keep = false) REQUIRES(m_store->m_mtx);
    std::vector<nlohmann::json> takeSendEvents() { return std::exchange(m_send_events, {}); }
    // One tx paying each (address, amount), refused if it needs more than one. Once built it waits
    // for releaseSend, so the caller can store it first, and it stays for sendState until dropSend.
    // It spends every one of required, as a tx replacing another must, so only one is ever mined.
    // Those of preferred, frozen or not, go before the wallet's other outputs.
    int sendOneTx(nlohmann::json &jr, int64_t &key, ViewKeyChain &chain,
                  const std::vector<std::pair<std::string, int64_t>> &payments, uint32_t priority,
                  const std::vector<OutPoint> &required = {},
                  const std::vector<OutPoint> &preferred = {}) REQUIRES(m_store->m_mtx);
    // For a sendOneTx of amount over n_payments outputs: its "fee", or "error" where it couldn't be
    // built; and "max_amount", the most one such tx can pay
    int oneTxEstimate(nlohmann::json &jr, ViewKeyChain &chain, int64_t amount, size_t n_payments,
                      uint32_t priority) const;
    // wallet2's reserve proof (V2) of amount, from spendable outputs no send holds and none of exclude,
    // picked as wallet2's within each group: the smallest that covers it alone, else the largest
    // until they do. MAIN_FIRST takes subaddress outputs only for what the main address's don't
    // cover. jr: "proof", "total", "outputs"
    int reserveProof(nlohmann::json &jr, int64_t amount, const std::string &message,
                     const std::vector<OutPoint> &exclude, ProofOutputs pick) const;
    // A tx from sendOneTx stored before a restart, or one that failed, sent again as built; its
    // inputs stay held while it goes
    int resumeSend(int64_t &key, const std::string &address, const std::vector<unsigned char> &txid,
                   const std::vector<unsigned char> &tx_data, const std::vector<OutPoint> &inputs,
                   int64_t amount, int64_t fee) REQUIRES(m_store->m_mtx);
    // "state": waiting, building, built, sending, sent, mined or failed; amounts in atomic units
    int sendState(nlohmann::json &out, int64_t key) const;
    // "parts", each part's state as sendState's, without its tx and inputs
    int sendParts(nlohmann::json &out, int64_t key) const;
    int releaseSend(int64_t key);
    // A send never released is forgotten; one released goes on as any other send
    void dropSend(ViewKeyChain &chain, int64_t key);

    uint64_t m_tx_weight_target{txWeightTarget()};

  private:
    // One tx of a send; a send's parts are all built before the first is sent, then sent in turn
    struct Part {
        enum class Stages { WAITING, BUILDING, BUILT, SENDING, SENT, MINED, FAILED };
        Stages m_stage{Stages::BUILDING};
        int64_t m_id{0};
        std::vector<OutPoint> m_inputs;
        ViewKeySpend m_spend;
        std::vector<unsigned char> m_txid, m_tx_data;
        uint64_t m_amount{0};
        uint64_t m_fee{0};
        // The height enough daemons were first found without it, or -1
        int64_t m_unseen_at{-1};
        std::string m_error;
    };
    struct Send {
        std::string m_address;
        std::vector<Part> m_parts;
        // A plain send over several txs: what the address gets in all, from which the last
        // part's share is set once the others are built
        uint64_t m_total{0};
        // Followed again after a restart, its part in a send no longer known
        bool m_numbered{true};
        // Built but not sent until releaseSend
        bool m_hold{false};
        // Kept once mined or failed, until dropSend; failed, it still holds its inputs
        bool m_keep{false};
    };

    int load() REQUIRES(m_store->m_mtx);
    // Unspent outputs no send holds; those worth spending at priority, largest first, in spendable
    // Inputs of sends not yet out, and of kept sends that failed
    std::set<OutPoint> heldBySends() const;
    // Those, and the frozen ones
    std::set<OutPoint> heldOutpoints() const;
    int unheldOutputs(std::vector<const XmrWalletOutput *> &spendable, int64_t &available,
                      ViewKeyChain &chain, uint32_t priority) const;
    // sendOneTx's inputs: required first, then the largest unheld ones until they cover total and
    // the fee; refused where send would start another tx
    int planOneTx(std::vector<const XmrWalletOutput *> &inputs, int64_t &fee, std::string &error,
                  ViewKeyChain &chain, int64_t total, size_t n_outputs, uint32_t priority,
                  const std::vector<OutPoint> &required,
                  const std::vector<OutPoint> &preferred = {}) const;
    int findStart(ViewKeyChain &chain, int64_t now) REQUIRES(m_store->m_mtx);
    int window(ViewKeyWallet &wallet);
    std::string savedBelow(int64_t height) const;
    int reconcile(ViewKeyChain &chain) REQUIRES(m_store->m_mtx);
    int addressOf(std::string &address, uint32_t minor) const;
    void trackPending(ViewKeyChain &chain);
    int stepSends(ViewKeyChain &chain, int64_t now) REQUIRES(m_store->m_mtx);
    int markSent(const Send &send, const Part &part, int64_t now) REQUIRES(m_store->m_mtx);
    int unmarkSent(const std::vector<unsigned char> &txid) REQUIRES(m_store->m_mtx);
    void partEvent(const Send &send, size_t index, nlohmann::json event);
    void failPart(ViewKeyChain &chain, Send &send, size_t index, const std::string &error);

    std::unique_ptr<WalletStore> m_store;
    const Interface &m_ci;
    int64_t m_watch_id;
    int64_t m_search_id;
    secure_bytes m_view_key, m_spend_key;
    int64_t m_restore_time;
    int64_t m_restore_height{-1};
    uint32_t m_gap_limit{DEFAULT_GAP_LIMIT};

    std::set<OutPoint> m_frozen;
    bool m_loaded{false};
    bool m_watching{false};
    bool m_synced{false};
    bool m_balance_changed{false};
    bool m_searching{false};
    int64_t m_search_after{0};
    int64_t m_issued{0};
    int64_t m_start_height{-1};
    int64_t m_resume_height{-1};
    // The watch's own start, which must stay put for the chain to keep what it found
    int64_t m_watch_start{-1};
    // The earliest payment past the subaddresses given out, until the keys it adds are watched
    std::optional<uint64_t> m_keys_from;
    std::vector<std::vector<unsigned char>> m_pubkeys;
    std::vector<secure_bytes> m_keys;
    std::vector<XmrWalletOutput> m_outputs;
    std::set<OutPoint> m_spendable;
    std::function<int64_t()> m_next_id;
    bool m_tracking{false};
    std::map<int64_t, Send> m_sends;
    std::map<std::vector<unsigned char>, WalletSend> m_sent;
    std::vector<nlohmann::json> m_send_events;
};

} // namespace xmr
} // namespace bsx
