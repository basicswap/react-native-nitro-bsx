/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "crypto/secure_bytes.h"
#include "support/allocators/secure.h"
#include "util/mutex.h"
#include "view_key_chain.h"

#include <condition_variable>
#include <contrib/nlohmann/json.hpp>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

struct sqlite3;

namespace bsx {

class BSXContext;
namespace xmr {
class AccountWallet;
class Chain;
class Interface;
} // namespace xmr

class XmrEngine {
  public:
    static constexpr int DB_VERSION = 5;
    // Past any reorg
    static constexpr int64_t FROZEN_KEEP_BLOCKS = 100;
    static constexpr int64_t SAVE_SECONDS = 10;

    // config keys as read in open(); no password: plain db
    static int open(std::unique_ptr<XmrEngine> &out, const nlohmann::json &config,
                    const SecureString &password, std::string &error);
    ~XmrEngine();

    // view_key is big endian, as basicswap holds it
    int addLockWatch(const std::vector<unsigned char> &key, const secure_bytes &view_key,
                     const std::vector<unsigned char> &spend_pubkey, uint64_t start_height,
                     std::string &error);
    int removeWatch(const std::vector<unsigned char> &key, std::string &error);
    int watchOutputs(nlohmann::json &out, const std::vector<unsigned char> &key,
                     std::string &error);
    // spend_key is big endian; the watch rescans from its first start, finding its spends
    int setLockSpendKey(const std::vector<unsigned char> &key, const secure_bytes &spend_key,
                        std::string &error);
    // What txs still in a daemon's pool pay the watch: "payments", and "reads", how often the whole
    // pool was read. refresh_pool starts a new reading, so what it finds is in after the next read
    int watchPool(nlohmann::json &out, const std::vector<unsigned char> &key, bool refresh_pool,
                  std::string &error);
    int startLockSweep(const std::vector<unsigned char> &key, const std::string &address,
                       uint32_t priority, std::string &error);
    int lockSweep(nlohmann::json &out, const std::vector<unsigned char> &key, std::string &error);
    int dropSweep(const std::vector<unsigned char> &key, std::string &error);
    // Keys are big endian; out's "wallet" is the Hash160 of the spend pubkey, which names the
    // wallet in the calls below. The keys stay in memory only and are given at each open.
    int openWallet(nlohmann::json &out, const secure_bytes &view_key, const secure_bytes &spend_key,
                   int64_t restore_height, std::string &error);
    int walletInfo(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                   std::string &error);
    // The primary address, or with new_address the next subaddress
    int walletAddress(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                      bool new_address, std::string &error);
    // "outputs": each unspent output, as AccountWallet::unspentOutputs
    int walletOutputs(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                      std::string &error);
    // request: "outputs", each [txid, index], and "frozen". Frozen, an output stays out of the
    // wallet's balance, sends and proofs, also after a restart, and only a fundLocks naming it
    // spends it. All are frozen or none: one that's spent, in a send or frozen already refuses it.
    // Once its spend is FROZEN_KEEP_BLOCKS deep it's forgotten; a reorg before brings it back frozen
    int walletFreeze(const std::vector<unsigned char> &wallet, const nlohmann::json &request,
                     std::string &error);
    int walletHistory(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                      std::string &error);
    // "mine": one of the wallet's subaddresses within its lookahead, the primary address included
    int walletOwnsAddress(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                          const std::string &address, std::string &error);
    // One tx from wallet paying each of request's "locks" its amount and each of its "outputs",
    // adding each lock's watch. It spends those of "inputs" ([txid hex, index] each) it can, frozen
    // or not, before any other output. The built tx is stored on its locks before it goes. Funding them
    // again sends that tx again; once that has failed too, a tx spending all its inputs, and
    // more if the fee needs them, replaces it.
    int fundLocks(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                  const nlohmann::json &request, std::string &error);
    // request: "address", "amount" (atomic units), "subtract_fee", "sweep_all", "priority",
    // "dry_run". A send may take several txs; out's "send" names it for walletSendStatus, and it
    // stays until walletDropSend. A dry run gives the plan: "fee", "amount", "parts", "weight".
    int walletSend(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                   const nlohmann::json &request, std::string &error);
    // request: "amount", "payments", "priority". As a lock funding of amount over that many
    // payments: its "fee" or "error", and "max_amount", the most one tx can pay
    int walletLockEstimate(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                           const nlohmann::json &request, std::string &error);
    // request: "amount", "message", "exclude" ([txid hex, index] each), "pick" (all, main_first or
    // main; main_first if not given). wallet2's reserve proof (V2) from this wallet's spendable
    // outputs only: "proof", "total", "outputs"
    int walletReserveProof(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                           const nlohmann::json &request, std::string &error);
    // request: "address", "message", "proof". wallet2's check_reserve_proof through the daemons:
    // "check", the id reserveProofCheck reads it by
    int checkReserveProof(nlohmann::json &out, const nlohmann::json &request, std::string &error);
    // "state": checking, done or failed; done adds "good", "total" and "spent", failed "error". A
    // finished check is dropped once read
    int reserveProofCheck(nlohmann::json &out, int64_t check, std::string &error);
    // request: {"fee_keys": [{"address", "view_key"}]}, main addresses; replaces the installed set
    int setFeeKeys(const nlohmann::json &request, std::string &error);
    // Every block from from_height is scanned for payments to the fee keys, until a negative one
    int feeScan(int64_t from_height, std::string &error);
    int feePayments(nlohmann::json &out, std::string &error);
    // request: {"txid", "keys": [{"key", "view_key", "spend_pubkey"}]}
    int startTxMatch(nlohmann::json &out, const nlohmann::json &request, std::string &error);
    int txMatch(nlohmann::json &out, int64_t match, std::string &error);
    int walletSendStatus(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                         int64_t send, std::string &error);
    int walletDropSend(const std::vector<unsigned char> &wallet, int64_t send, std::string &error);
    // "state" none, or the funding tx's: building, built, sending, sent, mined or failed
    int lockFunding(nlohmann::json &out, const std::vector<unsigned char> &key, std::string &error);
    void refreshTip();
    void status(nlohmann::json &out);
    // An empty password decrypts the db
    int rekey(const SecureString &password, std::string &error);

  private:
    XmrEngine() = default;
    int openDb(const std::string &db_path, const SecureString &password, std::string &error);
    int restoreWatches(std::string &error);
    int restoreFeeKeys(std::string &error);
    struct FeeKey {
        std::string m_address;
        secure_bytes m_view_key;
        std::vector<unsigned char> m_spend_pubkey;
    };
    std::vector<FeeKey> m_fee_keys;
    static std::vector<unsigned char> feeWatchKey(const std::vector<unsigned char> &spend_pubkey);
    int addWatch(const std::vector<unsigned char> &key, const secure_bytes &view_key,
                 const std::vector<unsigned char> &spend_pubkey, uint64_t start_height,
                 std::string &error);
    // One attempt at funding some locks; a replacement spends all its predecessor's inputs, so
    // only one attempt of a first_txid is ever mined
    struct Funding {
        std::vector<unsigned char> m_wallet;
        std::vector<std::vector<unsigned char>> m_keys;
        std::string m_address;
        std::vector<unsigned char> m_txid;
        std::vector<unsigned char> m_first_txid;
        // The attempt this one replaces, dropped once this one is stored
        std::vector<unsigned char> m_replaces;
        bool m_stored{false};
        // Sent again from its stored tx, so a further failure gets it replaced
        bool m_resent{false};
    };
    struct StoredFunding {
        std::vector<unsigned char> m_wallet, m_tx, m_first_txid;
        std::string m_address;
        std::vector<std::pair<std::vector<unsigned char>, int>> m_inputs;
        int64_t m_amount{0}, m_fee{0};
    };
    // The send key of the funding being built for key, not yet stored, or 0
    int64_t buildingFunding(const std::vector<unsigned char> &key) const;
    // The send key of stored attempt txid, or 0
    int64_t sentFunding(const std::vector<unsigned char> &txid) const;
    int storedFunding(std::vector<unsigned char> &txid, const std::vector<unsigned char> &key,
                      std::string &error);
    int loadFunding(StoredFunding &stored, const std::vector<unsigned char> &txid,
                    std::string &error);
    int resumeFunding(const std::vector<unsigned char> &txid, std::string &error);
    int replaceFunding(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                       const std::vector<unsigned char> &txid,
                       const std::vector<std::pair<std::string, int64_t>> &payments,
                       const std::vector<std::vector<unsigned char>> &keys,
                       const std::vector<std::pair<std::vector<unsigned char>, int>> &inputs,
                       uint32_t priority, std::string &error);
    int resumeWalletFundings(const std::vector<unsigned char> &wallet);
    int storeFunding(Funding &funding, const nlohmann::json &state, std::string &error);
    void stepFundings();
    void unfund(const std::vector<unsigned char> &key);
    int dropWatch(const std::vector<unsigned char> &key, std::string &error);
    const int64_t *usedWatch(const std::vector<unsigned char> &key, std::string &error);
    void pruneIdle(int64_t now);
    void run();
    void save();
    void wake();
    xmr::AccountWallet *openedWallet(const std::vector<unsigned char> &wallet, std::string &error);
    int loadFrozen(std::set<std::pair<std::vector<unsigned char>, int>> &outpoints,
                   const std::vector<unsigned char> &wallet, std::string &error) REQUIRES(m_mtx);
    int storeFrozen(const std::vector<unsigned char> &wallet,
                    const std::vector<std::pair<std::vector<unsigned char>, int>> &outpoints,
                    bool frozen, std::string &error) REQUIRES(m_mtx);
    void dropSpentFrozen(const std::vector<unsigned char> &wallet, xmr::AccountWallet &account)
        REQUIRES(m_mtx);

    std::string m_db_path;
    sqlite3 *m_db{nullptr};
    std::unique_ptr<BSXContext> m_context;
    std::unique_ptr<xmr::Interface> m_ci;
    std::unique_ptr<xmr::Chain> m_chain;
    std::map<std::vector<unsigned char>, int64_t> m_ids;
    // Each watch as added, from its first start height, whatever the chain resumed it from
    std::map<int64_t, ViewKeyLock> m_locks;
    std::map<int64_t, int64_t> m_last_used;
    struct OpenWallet {
        std::unique_ptr<xmr::AccountWallet> m_wallet;
        secure_bytes m_view_key;
    };
    std::map<std::vector<unsigned char>, OpenWallet> m_wallets;
    // By the wallet's send key
    std::map<int64_t, Funding> m_fundings;
    int64_t m_idle_seconds{0};
    int64_t m_next_id{1};
    int64_t m_save_at{0};

    // Guards everything above; the chain is driven only under it
    BSX_MUTEX m_mtx;
    bool m_stop{false};

    // Separate from m_mtx: daemons notify from their own threads, possibly while it's held
    std::mutex m_wake_mtx;
    std::condition_variable m_wake_cv;
    bool m_woken{false};
    std::thread m_thread;
};

} // namespace bsx
