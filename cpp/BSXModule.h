/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "BSXContext.h"
#include "bsx/types.h"
#include "bsx_db.h"
#include "coins/chainparams.h"
#include "crypto/sealed_key.h"
#include "electrum.h"
#include "fees.h"
#include "height_search.h"
#include "network/bridge.h"
#include "node_client.h"
#include "support/allocators/secure.h"
#include "support/locked_secret.h"
#include "util/mutex.h"
#include "view_key_chain.h"
#include "wallet/base_wallet.h"

#include "contrib/nlohmann/json.hpp"
#include "contrib/sqlite3.h"

#include <array>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace bsx {
namespace nostr {
class NostrTransport;
}
namespace xmr {
class AccountWallet;
}
class NonProtobuf;

class SwapOptions {
  public:
    int m_coin_from;
    int m_coin_to;
    int64_t m_amount_from;
    int64_t m_amount_to;
    std::string m_address_to;
    // Where lock tx a's change goes, and with it the whole amount on a failed
    // swap. Empty means the module's own wallet.
    std::string m_change_address;
    std::vector<SwapInput> m_outputs_from;
    bool m_spend_all{false};
    // A spend-all request names the rate its own lock is priced at
    int64_t m_fee_rate_from{0};
    // A view-key chain's deposit, and the outputs of it the request proves
    std::vector<unsigned char> m_deposit_id;
    std::vector<std::pair<std::vector<unsigned char>, uint32_t>> m_deposit_outputs;
    std::string m_referrer;
    int m_min_reputation{DEFAULT_MIN_REPUTATION};
    int m_min_lock_time{0};
};

class DepositOptions {
  public:
    int m_coin_from{0};
    int64_t m_amount_from{0};
    int m_coin_to{0};
    int64_t m_min_amount_to{0};
    std::string m_address_to;
    std::string m_refund_address;
    std::string m_referrer;
    int m_min_reputation{DEFAULT_MIN_REPUTATION};
    int m_min_lock_time{0};
};

// amount is what the address receives, or with m_subtract_fee what the wallet spends
class WalletSendOptions {
  public:
    int m_coin{0};
    std::string m_address;
    int64_t m_amount{0};
    int64_t m_fee_rate{0};
    bool m_subtract_fee{false};
    bool m_spend_all{false};
    bool m_dry_run{false};
    // XMR's in place of a fee rate: Monero's priority, 1 to 4, or 0 for the wallet's choice
    uint32_t m_priority{0};
};

class SwapRequestReturn {
  public:
    std::string m_str_error;
    unsigned char m_request_id[28];
};

class WatchedScript {
  public:
    int64_t m_watched_id;
    int m_coin_type;
    int m_tx_type;
    int64_t m_expect_value;
    std::vector<unsigned char> m_swap_id;
    // Its swap's creation: nothing paid the script before
    int64_t m_since{0};
    std::vector<unsigned char> m_script;
    // Set once the tx is found for merkle responses
    std::vector<unsigned char> m_txid;
    int m_txout_n{-1};
    // A server said what pays the script, since this app started
    bool m_answered{false};
    // Height a merkle reply reported for m_txid, when it disagreed with the one
    // listunspent gave.  Outranks listunspent for the life of the pin, so a
    // correction isn't undone by the next poll.  Note most servers echo back
    // the height the request asked for rather than looking it up (electrs
    // returns the argument verbatim), so this only ever fires on a server that
    // resolves it independently.
    int m_block_height{-1};
    size_t m_turn{0};
    std::map<ElectrumMessageTypes, size_t> m_turns_by_type;
};

class WatchedTxn {
  public:
    int64_t m_watched_id{0};
    int m_coin_type{0};
    int m_tx_type{0};
    std::vector<unsigned char> m_swap_id;
    int64_t m_since{0};
    std::vector<unsigned char> m_txid;
    bool m_from_history{false};
    size_t m_turn{0};
    std::map<ElectrumMessageTypes, size_t> m_turns_by_type;
};

class DepositScanFetch {
  public:
    uint32_t m_index{0};
    std::vector<unsigned char> m_txid;
};

class SavedDepositWatch {
  public:
    uint32_t m_index{0};
    uint64_t m_start{0};
    std::string m_outputs;
    bool m_caught_up{false};
};

class DepositScan {
  public:
    int m_coin_type{0};
    // When the deposit scripts could first be paid, for a node's block scan
    int64_t m_since{0};
    int64_t m_highest_used{-1};
    uint32_t m_next_index{0};
    std::map<int64_t, uint32_t> m_pending; // watched id to deposit index
    // watched id to the first tx of an index with history
    std::map<int64_t, DepositScanFetch> m_fetching;
    // watched id to a used index with no deposit row, whose unspent coins are listed
    std::map<int64_t, uint32_t> m_unspent;
    // An index with history showed no payment to it, so the scan isn't recorded as done
    bool m_unproven{false};
    // A view-key chain's scan: from the height entered, each pass to the tip it had at its start
    int64_t m_from_height{-1};
    // Searched for a height only when none was entered
    int64_t m_from_time{-1};
    int64_t m_search_id{-1};
    int64_t m_pass_to{-1};
    std::map<int64_t, uint32_t> m_watching; // chain watch id to deposit index
    // chain watch id to a used index with no deposit row, whose outputs' spends are checked
    std::map<int64_t, uint32_t> m_checking;
    // Where a new window's watches start: the birthday's height, then the height already scanned
    int64_t m_pass_from{-1};
    std::map<int64_t, uint64_t> m_starts; // chain watch id to its start height
    // Progress saved as it scans: the watches to set up again at start, and the resume height
    std::vector<SavedDepositWatch> m_restore;
    int64_t m_saved_resume{-1};
    bool m_save_due{false};
    // Started by rescanDepositChain, from its own height or date rather than the birthday's
    bool m_rescan{false};
    // A UTXO walk's state as last saved
    std::string m_saved_state;
    // Watches added mid-pass, being scanned again from the birthday's height, and those done
    std::set<int64_t> m_catching;
    std::set<int64_t> m_caught_up;
};

class DepositUtxo {
  public:
    std::vector<unsigned char> m_txid;
    uint32_t m_vout{0};
    int64_t m_value{0};
    int m_height{0};
};

class DepositTxCheck {
  public:
    bool m_fetched{false};
    std::map<uint32_t, int64_t> m_outputs; // vout to value, deposit script outputs only
    int64_t m_checked_at{0};
};

class DepositProof {
  public:
    int m_height{0};
    bool m_proven{false};
    uint256 m_block_hash;
    int64_t m_checked_at{0};
};

class DepositWatch {
  public:
    int64_t m_watched_id{0};
    int64_t m_view_key_id{0};
    int m_coin_type{0};
    int64_t m_since{0};
    int m_created_height{0};
    std::vector<unsigned char> m_deposit_id;
    std::vector<unsigned char> m_script;
    // The server's last listunspent reply, unchecked
    bool m_listed_any{false};
    std::vector<DepositUtxo> m_listed;
    std::map<std::vector<unsigned char>, DepositTxCheck> m_txs;
    std::map<std::vector<unsigned char>, DepositProof> m_proofs;
    bool m_polled{false};
    int m_polled_state{0};
    std::vector<DepositUtxo> m_utxos;
    int64_t m_unconfirmed{0};
    std::vector<unsigned char> m_sweep_txid;
    int m_sweep_height{0};
    std::vector<std::vector<unsigned char>> m_replaced_sweep_txids;
    int64_t m_sweep_sent_at{0};
    int64_t m_sweep_started_at{0};
    std::string m_sweep_error;
    int64_t m_saved_resume{-1};
    // Set only while the deposit is SWEPT: a confirmed sweep spent these, so a restart needn't
    // scan their blocks again
    std::vector<unsigned char> m_swept_outpoints;
};

class TxChainState {
  public:
    int depth{-2};
};

// Which host the module is embedded in.  Only reached through key paths, so a
// value must never be reused for a different app.
namespace AppTypes {
enum AppTypes {
    WEBAPP = 0,
    NEXUS = 1,
    CAKE = 2,
    QT = 3,
    STANDALONE = 4,
};
} // namespace AppTypes

class BSXSettings {
  public:
    std::string m_datadir;
    int m_app_type{AppTypes::STANDALONE};
    int m_chain_type{ChainParams::MAINNET};
    // The app's name to the glue, which charges it the fees for that name
    std::string m_client;
    bool m_debug{false};
    bool m_require_tx_merkle_proof{true};
    bool m_verify_pos_headers{true};
    // Hand the leader the keyshare after swiping, stranding neither side's coin.
    // The swipe pays a key this module derives so it can sign the mercy tx; with
    // this off it pays the host wallet directly and no keyshare is sent.
    bool m_altruistic{true};
    // Leave the leader's refund alone where no lock tx b was ever sent for it
    bool m_swipe_only_with_lock_b{true};
    // Off where the host's own seed restores the key (Nexus)
    bool m_store_mnemonic{false};
    bool m_encrypt_db{false};

    // One tor for the whole module, so it is a module setting rather than a
    // per-server one like the tls options.
    ProxyOptions m_proxy;
    int m_max_electrum_servers{2};

    bool m_expire_data{true};
    int64_t m_expire_data_after{7 * 86400};

    int m_swap_request_valid_seconds{15 * 60};
    int m_max_offer_valid_seconds{24 * 60 * 60};
    int m_lock_tx_a_timeout{20 * 60};
    int m_lock_tx_a_long_timeout{12 * 60 * 60};
    // A led swap's lock tx a goes out this long before its counterparty stops waiting for it
    int m_lock_tx_a_send_margin{5 * 60};

    // Accepted offer lock times: each within its range, and lock_time_2 never
    // below lock_time_1
    int m_min_lock_time_1{48 * 60 * 60};
    int m_max_lock_time_1{48 * 60 * 60};
    int m_min_lock_time_2{48 * 60 * 60};
    int m_max_lock_time_2{48 * 60 * 60};
    int m_min_lock_time_1_reverse{12 * 60 * 60};
    int m_max_lock_time_1_reverse{12 * 60 * 60};
    // Bridged offers: lock times outside min..max are refused, under warn shown with a warning
    int m_min_lock_time_bridged{4 * 60 * 60};
    int m_warn_lock_time_bridged{12 * 60 * 60};
    int m_max_lock_time_bridged{96 * 60 * 60};

    int m_sc_lock_release_min_margin{60 * 60};
    int m_sc_lock_spend_min_margin{60 * 60};

    // int m_check_update_seconds{20};
    int m_check_update_seconds{5};

    // Resend a message when no response is seen for this long
    int m_resend_msg_seconds{60};

    int m_retry_submit_delay{2 * 60};

    // A pay-in refund still unconfirmed this long is signed again if the fee estimate rose
    int m_deposit_sweep_resign_seconds{60 * 60};

    int m_electrum_poll_seconds{30};
    // How often a view-key chain asks its daemons for the tip, fee estimate and backlog
    int m_view_key_info_refresh_seconds{60};
    int m_view_key_tip_refresh_seconds{30};

    int64_t m_max_fee_bps{500};

    // Bounds what one request can be made to store; the server chooses how many
    // it sends within it.
    int m_max_bridged_offers{10};

    // How much cheaper than the request's rate a bridged offer may be before it reads as bait.
    int64_t m_bridged_rate_better_bps{4000};

    // How much worse than the request's rate an offer may be before it is refused outright.
    int64_t m_offer_rate_worse_bps{2000};

    size_t m_debug_rpc_port{0};

    // require_server_identity, which the browser build's config sets
    bool m_require_server_identity{false};

    // host:port -> fingerprints a config named. Checked before trust on first use.
    std::map<std::string, std::vector<std::vector<unsigned char>>> m_required_pins;

    // The glue, as the config names it; initialise hands these to m_bridge
    std::vector<unsigned char> m_bridge_pubkey;
    std::string m_bridge_host{"127.0.0.1"};
    int m_bridge_port{9002};
    bool m_bridge_use_ssl{false};
    TlsOptions m_bridge_tls_options;
    bool m_bridge_nostr{false};
    int64_t m_keepalive_seconds{600};
    std::vector<std::string> m_nostr_relays{"wss://relay.primal.net", "wss://nos.lol",
                                            "wss://relay.damus.io", "wss://relay.momostr.pink",
                                            "wss://nostr.mom"};
};

// Why the glue won't have this app; the reason is empty once a handshake succeeds
struct BridgeProblem {
    std::string reason;
    int64_t clock_ahead{0}; // Seconds, negative when this device's clock is behind
    bool banned{false};
};

class BSXModule : public BSXContext, public BSXDB {
  public:
    BSXModule();
    virtual ~BSXModule();

    int initialise(bool start_thread = true);
    // For a caller that has already set m_starting; it is cleared on return or throw
    int initialiseClaimed(bool start_thread = true);
    int finalise();

    int addCi(int coin_type);
    bool debug() const override { return m_settings.m_debug; }
    std::shared_ptr<CoinInterface> ci(int coin_type) LOCKS_EXCLUDED(m_mtx_registry);
    // Snapshots: iterate these instead of the members, so no lock is held
    // across the loop body.
    std::vector<std::shared_ptr<CoinInterface>> coinInterfaces() const
        LOCKS_EXCLUDED(m_mtx_registry);
    std::vector<std::shared_ptr<BaseWallet>> wallets() const LOCKS_EXCLUDED(m_mtx_registry);
    // Wallets are optional: a coin added without one falls back to the flat
    // debug_keys store, which is what the tests and any pre-wallet db rely on.
    int addWallet(int coin_type, int wallet_type);
    int setWalletAccountKey(std::shared_ptr<BaseWallet> wallet);
    std::shared_ptr<BaseWallet> wallet(int coin_type) LOCKS_EXCLUDED(m_mtx_registry);
    // formatAmount through the coin interface, falling back to raw sats when the
    // coin isn't configured - stored requests and swaps outlive settings changes.
    std::string formatAmount(int coin_type, int64_t amount);
    // The bridge server's fees for coin_type, as the outputs owed on swap_amount
    int getSwapFeeOutputs(std::vector<SwapFeeOutput> &fee_outputs, int coin_type, int coin_to,
                          int64_t swap_amount) REQUIRES(m_mtx_db);
    // Fees out of what the app receives, as follower or leader; receiveFees takes the worse role
    int receiveFees(npb::FeeRule &rule, std::vector<AppFee> &fees, int64_t &bound_bps,
                    int coin_send, int coin_receive) REQUIRES(m_mtx_db);
    int receiveFeesAs(npb::FeeRule &rule, std::vector<AppFee> &fees, int64_t &bound_bps,
                      int coin_send, int coin_receive, bool app_leads) REQUIRES(m_mtx_db);
    int getReceiveFeeOutputs(std::vector<SwapFeeOutput> &fee_outputs, int coin_send,
                             int coin_receive, int64_t amount) REQUIRES(m_mtx_db);
    // Before an offer: the worse of leading and following, each over every tx the app pays on
    int appFeeBoundBps(int64_t &bound_bps, int coin_send, int coin_receive) REQUIRES(m_mtx_db);
    int receiveFeeMinimum(int64_t &minimum, int coin_send, int coin_receive) REQUIRES(m_mtx_db);
    int checkFeeCap(int coin_type, int coin_to, std::string &str_error) REQUIRES(m_mtx_db);
    int checkFundingDust(int coin_type, int coin_to, int64_t amount, std::string &str_error)
        REQUIRES(m_mtx_db);
    int checkReceiveDust(int coin_send, int coin_receive, int64_t amount, std::string &str_error)
        REQUIRES(m_mtx_db);
    int snapshotSwapFees(SwapInfo &swap_info, const OfferData &offer, std::string &str_error)
        LOCKS_EXCLUDED(m_mtx_registry) REQUIRES(m_mtx_db);
    // On tx in coin; tx 0, before an offer: the worse of the two locks
    int appFeesFor(npb::FeeRule &rule, std::vector<AppFee> &fees, int64_t &bound_bps, int coin,
                   int coin_other, int tx = 0) REQUIRES(m_mtx_db);
    int appFeeTxs(std::vector<FeeTx> &txs, bool app_leads, bool bridged, int coin_send,
                  int coin_receive, int64_t amount_send, int64_t amount_receive) REQUIRES(m_mtx_db);
    int checkOfferFees(const OfferData &offer, const SwapRequestInfo &request,
                       std::string &str_error) REQUIRES(m_mtx_db);
    int loadSwapFees(std::vector<SwapFeeOutput> &fee_outputs, const SwapInfo &swap_info) const;
    // The offer's lock B fee outputs, a view-key coin's with the view keys the fee rules give
    int lockBFeeOutputs(std::vector<SwapFeeOutput> &expected, std::string &str_error,
                        const OfferData &offer, int coin_to) REQUIRES(m_mtx_db);
    int lockBFeeError(std::string &str_error, const SwapInfo &swap_info) REQUIRES(m_mtx_db);
    void addSwapFeesJson(nlohmann::json &j, int coin_type, int coin_to, int64_t amount,
                         int64_t amount_receive) REQUIRES(m_mtx_db);
    // Returns the app's fees out of what it receives; txs give the rate before any dust raise
    int64_t addFeeOutputsJson(nlohmann::json &j, const std::vector<npb::FeeOutput> &outputs,
                              int coin_send, int coin_receive, int64_t amount_send,
                              int64_t amount_receive, const std::vector<FeeTx> *txs = nullptr);
    // The outputs lock tx a will carry, for the host to fund the real shape
    int getSwapFundingOutputs(nlohmann::json &j, int coin_type, int coin_to, int64_t amount)
        LOCKS_EXCLUDED(m_mtx_db);
    int serverSettingsHash(std::vector<unsigned char> &hash) REQUIRES(m_mtx_db);
    int storeServerSettings(const std::vector<unsigned char> &data) REQUIRES(m_mtx_db);
    std::string maxMarginKey() const;
    std::string feeRulesKey() const;
    std::string feeRulesVersionKey() const;
    int loadFeeRules(std::vector<npb::FeeRule> &rules) REQUIRES(m_mtx_db);
    int checkFeeRules(const std::vector<npb::FeeRule> &rules) LOCKS_EXCLUDED(m_mtx_registry);
    int coinTypeFromTicker(const char *ticker);

    int processHandshake(const std::vector<unsigned char> &msg_id,
                         const std::vector<unsigned char> &data)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int initHandshake(npb::Handshake &msg) const;
    // Sets Kbf_a and Kbl_a, the chain B keys' secp256k1 forms. 2 when the offer's lock B fees
    // can't be checked: the fee rules give no view key for them.
    int verifyViewKeySetup(SwapInfo &swap_info, const npb::SwapSetup &swap_offer,
                           const OfferData &offer, std::string &str_error) REQUIRES(m_mtx_db);
    // A recovered swap's setup: its checks at the accept's time, its scans from the found heights
    struct SetupReplay {
        int64_t m_at{0};
        int64_t m_height_from{-1};
        int64_t m_height_to{-1};
        bool m_signed{false};
    };
    int tryProcessSwapSetup(const std::vector<unsigned char> &msg_id,
                            const std::vector<unsigned char> &data,
                            const SetupReplay *replay = nullptr)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processSwapSetup(const std::vector<unsigned char> &msg_id,
                         const std::vector<unsigned char> &data)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    // A setup refused for a passing reason (no fee estimate, chain behind a server's new tip) is
    // tried again here every few seconds, not only on the glue's resend a minute later
    struct HeldSwapSetup {
        std::vector<unsigned char> m_data;
        int64_t m_held_at{0};
        int64_t m_retry_at{0};
    };
    static constexpr size_t MAX_HELD_SWAP_SETUPS{32};
    static constexpr int64_t HELD_SWAP_SETUP_RETRY_SECONDS{2};
    static constexpr int64_t HELD_SWAP_SETUP_SECONDS{60};
    std::map<std::vector<unsigned char>, HeldSwapSetup> m_held_swap_setups GUARDED_BY(m_mtx_db);
    void retryHeldSwapSetups(int64_t now) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int tryProcessSwapLockSigs(const std::vector<unsigned char> &msg_id,
                               const std::vector<unsigned char> &data)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int queueApplyLockSigs(const std::vector<unsigned char> &swap_id) REQUIRES(m_mtx_db);
    // An smsg id opens with its time; capped at now, so the hub's clock can't stretch the wait
    static int64_t lockSigsTime(const std::vector<unsigned char> &msg_id, int64_t now);
    int processSwapLockSigs(const std::vector<unsigned char> &msg_id,
                            const std::vector<unsigned char> &data)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processSwapRelease(const std::vector<unsigned char> &msg_id,
                           const std::vector<unsigned char> &data)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int verifySwapRelease(const SwapInfo &swap_info, const npb::SwapRelease &swap_release)
        REQUIRES(m_mtx_db);
    // The follower's lock A spend from the stored otves_l; the db open
    int releaseSwapLockA(SwapInfo &swap_info) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processBlockHeader(const std::vector<unsigned char> &msg_id,
                           const std::vector<unsigned char> &data)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processCoinPrices(const std::vector<unsigned char> &msg_id,
                          const std::vector<unsigned char> &data)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    static bool matchesAcceptedOffer(const SwapInfo &swap_info, const OfferData &offer,
                                     const SwapRequestInfo &request, int64_t dust,
                                     int64_t max_money, std::string &str_error);
    // The offer offer_id names, if it is accepted and its request is waiting on it.
    int loadAcceptedOffer(OfferData &offer, SwapRequestInfo &request,
                          const std::vector<unsigned char> &offer_id, const RequestId &request_id)
        REQUIRES(m_mtx_db);
    // Returns 2 when the coin has no fee estimate yet.
    int checkAcceptedSwap(const SwapInfo &swap_info, std::string &str_error,
                          bool recovering = false) REQUIRES(m_mtx_db);
    void rejectAcceptedOffer(const OfferData &offer) REQUIRES(m_mtx_db);
    // The offer and its checks against now, which a recovery sets to the accept's time
    int readOffer(OfferData &offer_data, const std::vector<unsigned char> &msg_id,
                  const std::vector<unsigned char> &data, int64_t now);
    int tryProcessOffer(const std::vector<unsigned char> &msg_id,
                        const std::vector<unsigned char> &data) REQUIRES(m_mtx_db);
    // Needs the db open: the offer's checks against its request, then the save
    int checkAndSaveOffer(OfferData &offer_data, int64_t now, bool recovering) REQUIRES(m_mtx_db);

    // A SwapRecovery entry once its request and accept are found to be this app's
    struct RecoveredSwap {
        RequestId m_request_id;
        int64_t m_request_at{0};
        npb::SwapRequest m_request;
        std::vector<unsigned char> m_request_payload;
        OfferData m_offer;
        std::vector<unsigned char> m_offer_payload;
        OfferData m_accepted; // the accept's fields and its time
        // The glue's cached smsgs to the app, decoded, in sending order: msg id, typed payload
        std::vector<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>>
            m_glue_messages;
        int64_t m_setup_at{0}; // the setup smsg's time; 0 without one
        std::vector<unsigned char> m_sign_payload, m_release_payload; // the app's, if sent
    };
    static constexpr int MAX_RECOVERY_DAY_KEY_COUNT{1000};
    int decodeGlueMessage(std::vector<unsigned char> &msg_id, std::vector<unsigned char> &data,
                          const std::vector<unsigned char> &encoded_data, bool check_expiry);
    // received is the glue's form of a message this app sent: time, signature, payload
    int readOwnMessage(int64_t &sent_at, std::vector<unsigned char> &payload,
                       const std::vector<unsigned char> &received, int msg_type);
    int readRecoveredSwap(RecoveredSwap &out, const npb::SwapRecovery &entry);
    int processSwapRecovery(const std::vector<unsigned char> &msg_id,
                            const std::vector<unsigned char> &data)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int recoverSwap(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int rebuildRecoveredSwap(std::vector<unsigned char> &swap_id, RecoveredSwap &recovered,
                             const OfferData &derived, const std::vector<unsigned char> &script_to)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int claimRecoveredDeposit(const npb::SwapRequest &sr, const RequestId &request_id,
                              const std::vector<SwapInput> &inputs,
                              const std::vector<unsigned char> &script_to, int64_t pay_in_height)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int claimRecoveredDepositRow(bool &claimed, const npb::SwapRequest &sr,
                                 const RequestId &request_id, const std::vector<SwapInput> &inputs,
                                 const std::vector<unsigned char> &script_to) REQUIRES(m_mtx_db);
    int replayRecoveredSetup(std::vector<unsigned char> &swap_id, const RecoveredSwap &recovered,
                             int64_t height_from, int64_t height_to)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    bool recoveredSignPending(std::vector<unsigned char> &swap_id, const RecoveredSwap &recovered)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    // Past its expiries: the queued recovery holds off expireSwapData, so SIGN_LATER retries it
    int replayRecoveredSwap(const std::vector<unsigned char> &swap_id,
                            const RecoveredSwap &recovered)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int holdRecoveredRelease(const std::vector<unsigned char> &swap_id,
                             const std::vector<unsigned char> &data)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    struct RecoveryLockB {
        int64_t m_watched_id{-1};
        bool m_answered{false};
        bool m_found{false};
    };
    std::map<std::vector<unsigned char>, RecoveryLockB> m_recovery_lock_b GUARDED_BY(m_mtx_db);
    // RETRY until the lock tx b script's history answers; 1 if it holds a tx
    int recoveredLockBSeen(const SwapInfo &swap_info, CoinInterface &c_i) REQUIRES(m_mtx_db);
    // The block scan can't see the pool, so a deposit spent there is a lock tx b not mined yet
    int recoveredViewKeyLockBSeen(const SwapInfo &swap_info) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processRecoveryLockBHistory(std::shared_ptr<ElectrumResponse> response) REQUIRES(m_mtx_db);
    int requestSwapRecovery(std::string &str_error);
    // A restored app asks once per connection, after its deposit scans, until fully answered
    void checkSwapRecoveryAsk() REQUIRES(m_mtx_swap_state, m_mtx_db);
    int swapRecoveryPending(bool &pending, size_t &queued) REQUIRES(m_mtx_db);
    int noteSwapRecoveryEntry(int index, int count) REQUIRES(m_mtx_db);
    int64_t m_swap_recovery_asked_for{0}; // the connection's handshake time
    int m_swap_recovery_count{-1};
    std::set<int> m_swap_recovery_indices GUARDED_BY(m_mtx_db);
    // Entries are taken only while a request is unanswered
    std::atomic<bool> m_swap_recovery_requested{false};
    // A recovering request's input txs, fetched by txid, held across the action's retries
    struct RecoveryInputs {
        int m_coin_type{0};
        std::map<int64_t, std::vector<unsigned char>> m_fetching; // watched id: txid as shown
        std::map<std::vector<unsigned char>, std::shared_ptr<Transaction>> m_txs;
    };
    std::map<RequestId, RecoveryInputs> m_recovery_inputs GUARDED_BY(m_mtx_db);
    // RETRY while a tx is still being fetched
    int recoveryInputs(std::vector<SwapInput> &inputs, const RequestId &request_id, int coin_type,
                       const std::vector<unsigned char> &utxos) REQUIRES(m_mtx_db);
    int processRecoveryInputTx(std::shared_ptr<ElectrumResponse> response) REQUIRES(m_mtx_db);
    // A chain's height at a recovering swap's setup time, by stepHeightSearch
    struct RecoveryHeight {
        HeightSearch m_search;
        std::map<int64_t, uint64_t> m_asking; // watched id: height
        int64_t m_view_key_id{-1};
    };
    std::map<std::pair<RequestId, int>, RecoveryHeight> m_recovery_heights GUARDED_BY(m_mtx_db);
    // RETRY while searching
    int recoveryStartHeight(int64_t &height, const RequestId &request_id, int coin_type, int64_t at)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processRecoveryHeader(std::shared_ptr<ElectrumResponse> response) REQUIRES(m_mtx_db);
    void forgetRecovery(const RequestId &request_id) REQUIRES(m_mtx_db);
    // A script chain's headers fetched down from its anchor, by coin
    struct RecoveryBackfill {
        int m_target{-1};
        int m_anchor{-1};
        std::map<int, std::shared_ptr<BlockHeader>> m_headers;
        std::map<int64_t, std::pair<int, int>> m_asking; // watched id: start height, count
    };
    std::map<int, RecoveryBackfill> m_recovery_backfills GUARDED_BY(m_mtx_db);
    static constexpr int MAX_RECOVERY_HEADERS{2016};
    // RETRY until coin_type's anchor is at or below height, or as low as it can go
    int recoveryBackfill(int coin_type, int64_t height) REQUIRES(m_mtx_db);
    int processRecoveryHeaders(std::shared_ptr<ElectrumResponse> response) REQUIRES(m_mtx_db);
    int processOffer(const std::vector<unsigned char> &msg_id,
                     const std::vector<unsigned char> &data) REQUIRES(m_mtx_db);
    int processHeaderRoot(const std::vector<unsigned char> &msg_id,
                          const std::vector<unsigned char> &data) REQUIRES(m_mtx_db);
    int processOffersEstimate(const std::vector<unsigned char> &msg_id,
                              const std::vector<unsigned char> &data) REQUIRES(m_mtx_db);
    int processBridgedOfferRevoke(const std::vector<unsigned char> &msg_id,
                                  const std::vector<unsigned char> &data) REQUIRES(m_mtx_db);
    int processAck(const std::vector<unsigned char> &msg_id, const std::vector<unsigned char> &data)
        REQUIRES(m_mtx_db);
    // 1 when a swap other than a rejected one exists, -1 when they cannot be read
    int requestHasSwap(const std::vector<unsigned char> &request_id) REQUIRES(m_mtx_db);
    int storeCoinPrices(const unsigned char *data, size_t len) REQUIRES(m_mtx_swap_state);

    int requestSwap(SwapOptions &swap_options, SwapRequestReturn &rv);
    // The account wallet's confirmed outputs, largest first, enough for lock tx a with its fee and change
    int selectWalletInputs(std::vector<WalletOutput> &chosen, std::string &str_error, int coin_type,
                           int coin_to, int64_t amount) LOCKS_EXCLUDED(m_mtx_db);
    // Funded from coin_from's account wallet: confirmed outputs held for the request, change to the wallet
    int requestWalletSwap(SwapOptions &swap_options, SwapRequestReturn &srr)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // The sigs the glue holds are the app's sent ones, kept over any signed again
    struct SignReplay {
        int64_t m_at{0};
        npb::SwapSign m_sign;
        std::vector<unsigned char> m_otves_l;
    };
    int signSwapSetup(nlohmann::json &ai, const std::vector<unsigned char> &swap_id,
                      const SignReplay *replay = nullptr);
    int acceptOffer(nlohmann::json &ai, const std::vector<unsigned char> &offer_id);
    // acceptOffer up to the send: the guards, the keys, and the accept persisted.
    int recordAccept(nlohmann::json &ai, OfferData &offer,
                     const std::vector<unsigned char> &offer_id) REQUIRES(m_mtx_accept)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // The keys at offer's m_accepted_at and m_day_key_count, for its role
    int deriveAcceptKeys(OfferData &offer, bool leads, secure_bytes &key_b, std::string &str_error)
        LOCKS_EXCLUDED(m_mtx_db);
    int sendAccept(const OfferData &offer, std::vector<unsigned char> *smsg_id = nullptr)
        REQUIRES(m_mtx_db);
    // SENT_MESSAGE linked to the smsg id, which the server's ack names
    void logSentMessage(const std::vector<unsigned char> &subject_id, int msg_type,
                        const std::vector<unsigned char> &smsg_id, int data = 0);
    BridgeProblem bridgeProblem() const LOCKS_EXCLUDED(m_mtx_bridge_problem);
    int getInfo(nlohmann::json &ji);
    // The connected glue server's last balance and its time; {} before any
    int getCoreTokens(nlohmann::json &jr) LOCKS_EXCLUDED(m_mtx_db);
    // Sets fees_paid_in_tokens from a packCoreTokenFees list, when it lists any
    void addCoreTokenFeesJson(nlohmann::json &j, const std::vector<unsigned char> &packed);
    int processKeepAlive(const std::vector<unsigned char> &msg_id,
                         const std::vector<unsigned char> &data);
    int processCoreTokens(const std::vector<unsigned char> &msg_id,
                          const std::vector<unsigned char> &data) REQUIRES(m_mtx_db);
    // A balance older than the stored one is ignored; the time is the hub's, from the SMSG
    int storeCoreTokens(int64_t balance, const std::vector<unsigned char> &msg_id)
        REQUIRES(m_mtx_db);
    // Each account wallet's coin, by ticker
    int getBalances(nlohmann::json &j) LOCKS_EXCLUDED(m_mtx_db);
    int sendFromWallet(nlohmann::json &jr, const WalletSendOptions &options)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // A wallet send to address, stored, being broadcast, or still being built
    int walletSentTo(bool &sent, int coin_type, const std::string &address)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int getReceiveAddress(nlohmann::json &jr, int coin_type, bool new_address)
        LOCKS_EXCLUDED(m_mtx_db);
    // One entry per tx, unconfirmed first, then newest first
    int getWalletHistory(nlohmann::json &jr, int coin_type) LOCKS_EXCLUDED(m_mtx_db);
    // An empty held_for releases every hold on the coin
    int releaseHolds(nlohmann::json &jr, int coin_type, const std::vector<unsigned char> &held_for)
        LOCKS_EXCLUDED(m_mtx_db);
    // Allocator totals and the size of every container that grows with uptime.
    int getMemStats(nlohmann::json &ji) LOCKS_EXCLUDED(m_mtx_swap_state);
    int getCoinPrices(nlohmann::json &jp) LOCKS_EXCLUDED(m_mtx_swap_state);
    int getSwapRequestInfo(nlohmann::json &sri, const std::vector<unsigned char> &request_id);

    // A host wallet's locks on the coins funding a request. The handle is
    // opaque here: stored as given and handed back for the wallet to undo.
    int recordWalletLock(const RequestId &request_id, int coin,
                         const std::vector<unsigned char> &txid, int vout,
                         const std::vector<unsigned char> &handle, int64_t value)
        LOCKS_EXCLUDED(m_mtx_db);
    int listWalletLocks(nlohmann::json &js, bool unreleased_only) LOCKS_EXCLUDED(m_mtx_db);
    int markWalletLockReleased(int coin, const std::vector<unsigned char> &txid, int vout,
                               const RequestId &request_id) LOCKS_EXCLUDED(m_mtx_db);
    // pays and receives are the request's side of the swap, in either orientation.
    static bool checkOfferFloor(int64_t pays, int64_t receives, int64_t request_amount_from,
                                bool spend_all, int64_t min_amount_to, int64_t dust,
                                int64_t max_money, std::string &str_error);
    static int64_t offerLimitFloor(int64_t pays, int64_t request_amount_from, int64_t min_amount_to,
                                   int64_t worse_bps);
    bool bridgedLockTimesFit(int lock_time_1, int lock_time_2) const;
    bool validOfferLimits(int min_reputation, int min_lock_time) const;
    // A spend-all lock tx a pays the request's rate, and the txs after it the swap's.
    static int64_t lockTxAFeeRate(const SwapRequestInfo &request, int64_t swap_fee_rate);
    bool marketAmount(int coin_from, int coin_to, int64_t amount_from, int64_t &market)
        REQUIRES(m_mtx_swap_state);
    void addOfferKind(nlohmann::json &j, const SwapInfo &swap_info) REQUIRES(m_mtx_db);
    int getSwapInfo(nlohmann::json &si, const std::vector<unsigned char> &swap_id,
                    bool all_events = false);
    int listSwaps(nlohmann::json &js);
    int listRequests(nlohmann::json &js);

    int getTxChainInfo(TxChainState &chain_state, int coin_type,
                       const std::vector<unsigned char> &tx_id);

    int setSwapState(SwapInfo &swap, int new_state, bool sync_db = true);
    int setSwapState(const std::vector<unsigned char> &swap_id, int new_state);
    int setSwapError(SwapInfo &swap, const char *str_prefix, std::string &str_error)
        REQUIRES(m_mtx_db);
    int reportSwapError(const SwapId &swap_id, const char *str_prefix, const std::string &str_error)
        REQUIRES(m_mtx_db);
    void waitingForHostSignature(const SwapId &swap_id, int64_t seconds_left,
                                 const std::string &reason) REQUIRES(m_mtx_db);
    int activateSwap(SwapInfo &swap) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int deactivateSwap(const std::vector<unsigned char> &swap_id)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int activateSwaps();

    // Whether the db holds a swap that is still in progress, answerable with
    // only setDataDir called - starting the core to find out is the thing it
    // exists to avoid.
    int hasActiveSwaps(bool &has_swaps) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);

    // Fills in the client's trust anchors from the ca_certs table, falling back
    // to the built in roots. Needs the schema, so not during the config pass.
    int applyTrustAnchors(const std::string &host, uint16_t port, TlsOptions &options)
        LOCKS_EXCLUDED(m_mtx_db);
    int loadServerAnchors(ElectrumClient &client) LOCKS_EXCLUDED(m_mtx_db);
    int loadNodeLogin(CoinInterface &c_i, NodeClient &node) LOCKS_EXCLUDED(m_mtx_db);
    // The node client's scan, kept so a start resumes it
    int restoreNodeScan(CoinInterface &c_i, NodeClient &node) LOCKS_EXCLUDED(m_mtx_db);
    int storeNodeScan(CoinInterface &c_i, NodeClient &node) LOCKS_EXCLUDED(m_mtx_db);
    void notePins(const std::string &host, uint16_t port,
                  std::vector<std::vector<unsigned char>> pins);
    int selectElectrumServers(CoinInterface &c_i) LOCKS_EXCLUDED(m_mtx_db);
    int persistElectrumServers(CoinInterface &c_i) LOCKS_EXCLUDED(m_mtx_db);
    void rotateElectrumServers(CoinInterface &c_i, int64_t now) LOCKS_EXCLUDED(m_mtx_db);
    int64_t m_electrum_down_rotate{120};
    int64_t m_electrum_cooldown{3600};
    // Stores a trust anchor. An empty host makes it general, a set one confines
    // it to that server.
    int addCaCert(const std::string &label, const std::string &host, uint16_t port,
                  const std::string &pem) LOCKS_EXCLUDED(m_mtx_db);
    int removeCaCert(int64_t id) LOCKS_EXCLUDED(m_mtx_db);
    int listCaCerts(nlohmann::json &jc) LOCKS_EXCLUDED(m_mtx_db);
    int listPinnedCerts(nlohmann::json &jc) LOCKS_EXCLUDED(m_mtx_db);
    int removePinnedCert(const std::string &host, uint16_t port) LOCKS_EXCLUDED(m_mtx_db);
    // Addresses the user sends swaps to or refunds to, per coin
    int savedAddresses(nlohmann::json &j, int coin_type) LOCKS_EXCLUDED(m_mtx_db);
    int rememberAddress(int coin_type, const std::string &address, const std::string *label)
        LOCKS_EXCLUDED(m_mtx_db);
    int forgetAddress(int coin_type, const std::string &address) LOCKS_EXCLUDED(m_mtx_db);
    // Set when the anchors change; the main loop reconnects the affected clients
    // on its next pass, which is a reconnect rather than a module restart.
    std::atomic<bool> m_reload_anchors{false};

    // Blocks after the swipe confirms before giving up on sending the keyshare,
    // so a swap can't sit in SENDING_MERCY forever.  Matches basicswap's
    // mercy_watch_timeout_blocks default.
    int m_mercy_watch_timeout_blocks{100};
    int m_max_msg_resends{5};

    // Trust on first use for an electrum server's certificate. False refuses the
    // connection, so an unreadable database must not answer true.
    bool verifyServerCert(const std::string &host, uint16_t port,
                          const std::vector<unsigned char> &fingerprint, bool chain_valid)
        LOCKS_EXCLUDED(m_mtx_db);
    int removeSwap(const SwapId &swap_id) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int abandonSwap(const SwapId &swap_id) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int removeRequest(const RequestId &request_id) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // 2: the request is not open: ended, or an offer accepted or chosen.
    int revokeSwapRequest(const RequestId &request_id) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int revokeOpenRequests(nlohmann::json &js) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // Regtest only: clears all swap and chain data, leaving the settings and
    // coin interfaces intact, so a new test can run against a new chain.
    int resetState(nlohmann::json &jr) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int checkWatched(int64_t now) REQUIRES(m_mtx_swap_state, m_mtx_db);
    bool watchedTxScript(std::vector<unsigned char> &script, const WatchedTxn &watched_tx)
        REQUIRES(m_mtx_db);
    // A restored db knows none of the deposit keys handed out before it, so each
    // native wallet's deposit chain is scanned once per db.
    static constexpr uint32_t DEPOSIT_SCAN_GAP_LIMIT{20};
    static constexpr int UPDATE_MIN_GAP_MS{100};
    // Blocks a view-key restore scan moves on between saves
    static constexpr int64_t DEPOSIT_SCAN_SAVE_BLOCKS{100};
    // 2026-11-18 00:00 UTC: no mainnet deposit or wallet output is older, whatever a birthday says
    static constexpr int64_t MAINNET_SCAN_FLOOR{1794960000};
    int64_t scanFromTime(int coin_type, int64_t from_time) const;
    int startDepositScans() REQUIRES(m_mtx_swap_state, m_mtx_db);
    int checkDepositScans(int64_t now) REQUIRES(m_mtx_swap_state, m_mtx_db);
    void checkViewKeyDepositScans(int64_t now) REQUIRES(m_mtx_swap_state, m_mtx_db);
    // Returns 2 when no scan is running for the coin.
    void depositScanInfo(nlohmann::json &j, const DepositScan &scan, bool view_key) const;
    int depositScanPending(std::map<int64_t, uint32_t> &pending, int coin_type) const
        REQUIRES(m_mtx_swap_state);
    // Watched id to the index whose first tx is being fetched; 2 when no scan is running.
    int depositScanFetching(std::map<int64_t, uint32_t> &fetching, int coin_type) const
        REQUIRES(m_mtx_swap_state);
    int depositScanUnspent(std::map<int64_t, uint32_t> &unspent, int coin_type) const
        REQUIRES(m_mtx_swap_state);
    // Returns 2 when a scan is already running for the coin.
    // A view-key chain needs a height or UTC date (3 without); 4 for a bad or future date.
    int clearFailedBlocks(int coin_type) LOCKS_EXCLUDED(m_mtx_db);
    int rescanDepositChain(int coin_type, int64_t from_height = -1,
                           const std::string &from_date = "")
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // 2 when none runs, 3 if not a view-key chain; stopped_at is -1 before its start is known
    int stopDepositScan(int64_t &stopped_at, int coin_type)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);

    static constexpr int64_t DEPOSIT_VALID_SECONDS{60 * 60};
    // A closed deposit is still watched this long past its expiry, and anything
    // paid into it meanwhile is swept to the refund address.
    static constexpr int64_t DEPOSIT_LATE_SECONDS{7 * 24 * 60 * 60};
    static constexpr int64_t DEPOSIT_RECHECK_SECONDS{60};
    static constexpr int64_t VIEW_KEY_SCAN_LOG_SECONDS{60};
    static constexpr int CONFIRM_INTERVAL_MULTIPLE{3};
    // Blocks below its scanned height a lock's scan resumes at, for a reorg replacing them
    static constexpr int64_t VIEW_KEY_SCAN_RESUME_MARGIN{10};
    // The lowest height a deposit's coin is mined at: the height the deposit was made at, or
    // recovered from, less a reorg replacing blocks
    static int depositLowestHeight(int created_height)
    {
        return (int)std::max<int64_t>(created_height - VIEW_KEY_SCAN_RESUME_MARGIN, 0);
    }
    int createDeposit(nlohmann::json &jr, const DepositOptions &options)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int listDeposits(nlohmann::json &jr) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);

    // Over the glue's limit of one per 10 s, which it counts from each request's arrival
    static constexpr int64_t OFFERS_ESTIMATE_INTERVAL{12};
    static constexpr int64_t OFFERS_ESTIMATE_TIMEOUT{30};
    static constexpr int64_t OFFERS_ESTIMATE_KEEP_SECONDS{10 * 60};
    int requestOffersEstimate(nlohmann::json &jr, const DepositOptions &options)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int getOffersEstimate(nlohmann::json &jr, const std::vector<unsigned char> &message_id)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int activateDeposits() LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int checkDepositWatches(int64_t now) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int checkAccountWallets(int64_t now) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int checkProviderSig(const char *message, const std::vector<unsigned char> &key,
                         const std::vector<unsigned char> &context,
                         const std::vector<unsigned char> &sig);
    int checkProviderOffer(OfferData &offer_data, const npb::PrivateOffer &offer);
    void addProviderJson(nlohmann::json &j, const std::vector<unsigned char> &key,
                         bool label_changed) REQUIRES(m_mtx_db);
    int seedKnownProviders() LOCKS_EXCLUDED(m_mtx_db);
    std::vector<KnownProvider> m_listed_providers;
    // Nexus's reconcileLeases for an account wallet's request holds
    int releaseFinishedRequestHolds(int coin_type) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int checkXmrWallets(int64_t now) REQUIRES(m_mtx_swap_state, m_mtx_db);
    // View-key coins with an account wallet, by gap limit; each wallet is made once the main
    // key is in
    std::map<int, uint32_t> m_xmr_wallet_gaps;
    std::map<int, std::shared_ptr<xmr::AccountWallet>> m_xmr_wallets GUARDED_BY(m_mtx_db);
    int checkDeposits(int64_t now) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // A paused pay-in requested again at the amount received; only a recovered one names coin_to.
    int requestDepositAgain(nlohmann::json &jr, const std::vector<unsigned char> &deposit_id,
                            int64_t min_amount_to, int coin_to = 0,
                            const std::string &address_to = "")
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int cancelDeposit(nlohmann::json &jr, const std::vector<unsigned char> &deposit_id)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // Pays what the pay-in still needs from the coin's own wallet, in one tx, once
    int payDepositFromWallet(nlohmann::json &jr, const std::vector<unsigned char> &deposit_id,
                             bool dry_run) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int depositWalletPaid(bool &paid, const std::vector<unsigned char> &deposit_id)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // Refused once the deposit has one.
    int setDepositRefundAddress(nlohmann::json &jr, const std::vector<unsigned char> &deposit_id,
                                const std::string &address)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // Sweeps the listed coins to the refund address on the server's heights, unproven.
    int rescueDeposit(nlohmann::json &jr, const std::vector<unsigned char> &deposit_id)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // The largest amount whose lock output, fee outputs and lock fee fit in total
    static int64_t spendAllAmount(int64_t total, int64_t lock_fee,
                                  const std::vector<SwapFeeOutput> &fee_outputs);
    // Returns 2 when the coin has no fee estimate yet.
    int depositLockFee(int64_t &fee, int coin_type, const std::vector<SwapFeeOutput> &fee_outputs,
                       size_t num_inputs, int64_t fee_rate,
                       const std::vector<unsigned char> *change_script = nullptr);
    // Returns 2 when the deposit is not watched.
    int depositWatchId(int64_t &watched_id, const std::vector<unsigned char> &deposit_id) const
        REQUIRES(m_mtx_swap_state);
    // Returns 2 when no view key watches the deposit.
    int depositViewKeyId(int64_t &view_key_id, const std::vector<unsigned char> &deposit_id) const
        REQUIRES(m_mtx_swap_state);
    int64_t depositUnconfirmed(const std::vector<unsigned char> &deposit_id) const
        REQUIRES(m_mtx_swap_state);
    std::vector<DepositUtxo> depositPayments(const std::vector<unsigned char> &deposit_id) const
        REQUIRES(m_mtx_swap_state);
    bool depositHasWatch(const std::vector<unsigned char> &deposit_id) const
        REQUIRES(m_mtx_swap_state);
    // The youngest output still short of spendable; false when none is waiting.
    bool depositConfirms(uint64_t &confirms, uint64_t &needed, const DepositInfo &deposit)
        REQUIRES(m_mtx_swap_state);
    // Returns 2 when the coin has no fee estimate yet.
    int depositAmountDue(int64_t &amount_due, int coin_type, int coin_to, int64_t amount)
        REQUIRES(m_mtx_db);
    // A spend-all request's amount_from: 2 when the deposit changed or has no fee estimate
    int depositRequestAmount(int64_t &amount, const DepositInfo &deposit, int64_t total,
                             size_t n_inputs, int64_t fee_rate) LOCKS_EXCLUDED(m_mtx_db);
    int checkActions(int64_t now) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int processEstimateFee(std::shared_ptr<ElectrumResponse> response);
    int processEstimateLowFee(std::shared_ptr<ElectrumResponse> response);
    int processRelayFee(std::shared_ptr<ElectrumResponse> response);
    void clearCoinRegistries() LOCKS_EXCLUDED(m_mtx_registry, m_mtx_view_key_chains);
    int addViewKeyChain(CoinInterface &c_i, const nlohmann::json &coin_data)
        LOCKS_EXCLUDED(m_mtx_view_key_chains);
    int withViewKeyChain(int coin_type, const std::function<int(ViewKeyChain &)> &f)
        LOCKS_EXCLUDED(m_mtx_view_key_chains);
    int64_t viewKeyChainHeight(int coin_type) LOCKS_EXCLUDED(m_mtx_view_key_info);
    void publishViewKeyInfo(int coin_type, const ViewKeyChain &chain)
        REQUIRES(m_mtx_view_key_chains) LOCKS_EXCLUDED(m_mtx_view_key_info);
    int64_t viewKeyId(const SwapId &swap_id) const REQUIRES(m_mtx_swap_state);
    int viewKeyLock(ViewKeyLock &lock, const SwapInfo &swap_info) REQUIRES(m_mtx_db);
    int watchViewKeyLock(const SwapInfo &swap_info) REQUIRES(m_mtx_swap_state, m_mtx_db);
    void forgetViewKeyLock(const SwapId &swap_id) REQUIRES(m_mtx_swap_state);
    void checkViewKeyLocks() REQUIRES(m_mtx_swap_state, m_mtx_db);
    int sendLockBSweepTx(Action &action, int tx_type) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int endSweptLockB(const SwapId &swap_id, int coin_type, int tx_type)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    // A follower's lock tx b, from the deposit that funds its request
    int lockBSweepKeys(secure_bytes &spend_key, std::vector<unsigned char> &dest,
                       bool &no_refund_address, const SwapInfo &swap_info)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int sendViewKeyLockB(Action &action, const SwapInfo &swap_info,
                         const std::vector<SwapFeeOutput> &fee_outputs, bool resend)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    // Its row from the daemons' check of its txid; tx_state is what was recorded, or 0.
    int recordSentLockB(int &tx_state, SwapTx &stx, const ViewKeyTxStatus &status,
                        int blocks_confirmed) REQUIRES(m_mtx_db);
    int loadSwapDeposit(DepositInfo &deposit, const SwapInfo &swap_info) REQUIRES(m_mtx_db);
    int queueViewKeyRefund(const SwapId &swap_id, const secure_bytes &kbsl) REQUIRES(m_mtx_db);
    int loadViewKeyChainCaches() LOCKS_EXCLUDED(m_mtx_db, m_mtx_view_key_chains);
    void saveViewKeyChainCaches() LOCKS_EXCLUDED(m_mtx_db, m_mtx_view_key_chains);
    // A "balance" message when an account wallet's amounts change; the first look only records them
    void notifyBalances() LOCKS_EXCLUDED(m_mtx_db);
    void notifyBalance(const CoinInterface &c_i, const WalletBalance &balance, bool synced);
    int sendSwapLockATx(Action &action);
    int getAcceptTimeoutIds(std::vector<std::vector<unsigned char>> &swap_ids, int64_t now)
        REQUIRES(m_mtx_db);
    int expireData(int64_t now) LOCKS_EXCLUDED(m_mtx_db);
    int expireSwapData(int64_t now) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int revokeDeadRequests(int64_t now) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int setSwapRequestState(const RequestId &request_id, int new_state);
    int checkActiveSwaps(int64_t now) REQUIRES(m_mtx_swap_state, m_mtx_db);

    int updateWatchedScript(WatchedScript &watched_script, const nlohmann::json &jdata)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int updateWatchedTx(const WatchedTxn &watched_tx, const nlohmann::json &jdata)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int confirmWatchedTx(const WatchedTxn &watched_tx, SwapTx &swap_tx, bool changed)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    // Resolves height to a block hash through the local header index, then
    // confirms.  Requests the header and returns 0 when the index doesn't reach
    // that height yet.  Returns ReturnTypes::REMOVE when the watch is finished.
    int confirmWatchedTxAtHeight(const WatchedTxn &watched_tx, SwapTx &swap_tx, int height,
                                 bool changed) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processListUnspent(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processDepositTx(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processDepositScanTx(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processDepositScanUnspent(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processDepositProof(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processDepositHistory(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processWalletStatus(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processWalletHistory(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processWalletTx(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processWalletProof(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processSendBroadcast(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processGetTransaction(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processBroadcastTx(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int broadcastTx(int coin_type, int64_t action_id, const std::vector<unsigned char> &tx_data)
        REQUIRES(m_mtx_swap_state);
    // False: no client can take a tx now, so it can't leave the device; it stays below PUBLISHING
    bool canBroadcast(int coin_type);
    int recordPublishing(SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int recordPublishing(const std::vector<unsigned char> &swap_id, int coin_type, int tx_type,
                         const std::vector<unsigned char> &tx_data)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int recordPublished(const std::vector<unsigned char> &txid)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    bool broadcastWaiting(int coin_type, int64_t action_id, int64_t now) REQUIRES(m_mtx_swap_state);
    int64_t m_broadcast_expiry{600};
    int processStakeProofs(std::shared_ptr<ElectrumResponse> response) REQUIRES(m_mtx_db);
    int processBlockHeaders(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processElectrumBlockHeader(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processGetHistory(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processRefundSwipeHistory(const WatchedScript &ws, const nlohmann::json &entries)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processMercyHistory(const WatchedScript &ws, const nlohmann::json &entries)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    bool acceptHistoryCandidate(const WatchedTxn &watched_tx,
                                const std::vector<unsigned char> &tx_data)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processChainTip(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processAnchorHeader(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    void proposeChainAnchor(CoinInterface &c_i, int height, const uint256 &chain_work,
                            std::shared_ptr<BlockHeader> header,
                            std::shared_ptr<BlockHeader> parent, int64_t now)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    void recheckChainAnchor(CoinInterface &c_i) REQUIRES(m_mtx_swap_state, m_mtx_db);
    void checkChainAnchors(int64_t now) REQUIRES(m_mtx_swap_state, m_mtx_db);
    bool checkingChainAnchor(int coin_type) REQUIRES(m_mtx_db)
    {
        return m_anchor_checks.count(coin_type) > 0;
    }
    int64_t m_anchor_check_timeout{60};
    int processCommitmentReply(std::shared_ptr<ElectrumResponse> response) REQUIRES(m_mtx_db);
    void checkChainCommitments(int64_t now) REQUIRES(m_mtx_db);
    bool checkingChainCommitment(int coin_type) REQUIRES(m_mtx_db)
    {
        return m_commitment_checks.count(coin_type) > 0;
    }
    int processTxMerklePath(std::shared_ptr<ElectrumResponse> response)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int processElectrumResponse(std::shared_ptr<ElectrumResponse> response)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);

    int swapLockATxConfirmed(const SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int swapLockBTxConfirmed(const SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int swapLockASpendTxSeen(const SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int swapLockASpendTxConfirmed(const SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int swapLockARefundTxConfirmed(const SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int lockBNeverBuilt(bool &never_built, const SwapId &swap_id) REQUIRES(m_mtx_db);
    int swapLockARefundSpendTxSeen(const SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int swapLockARefundSpendTxConfirmed(const SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int swapLockARefundSwipeTxConfirmed(const SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int swapMercyTxSeen(const SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int swapTxFirstSeen(int tx_type, const SwapTx &swap_tx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int swapMercyTxSent(const SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int recoverSwapLockBFromMercy(const SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int swapLockBSpendTxConfirmed(const SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int swapLockBRefundTxConfirmed(const SwapTx &stx) REQUIRES(m_mtx_swap_state, m_mtx_db);

    // Actions
    int sendSwapLockARelease(const SwapId &swap_id) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sendSwapLockASpendTx(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sendSwapLockARefundTx(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sendSwapLockARefundSpendTx(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sendSwapLockARefundSwipeTx(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sendSwapMercyTx(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sendSwipeSweepTx(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int resendSwapSign(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sendSwapEnded(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sendRefundHandover(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int canHandOverRefund(const SwapInfo &swap_info) REQUIRES(m_mtx_swap_state, m_mtx_db);
    bool lockBMissing(const SwapInfo &swap_info) REQUIRES(m_mtx_swap_state, m_mtx_db);
    void queueSwapEnded(const std::vector<unsigned char> &swap_id, int new_state);
    int resendAccept(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sendRequestRevoke(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sendSwapSign(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int applyLockSigs(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sendSwapLockBTx(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int signSwapLockBTx(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int loadLockBFunding(std::vector<SwapInput> &outputs_from, int64_t &spend_all_fee_rate,
                         const SwapInfo &swap_info) REQUIRES(m_mtx_db);
    // 0, 1 with str_error set, or BaseWallet::SIGN_LATER
    int buildLockBTx(SwapTx &swap_txb, std::string &str_error, const SwapInfo &swap_info,
                     const std::vector<SwapInput> &outputs_from,
                     const std::vector<SwapFeeOutput> &fee_outputs, int64_t spend_all_fee_rate)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    bool lockBPresignWanted(const SwapInfo &swap_info) REQUIRES(m_mtx_db);
    int signSwapLockBSpendTx(SwapTx &lock_b_spend_tx, SwapInfo swap_info, const SwapId &swap_id)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    bool lockBByViewKey(const SwapId &swap_id) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sendSwapLockBSpendTx(Action &action) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sendSwapLockBRefundTx(Action &actiond) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);

    int requestBlockHeader(int coin_type, const std::vector<unsigned char> &block_hash)
        REQUIRES(m_mtx_swap_state);
    static void expireHeaderRequests(std::map<std::vector<unsigned char>, int64_t> &requested,
                                     int64_t now);
    void requestHeaderRoots(int64_t now) REQUIRES(m_mtx_db);

    void update();
    void mainLoop();

    bool handshakeReady(int wait_ms);
    // The glue's answered version, never above this build's; this build's before a handshake
    int connectionProtocolVersion() const;
    std::atomic<int> m_glue_protocol_version{0};
    // payload, typed, as this app's smsg to the glue, signed with its send time
    int encryptToGlue(std::vector<unsigned char> &smsg_msg,
                      const std::vector<unsigned char> &payload, int64_t timestamp);
    // timestamp, when set, is the smsg's signed send time; otherwise now
    virtual int sendMessage(const npb::NonProtobuf &msg,
                            std::vector<unsigned char> *smsg_id = nullptr, int64_t timestamp = 0);
    int processMessage() REQUIRES(m_mtx_swap_state, m_mtx_db);
    int dispatchMessage(const std::vector<unsigned char> &msg_id,
                        const std::vector<unsigned char> &data)
        REQUIRES(m_mtx_swap_state, m_mtx_db);

    std::string getPubkey(const std::string &vk);
    using BSXContext::getPubkey;

    void setDataDir(std::string datadir) { m_settings.m_datadir = datadir; };
    void setDataChainType(int chain_type) { m_settings.m_chain_type = chain_type; };
    void setAppType(int app_type) { m_settings.m_app_type = app_type; };
    static const size_t SEED_LEN = 32;
    static const int64_t HANDSHAKE_RESEND_SECONDS = 10;
    // No user holds this, so it exists only to give the seed one storage format.
    // The low iteration count matches: stretching a known password buys nothing.
    static constexpr const char *SEED_PASSWORD = "mbsx-debug-wallet";
    static const uint32_t SEED_ITERATIONS = 1024;
    // Not stored with the db: changing it locks out every encrypted db
    static const uint32_t DB_KEY_ITERATIONS = 600000;
    static const size_t DB_KEY_LEN = 32;
    static const size_t DB_SALT_LEN = 16;
    // A password change on an encrypted db seals the key here before it rekeys the db
    static constexpr const char *PENDING_EXTKEY_KEY = "pending_main_extkey";
    static constexpr const char *PENDING_MNEMONIC_KEY = "pending_main_mnemonic";

    // Loads the stored main extkey, generating one from a fresh BIP39 mnemonic on
    // first use. Both hosts end at the same place: setMainExtkey.
    int loadOrCreateMainExtkey(const SecureString &password, uint32_t iterations = SEED_ITERATIONS)
        LOCKS_EXCLUDED(m_mtx_db);
    // What setRestoreBirthday and setRestoreRefundAddress gave, as a phrase restore records it
    int recordHostRestore() LOCKS_EXCLUDED(m_mtx_db);
    int recordSkippedRecovery() LOCKS_EXCLUDED(m_mtx_db);
    // What the stored extkey is sealed with. A host with somewhere safe to keep
    // one supplies it before initialise(); without it SEED_PASSWORD is used,
    // which is fixed and public, so initialise() refuses that fallback on
    // mainnet.
    int setMainKeyPassword(const std::string &password);
    // An encrypted db's raw cipher key followed by its salt
    static int deriveDbKey(secure_bytes &key, const unsigned char *salt,
                           const SecureString &password);
    // Before initialise(), on a db with no key yet; birthday is the UTC date it was made
    int setRestoreMnemonic(const SecureString &mnemonic, const std::string &birthday,
                           const SecureString &passphrase, bool store_passphrase);
    static int newMnemonic(SecureString &mnemonic, int language);
    // Before initialise(), on a db with no key yet; store_passphrase seals it with the phrase
    int setMnemonic(const SecureString &mnemonic, const SecureString &passphrase,
                    bool store_passphrase);
    // Before initialise(), with a host's setMainExtkey on a db new to the key: the UTC date the key
    // was made, so the deposit scans and swap recovery run as after setRestoreMnemonic
    int setRestoreBirthday(const std::string &birthday);
    // After setRestoreMnemonic or setRestoreBirthday (3 before them); checked at initialise, once
    // the coins exist
    int setRestoreRefundAddress(int coin_type, const std::string &address);
    // Before initialise(): every enabled coin's pay-in scan is recorded done and the swap
    // recovery answered, so a key the user chose not to recover scans and asks nothing. A coin
    // enabled later still gets its first scan.
    int setSkipRecovery();
    // 2 when no phrase is stored, 3 when the password does not open it
    int getMnemonic(SecureString &mnemonic, SecureString &passphrase, std::string &birthday,
                    const SecureString &password) LOCKS_EXCLUDED(m_mtx_db);
    // 2 when the host supplied the key, so none is stored; 3 when old_password does not open it
    int changeMainKeyPassword(const SecureString &old_password, const SecureString &password)
        LOCKS_EXCLUDED(m_mtx_db);
    // Whether password opens the stored main key, with changeMainKeyPassword's results
    int checkMainKeyPassword(const SecureString &password) LOCKS_EXCLUDED(m_mtx_db);
    // Kept in the database for a coin whose node takes no cookie file; an empty user forgets it
    int setNodeLogin(int coin_type, const std::string &user, const SecureString &password)
        LOCKS_EXCLUDED(m_mtx_db);
    // Hands the module its main extkey instead of letting it load one, for a host
    // that derives it. Must be called before initialise(), like setDataDir, and
    // what is passed is never written to disk.
    int setMainExtkey(const unsigned char *data /* ExtKey::SERIALISED_SIZE */);
    int getIdentityPubkey(std::vector<unsigned char> &out);
    // hash160 of it, by which the server knows the app
    int getIdentityPkh(std::vector<unsigned char> &out);

    int sealSwapKey(std::vector<unsigned char> &out, std::span<const unsigned char> key,
                    const std::vector<unsigned char> &swap_id, int key_type);
    int unsealSwapKey(secure_bytes &out, const std::vector<unsigned char> &sealed,
                      const std::vector<unsigned char> &swap_id, int key_type);

    int getRandomKey(std::vector<unsigned char> &out);
    // Allocates the next wallet key for coin_type. Pass key = nullptr when only
    // the pubkey is wanted, so a host wallet is not asked for a secret it does
    // not need to release. Fails when the coin has no wallet: every coin reaching
    // a swap came from the config, which always builds one.
    int getNewSwapKey(secure_bytes *key, std::vector<unsigned char> &pubkey, int coin_type,
                      int change) LOCKS_EXCLUDED(m_mtx_db);
    // Marks a swap-key path apart from the receive and change chains, which
    // share the level below the account. bsx uses 999999 for a six element tail.
    static constexpr uint32_t SWAP_KEY_PATH_MARKER{9999999};
    static std::vector<uint32_t> swapKeyPath(int64_t created_at, int day_key_count, int key_no);
    int getSwapPathKey(secure_bytes *key, std::vector<unsigned char> &pubkey, int coin_type,
                       const std::vector<uint32_t> &path) LOCKS_EXCLUDED(m_mtx_db);
    // A coin without a wallet: its account path off the main key, ground as bsx grinds ed25519.
    int getWalletlessSwapKey(secure_bytes &key, std::vector<unsigned char> &pubkey, int coin_type,
                             const std::vector<uint32_t> &path);
    // A view-key chain's deposit is a wallet of its own, from the deposit index
    int viewKeyDepositWallet(secure_bytes &spend_key, secure_bytes &view_key,
                             std::vector<unsigned char> &script, int coin_type, uint32_t index);
    // A view-key coin's own wallet n: the main key at 44h/{slip44}h/0h/{marker}h/{n}h, every step
    // hardened, so a wallet's keys reach neither the account nor its deposits
    static constexpr uint32_t VIEW_KEY_WALLET_PATH_MARKER{9999997};
    int viewKeyWalletKeys(secure_bytes &spend_key, secure_bytes &view_key,
                          std::vector<unsigned char> &script, int coin_type, uint32_t wallet_index);
    // Wallet 0's primary address and private keys, as the coin's other wallets restore them;
    // 2 when the key in use is not one stored under a password, 3 when the password does not
    // open it
    int getWalletKeys(nlohmann::json &jr, int coin_type, const SecureString &password)
        LOCKS_EXCLUDED(m_mtx_db);
    int viewKeyDepositKey(std::vector<unsigned char> &key_id,
                          std::vector<unsigned char> &spend_pubkey,
                          std::vector<unsigned char> &script, int coin_type, uint32_t index);
    int newViewKeyDeposit(DepositInfo &deposit) REQUIRES(m_mtx_db);
    int viewKeyDepositKeys(secure_bytes &spend_key, secure_bytes &view_key,
                           const DepositInfo &deposit) REQUIRES(m_mtx_db);
    // A view-key deposit's spend-all request, with its lock B fee kept back
    int viewKeyDepositRequest(SwapOptions &options, int64_t &total, const DepositInfo &deposit,
                              const std::vector<DepositUtxo> &confirmed)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // Fills address_from and the reserve proof of a request from a view-key deposit, or leaves
    // them empty when the coin's reserve_proof setting is off.
    int proveViewKeyRequest(npb::SwapRequest &sr, const SwapOptions &options,
                            std::string &str_error)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db, m_mtx_view_key_chains);
    bool viewKeyReserveProof(int coin_type) LOCKS_EXCLUDED(m_mtx_view_key_chains);
    // The leader's chain B key, for the lock A refund spend and lock B's spend.
    int getKbsf(secure_bytes &kbsf, const SwapInfo &swap_info) REQUIRES(m_mtx_db);
    int getKbsl(secure_bytes &kbsl, const SwapInfo &swap_info)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // Advances the daily key counter, resetting it on the first allocation of
    // each utc day. Strictly greater, so a clock moving backwards never resets.
    // now is the swap's own timestamp, so the day counted is the day in its path.
    int allocateDayKeyCount(int &count, int64_t now) REQUIRES(m_mtx_db);
    int storeKey(const std::vector<unsigned char> &key_data); // For debugging

    virtual void notifyMessage(const char *type, const std::string &message) {};
    virtual void notifySettingsChanged() {};
    // Called for a change of the connection or of its problem, so connected can repeat.
    // m_mtx_db can be held: bridgeProblem is safe to call here, getInfo isn't.
    virtual void notifyBridgeState(bool connected) {};
    virtual void notifyStartup(const char *step) {};
    virtual int getNewKey(std::vector<unsigned char> &key) { return 1; };
    BSXSettings m_settings;

    // Never null: a websocket until initialise picks from m_settings
    std::unique_ptr<BridgeLink> m_bridge;
    bool m_bridge_enabled{true};
    std::atomic<bool> m_running{false};
    std::atomic<bool> m_starting{false};
    std::atomic<bool> m_startup_bridge{false};
    // Set while resetState is joining the main loop from the js thread.
    // getSigningKeySL must not round-trip to js then: the callback could never run.
    std::atomic<bool> m_stopping{false};

  protected:
    // By broadcast id, until its round expires; the row is written once a server accepts it
    std::map<int64_t, WalletSend> m_pending_sends GUARDED_BY(m_mtx_swap_state);
    int updateDepositFrom(const DepositInfo &copy, const std::function<void(DepositInfo &)> &change)
        REQUIRES(m_mtx_db);
    // Protected so a host subclass can reach its own wallets: HybridNitroBSX hands
    // each host wallet the js callback once initialise has built them.
    std::vector<std::shared_ptr<BaseWallet>> m_wallets GUARDED_BY(m_mtx_registry);

    virtual int getSigningKeySL(secure_bytes &key, int coin_type,
                                const std::vector<unsigned char> &key_id)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    // REQUIRES rather than LOCKS_EXCLUDED, and unlike the annotations on BaseWallet
    // this one is enforced on callers: here both sides of the match spell the mutex
    // this->m_mtx_db, which is what clang compares.  The body is exempt for the
    // same reason it is enforced elsewhere - it calls getKeyLocked, whose
    // requirement reads w->m_db->m_mtx_db, and addWallet always passes *this as
    // the db, so the two name one mutex that the analysis cannot equate.
    virtual int getSigningKey(secure_bytes &key, int coin_type,
                              const std::vector<unsigned char> &key_id)
        REQUIRES(m_mtx_db) NO_THREAD_SAFETY_ANALYSIS;
    // Exempt for the same reason
    int getSwapPathKeyLocked(std::vector<unsigned char> &pubkey, std::vector<unsigned char> &key_id,
                             int coin_type, const std::vector<uint32_t> &path)
        REQUIRES(m_mtx_db) NO_THREAD_SAFETY_ANALYSIS;
    // Exempt for the same reason
    int recordDepositKeyLocked(int coin_type, uint32_t index)
        REQUIRES(m_mtx_db) NO_THREAD_SAFETY_ANALYSIS;
    int loadKeySL(std::vector<unsigned char> &key, const std::vector<unsigned char> &key_hash);
    int addWatchedTransaction(WatchedTxn &wtx) REQUIRES(m_mtx_swap_state);
    const WatchedTxn *findWatchedTx(const std::vector<unsigned char> &txid) const
        REQUIRES(m_mtx_swap_state);
    int addWatchedScript(WatchedScript &ws) REQUIRES(m_mtx_swap_state);
    // Per swap; the oldest is dropped first, which costs only a second fetch of it
    static constexpr size_t m_max_rejected_spenders{1024};
    void rejectSpender(const std::vector<unsigned char> &swap_id,
                       const std::vector<unsigned char> &txid) REQUIRES(m_mtx_swap_state);
    bool isRejectedSpender(const std::vector<unsigned char> &swap_id,
                           const std::vector<unsigned char> &txid) const REQUIRES(m_mtx_swap_state);
    int lockARefundRemaining(int64_t &remaining, const SwapInfo &swap_info) REQUIRES(m_mtx_db);
    int timeLockSeconds(int &seconds, const CoinInterface &c_i, int lock_time);
    // The earliest the chain's median time lets a lock mined at locked_height be spent
    int timeLockEnd(int64_t &lock_end, const CoinInterface &c_i, int lock_time, int locked_height);
    // Lock tx a's sender can start its refund no sooner than the first time, and its receiver can
    // take the coins no sooner than the second. Both are in the chain's median time, which runs
    // about six blocks behind the clock. Absent once lock tx a is spent or its refund is.
    // Before both, by the clock, this side stops releasing lock tx a: only if it sent it, hasn't
    // released it and hasn't stopped already
    void addRefundTimes(nlohmann::json &j, const SwapInfo &swap_info,
                        const std::vector<SwapTx> &swap_txs) REQUIRES(m_mtx_db);
    int countReleasesSent(int64_t &sent, const SwapId &swap_id) REQUIRES(m_mtx_db);
    bool lockARefundStarted(const SwapId &swap_id) REQUIRES(m_mtx_db);
    int lockARefundClose(bool &close, const SwapInfo &swap_info, int margin) REQUIRES(m_mtx_db);
    // Least time left on lock tx a's refund timelock to send lock tx b with; the release and
    // spend margins are checked again once it confirms
    int lockBMinMargin(const CoinInterface &ci_b) const;
    bool fundsAtRisk(const SwapId &swap_id, const SwapInfo &swap_info) REQUIRES(m_mtx_db);
    int sendDepositRequest(const DepositInfo &deposit, SwapOptions &options, int64_t total)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);

  private:
    int initialiseModule(bool start_thread);
    int resealMainKey(const secure_bytes &serialised, const SecureString &old_password,
                      const SecureString &password, uint32_t iterations) LOCKS_EXCLUDED(m_mtx_db);
    int prepareDbKey();
    int openStoredMainKey(secure_bytes &serialised, const SecureString &password)
        LOCKS_EXCLUDED(m_mtx_db);
    int promotePendingMainKey(secure_bytes &serialised, const SecureString &password)
        LOCKS_EXCLUDED(m_mtx_db);
    int dropPendingMainKey() LOCKS_EXCLUDED(m_mtx_db);
    int changeEncryptedDbPassword(const secure_bytes &serialised, const SecureString &old_password,
                                  const SecureString &password) LOCKS_EXCLUDED(m_mtx_db);
    void endBridgeStartup();
    int addDepositWatch(const DepositInfo &deposit) REQUIRES(m_mtx_swap_state, m_mtx_db);
    bool depositWatched(const DepositInfo &deposit, int64_t now) const;
    DepositWatch *findDepositWatch(int64_t watched_id) REQUIRES(m_mtx_swap_state);
    void dropDepositWatch(int64_t watched_id) REQUIRES(m_mtx_swap_state);
    int processDepositUnspent(bool &remove, DepositWatch &watch, const nlohmann::json &unspent)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int settleDeposit(bool &remove, DepositWatch &watch) REQUIRES(m_mtx_swap_state, m_mtx_db);
    // False while a tx or proof for the listed utxos is still to come
    bool checkDepositUtxos(std::vector<DepositUtxo> &utxos, DepositWatch &watch, CoinInterface &c_i,
                           const DepositInfo &deposit) REQUIRES(m_mtx_swap_state, m_mtx_db);
    bool checkDepositProof(int &proven, DepositWatch &watch, CoinInterface &c_i,
                           const std::vector<unsigned char> &txid, int height)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int depositSwapInputs(std::vector<SwapInput> &inputs, const DepositInfo &deposit,
                          const std::vector<DepositUtxo> &utxos);
    int requestFromDeposit(const DepositInfo &deposit, const std::vector<DepositUtxo> &utxos)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sweepDeposit(const DepositInfo &deposit, const std::vector<DepositUtxo> &utxos)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int signDepositSweep(DepositInfo &updated, int64_t &swept, const DepositInfo &deposit,
                         const std::vector<DepositUtxo> &utxos, int64_t replaced_fee);
    int resignSweep(const DepositInfo &deposit, int64_t now)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    void viewKeyDepositUtxos(std::vector<DepositUtxo> &utxos, const DepositWatch &watch,
                             const DepositInfo &deposit);
    void settleViewKeySweep(DepositInfo &deposit, DepositWatch &watch, int64_t now);
    int viewKeyLockFee(uint64_t &fee, int coin_type, size_t n_inputs, size_t n_fee_outputs)
        LOCKS_EXCLUDED(m_mtx_view_key_chains);
    // The least a swap may lock of coin_type: 2 when the coin has no fee estimate yet.
    int swapAmountFloor(int64_t &floor, int coin_type) LOCKS_EXCLUDED(m_mtx_view_key_info);
    void bridgeClosed(const std::string &reason) LOCKS_EXCLUDED(m_mtx_bridge_problem);
    void setBridgeProblem(const char *reason) LOCKS_EXCLUDED(m_mtx_bridge_problem);
    int checkViewKeyFloor(std::string &str_error, int coin_type, int64_t amount, const char *name)
        LOCKS_EXCLUDED(m_mtx_view_key_chains);
    int requestFromViewKeyDeposit(const DepositInfo &deposit,
                                  const std::vector<DepositUtxo> &confirmed)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int sweepViewKeyDeposit(const DepositInfo &deposit, const std::vector<DepositUtxo> &utxos)
        LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    void forgetViewKeyWatches() REQUIRES(m_mtx_swap_state);
    void checkViewKeyDepositScan(bool &done, DepositScan &scan, int64_t now)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    void stepViewKeyDepositScan(bool &done, DepositScan &scan, int64_t now)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    void forgetDepositScan(const DepositScan &scan) REQUIRES(m_mtx_swap_state);
    void checkViewKeyRecoveries(DepositScan &scan) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int watchViewKeyDepositIndex(DepositScan &scan, uint32_t index, uint64_t start,
                                 const std::string &outputs, uint64_t recorded_start,
                                 bool caught_up) REQUIRES(m_mtx_swap_state, m_mtx_db);
    void saveViewKeyDepositScan(DepositScan &scan, int64_t scanned)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int loadViewKeyDepositScan(DepositScan &scan) REQUIRES(m_mtx_db);
    void saveUtxoDepositScan(DepositScan &scan) REQUIRES(m_mtx_swap_state, m_mtx_db);
    int loadUtxoDepositScan(DepositScan &scan) REQUIRES(m_mtx_db);
    int recordViewKeyDepositKey(int coin_type, uint32_t index) REQUIRES(m_mtx_db);
    // A used index with funds and no row comes back RECOVERED; the db must be open.
    int recoverDeposit(int coin_type, uint32_t index, int created_height,
                       const std::vector<unsigned char> &spent_outpoints)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int recordSpentDeposit(int coin_type, uint32_t index, const std::vector<unsigned char> &spent)
        REQUIRES(m_mtx_db);
    int spentDepositIndex(bool &found, uint32_t &index, std::vector<unsigned char> &spent,
                          int coin_type, const std::string &address) REQUIRES(m_mtx_db);
    int checkDepositRequest(DepositInfo &deposit, const std::vector<DepositUtxo> *utxos,
                            bool expired) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);
    int depositSwapProgress(bool &lock_mined, bool &swap_ended, SwapTx &lock_tx,
                            const RequestId &request_id) REQUIRES(m_mtx_db);
    int setDepositState(DepositInfo &deposit, int state) LOCKS_EXCLUDED(m_mtx_db);
    int broadcastSweep(const DepositInfo &deposit) REQUIRES(m_mtx_swap_state);
    int depositJson(nlohmann::json &jd, const DepositInfo &deposit, int64_t unconfirmed,
                    const std::vector<DepositUtxo> &payments, bool watched, bool request_active);
    int processDepositScanHistory(DepositScan &scan, int64_t watched_id,
                                  const nlohmann::json &history)
        REQUIRES(m_mtx_swap_state, m_mtx_db);
    int64_t getActionInterval(int action_type);
    bool relativeLockExpired(std::shared_ptr<CoinInterface> c_i, int lock_type, int lock_time,
                             const SwapTx &locked_tx);
    void scheduleResubmit(Action &action) REQUIRES(m_mtx_db);
    bool updateChainState(SwapTx &swap_tx, bool on_best_chain) REQUIRES(m_mtx_db);
    bool haveWatchedTx(const std::vector<unsigned char> &txid) const REQUIRES(m_mtx_swap_state);
    int removeWatchedTransaction(int64_t watched_id) REQUIRES(m_mtx_swap_state);
    int removeWatchedScript(const std::vector<unsigned char> &swap_id, int tx_type)
        REQUIRES(m_mtx_swap_state);
    void releaseWatchedScriptPin(int64_t watched_id) REQUIRES(m_mtx_swap_state);
    Action initAction(int linked_type, const std::vector<unsigned char> &linked_id,
                      int action_type) const;
    Action initSwapAction(const std::vector<unsigned char> &swap_id, int action_type) const;
    ChainClient *getElectrumClient(int coin_type);
    // The coin's active servers in turn, so no one server decides what a watch sees
    ChainClient *watchClient(int coin_type, size_t &turn);
    ChainClient *watchClientFor(int coin_type, int64_t watched_id,
                                ElectrumMessageTypes message_type) REQUIRES(m_mtx_swap_state);
    int signTxDebug(std::vector<unsigned char> &tx_data, int coin_type, const SwapInfo &swap_info,
                    std::string &str_error) LOCKS_EXCLUDED(m_mtx_swap_state, m_mtx_db);

    std::mutex m_mtx_cv;
    // Set under m_mtx_cv by a monerod or Electrum reply, so the main loop's next update needn't
    // wait out the second; under the lock, a wakeup between the wait's check and its sleep isn't lost
    std::atomic<bool> m_data_woken{false};
    std::condition_variable m_cv;

    BSX_MUTEX m_mtx_swap_state;
    // Serialises acceptOffer and signSwapSetup: each reads its guard at the top and
    // writes at the bottom, with the host deriving or signing in between.
    BSX_MUTEX m_mtx_accept;
    mutable BSX_MUTEX m_mtx_registry;
    mutable BSX_MUTEX m_mtx_view_key_chains;
    std::map<int, std::shared_ptr<ViewKeyChain>>
        m_view_key_chains GUARDED_BY(m_mtx_view_key_chains);
    std::map<int, bool> m_view_key_reserve_proofs GUARDED_BY(m_mtx_view_key_chains);
    std::map<int, int> m_view_key_anchor_states GUARDED_BY(m_mtx_view_key_chains);
    std::map<int, int> m_view_key_anchor_logged GUARDED_BY(m_mtx_view_key_chains);
    // Each chain's info and 1-in 2-out sweep fee as update() last left them, read by getInfo,
    // swapAmountFloor and viewKeyChainHeight: a scan holds m_mtx_view_key_chains for a whole pass
    mutable BSX_MUTEX m_mtx_view_key_info;
    std::map<int, nlohmann::json> m_view_key_info GUARDED_BY(m_mtx_view_key_info);
    std::map<int, uint64_t> m_view_key_sweep_fees GUARDED_BY(m_mtx_view_key_info);
    mutable BSX_MUTEX m_mtx_bridge_problem;
    BridgeProblem m_bridge_problem GUARDED_BY(m_mtx_bridge_problem);
    std::map<int, std::array<int64_t, 3>> m_notified_balances;
    struct ViewKeySwap {
        SwapId m_swap_id;
        int m_coin_type{0};
        bool m_invalid_logged{false};
        bool m_disputed_logged{false};
        int m_logged_state{-1};
        uint64_t m_logged_depth{0};
        int64_t m_logged_at{0};
        int64_t m_saved_resume{-1};
        std::string m_sweep_error;
        int64_t m_sent_at{0};
        // Quick tries since the module last took a step for the lock or its sweep
        int m_quick_tries{0};
        bool m_checking_spent{false};
        // The chain height lock tx b was first found spent at; a check a confirmation depth on ends it
        int64_t m_spent_at{-1};
        // The chain height the newest sweep was first found missing with lock tx b unspent
        int64_t m_unspent_at{-1};
        // A follower's lock tx b is built and sent under its own id, apart from the lock's sweep
        int64_t m_lock_build_id{0};
    };
    std::map<int64_t, ViewKeySwap> m_view_key_swaps GUARDED_BY(m_mtx_swap_state);
    int64_t m_next_view_key_id GUARDED_BY(m_mtx_swap_state){1};
    // Until the next try of an action waiting on the module's own scan, build or send
    int64_t viewKeyStepInterval(ViewKeySwap &swap, int action_type) REQUIRES(m_mtx_swap_state);
    LockedSecret<std::array<unsigned char, 32>> m_key;
    // Empty until the main key is set
    std::span<const unsigned char> identityKey() const
    {
        return m_key ? std::span<const unsigned char>(*m_key) : std::span<const unsigned char>();
    }
    int m_identity{0};
    int m_identity_key_num{0};
    // Seals the key material HD cannot cover. Derived from the main seed, so it
    // needs no storage of its own and returns on every start.
    LockedSecret<std::array<unsigned char, sealed_key::WRAP_KEY_LEN>> m_wrap_key;
    LockedSecret<ExtKey> m_main_key;
    bool m_have_main_key{false};
    SecureString m_main_key_password;
    SecureString m_restore_mnemonic;
    std::string m_restore_birthday;
    std::map<int, std::string> m_restore_refund_addresses;
    bool m_skip_recovery{false};
    SecureString m_new_mnemonic;
    SecureString m_mnemonic_passphrase;
    bool m_store_passphrase{false};
    std::vector<CoopThread> m_threads;

    std::vector<std::unique_ptr<WatchedScript>> m_watched_scripts GUARDED_BY(m_mtx_swap_state);
    // Each active swap's creation, given to its watches
    std::map<std::vector<unsigned char>, int64_t> m_swap_since GUARDED_BY(m_mtx_swap_state);
    std::vector<std::unique_ptr<WatchedTxn>> m_watched_txns GUARDED_BY(m_mtx_swap_state);
    std::vector<DepositScan> m_deposit_scans GUARDED_BY(m_mtx_swap_state);
    std::map<int, int64_t> m_deposit_scans_stopped GUARDED_BY(m_mtx_swap_state);
    std::vector<DepositWatch> m_deposit_watches GUARDED_BY(m_mtx_swap_state);
    int64_t m_deposit_broadcasts GUARDED_BY(m_mtx_swap_state){0};
    bool m_deposit_scans_started GUARDED_BY(m_mtx_swap_state){false};
    // txid -> consecutive merkle proof mismatches, bounding how many times a
    // proof is re-requested for a height that keeps failing.  Deliberately not
    // persisted: a restart, a new server or a new height all deserve a fresh
    // attempt.  Reaching the limit never ends the swap - see confirmWatchedTx.
    std::map<std::vector<unsigned char>, int> m_merkle_mismatches GUARDED_BY(m_mtx_swap_state);
    struct RejectedSpenders {
        std::set<std::vector<unsigned char>> m_txids;
        std::deque<std::vector<unsigned char>> m_order;
    };
    std::map<std::vector<unsigned char>, RejectedSpenders>
        m_rejected_spenders GUARDED_BY(m_mtx_swap_state);
    static constexpr int m_max_merkle_mismatches{3};
    static constexpr int64_t m_header_request_timeout_seconds{120};
    std::vector<std::shared_ptr<CoinInterface>> m_coin_interfaces GUARDED_BY(m_mtx_registry);
    // Replaced wholesale by each message, never merged: the server omits a coin
    // it has no price for, and a price kept past that would go stale invisibly.
    std::map<int, int64_t> m_coin_prices GUARDED_BY(m_mtx_swap_state);
    std::string m_prices_currency GUARDED_BY(m_mtx_swap_state);
    int64_t m_prices_updated_at GUARDED_BY(m_mtx_swap_state){0};
    std::map<std::vector<unsigned char>, int64_t> m_headers_requested GUARDED_BY(m_mtx_swap_state);
    std::map<int, int64_t> m_header_roots_requested GUARDED_BY(m_mtx_db);
    struct OffersEstimateState {
        int64_t m_sent_at{0};
        bool m_answered{false};
        npb::OffersEstimate m_answer;
    };
    std::map<std::vector<unsigned char>, OffersEstimateState>
        m_offers_estimates GUARDED_BY(m_mtx_db);
    std::vector<unsigned char> m_last_offers_estimate_id GUARDED_BY(m_mtx_db);
    std::vector<unsigned char> m_last_offers_estimate_request GUARDED_BY(m_mtx_db);

    struct AnchorCheck {
        int m_height{0};
        uint256 m_hash;
        uint256 m_chain_work;
        std::shared_ptr<BlockHeader> m_header;
        std::shared_ptr<BlockHeader> m_parent;
        bool m_reloaded{false};
        std::map<int, int64_t> m_asked;
        std::set<int> m_confirmed;
        std::set<int> m_dissented;
        std::set<int> m_ignored;
    };
    std::map<int, AnchorCheck> m_anchor_checks GUARDED_BY(m_mtx_db);
    struct AnchorDispute {
        std::string m_url;
        int m_height{0};
        bool m_reloaded{false};
    };
    std::map<int, AnchorDispute> m_anchor_disputes GUARDED_BY(m_mtx_db);
    std::set<std::pair<SwapId, std::string>> m_reported_swap_errors GUARDED_BY(m_mtx_db);
    // Live servers when a stored anchor was disputed; it is checked again once they change
    std::map<int, std::set<int>> m_disputed_anchor_servers GUARDED_BY(m_mtx_db);
    std::set<int> liveServerIds(CoinInterface &c_i, int64_t now);
    struct CommitmentCheck {
        int m_height{0};
        std::map<int, int64_t> m_asked;
        std::set<int> m_confirmed;
        std::set<int> m_unable;
        std::set<int> m_contradicted;
    };
    std::map<int, CommitmentCheck> m_commitment_checks GUARDED_BY(m_mtx_db);
    void reportServerDispute(CoinInterface &c_i, const std::string &url, int height, bool reloaded,
                             const char *what) REQUIRES(m_mtx_db);
    void startCommitmentCheck(CoinInterface &c_i, int height, int64_t now) REQUIRES(m_mtx_db);
    void askCommitmentServers(CoinInterface &c_i, CommitmentCheck &check, int64_t now)
        REQUIRES(m_mtx_db);
    void settleChainCommitment(CoinInterface &c_i, int64_t now) REQUIRES(m_mtx_db);
    struct BroadcastRound {
        int64_t m_started{0};
        std::set<int> m_asked;
        std::set<int> m_refused;
        bool m_settled{false};
    };
    std::map<int64_t, BroadcastRound> m_broadcasts GUARDED_BY(m_mtx_swap_state);
    std::string serverUrl(CoinInterface &c_i, int client_id);
    bool broadcastPending(CoinInterface &c_i, const BroadcastRound &round, int64_t now);
    bool lastBroadcastRefusal(CoinInterface &c_i, int64_t action_id, int client_id, int64_t now)
        REQUIRES(m_mtx_swap_state);
    void askAnchorServers(CoinInterface &c_i, AnchorCheck &check, int64_t now) REQUIRES(m_mtx_db);
    void settleChainAnchor(CoinInterface &c_i, int64_t now) REQUIRES(m_mtx_swap_state, m_mtx_db);
    void refuseChainAnchor(CoinInterface &c_i, const AnchorCheck &check) REQUIRES(m_mtx_db);
    void updateBridge(int64_t now);
    void sendKeepAlive(int64_t now);
    int configureNostrBridge(nostr::NostrTransport &link, const CertVerifier &cert_verifier);
    // The app's Nostr key, random and never stored, so nothing links it to the wallet or another run
    int nostrKey(secure_bytes &key);
    secure_bytes m_nostr_key;
#if defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)
    std::atomic<uint64_t> m_update_fiber{0};
#else
    std::atomic<std::thread::id> m_update_thread;
#endif

    int64_t m_watched_count{0}; // Used as an id for watched elements

    int m_last_checked_watched{0};
    int64_t m_last_polled{0};
    int64_t m_last_keepalive{0};
    int64_t m_last_expired{0};
    int m_expire_check_seconds{300};
    int m_electrum_client_count{0};
};

} // namespace bsx
