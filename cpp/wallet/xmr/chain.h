/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "height_search.h"
#include "view_key_chain.h"
#include "wallet/xmr/builder.h"
#include "wallet/xmr/daemon.h"
#include "wallet/xmr/fee.h"
#include "wallet/xmr/pool.h"
#include "wallet/xmr/reserve_proof.h"
#include "wallet/xmr/scanner.h"

#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <vector>

namespace bsx {
namespace xmr {

// Not thread-safe: the module's main loop drives it.
class Chain : public ViewKeyChain {
  public:
    static constexpr size_t MAX_LOCK_SWEEP_INPUTS = 16;
    // wallet2's get_outs chunk
    static constexpr size_t OUTS_CHUNK = 1000;
    static constexpr size_t BLOCK_TIMES_IN_FLIGHT = 8;

    Chain(const Interface &ci, std::vector<std::shared_ptr<DaemonClient>> daemons);
    const std::vector<std::shared_ptr<DaemonClient>> &daemons() const { return m_daemons; }
    int start() override;
    void stop() override;
    void update(int64_t now) override;
    bool responsesQueued() const override { return !m_queued_responses.empty(); }
    int64_t chainHeight() const override;
    int64_t scannedHeight() const override;
    int64_t scannedHeight(int64_t id) const;
    void getInfo(nlohmann::json &j) const override;
    void setAnchor(uint64_t height, const std::array<unsigned char, 32> &hash,
                   int64_t now) override;
    int anchorState() const override;
    uint64_t anchorHeight() const override;

    void watchLock(int64_t id, const ViewKeyLock &lock) override;
    void forget(int64_t id) override;
    ViewKeyLockStatus lockStatus(int64_t id) const override;
    std::vector<ViewKeyOutput> outputs(int64_t id) const override;
    void watchWallet(int64_t id, const ViewKeyWallet &wallet) override;
    // What txs in a daemon's pool pay a watched lock or wallet, less those its scan has found in a
    // block. Asking has the pool read from then on
    std::vector<ViewKeyOutput> poolPayments(int64_t id);
    uint64_t poolReads() const { return m_pool.reads(); }
    void refreshPool() { m_pool.refresh(); }
    std::vector<ViewKeySeenSpend> spends(int64_t id) const override;
    std::string savedOutputs(int64_t id, uint64_t below_height) const override;
    int restoreOutputs(int64_t id, const std::string &saved, uint64_t from_height) override;
    void releaseHold() override { m_scanner.releaseHold(); }
    void startCatchUp(uint64_t from_height, uint64_t to_height,
                      const std::map<int64_t, uint64_t> &below) override;
    int catchUpState() const override;
    void finishCatchUp() override;
    int startLockSweep(int64_t id, const secure_bytes &spend_key,
                       const std::vector<unsigned char> &dest, uint32_t priority = 0) override;
    int startSpend(int64_t id, const ViewKeySpend &spend) override;
    ViewKeySweep sweep(int64_t id) const override;
    void dropSweep(int64_t id) override;
    uint64_t spendableDepth() const override;
    uint64_t trustedCount() const override;
    int estimateFee(uint64_t &fee, size_t n_inputs, size_t n_outputs,
                    uint32_t priority = 0) const override;
    int feePerKb(uint64_t &rate) const override;
    int fractionalThreshold(uint64_t &threshold, uint32_t priority) const override;
    int reserveProof(std::string &proof, int64_t id,
                     const std::vector<std::pair<std::vector<unsigned char>, uint32_t>> &outputs,
                     const secure_bytes &spend_key, const secure_bytes &view_key,
                     const std::string &message) const override;
    void sendTx(int64_t id, const std::vector<unsigned char> &txid,
                const std::vector<unsigned char> &tx_data) override;
    void trackTx(int64_t id, const std::vector<unsigned char> &txid) override;
    ViewKeyTxStatus txStatus(int64_t id) const override;
    void startHeightSearch(int64_t id, uint64_t timestamp) override;
    ViewKeyHeightSearch heightSearch(int64_t id) const override;
    void startSpentCheck(int64_t id, const secure_bytes &spend_key) override;
    ViewKeySpentCheck spentCheck(int64_t id) const override;
    void loadCache(const std::vector<unsigned char> &data) override;
    bool takeCache(std::vector<unsigned char> &data) override;

    enum class ProofCheckStates { CHECKING, DONE, FAILED };
    struct ProofCheckStatus {
        ProofCheckStates m_state{ProofCheckStates::FAILED};
        ReserveProofResult m_result;
        std::string m_error;
    };
    // wallet2's check_reserve_proof against the address's public keys, the txs and key images
    // read from as many daemons as must agree; a tx still in the pool fails it, as in wallet2
    void startProofCheck(int64_t id, const ReserveProof &proof,
                         const std::array<unsigned char, 32> &spend_pubkey,
                         const std::array<unsigned char, 32> &view_pubkey,
                         const std::string &message);
    ProofCheckStatus proofCheck(int64_t id) const;
    void dropProofCheck(int64_t id);

    enum class TxMatchStates { CHECKING, DONE, FAILED };
    struct TxMatchKey {
        std::vector<unsigned char> m_key;
        secure_bytes m_view_key;
        std::array<unsigned char, 32> m_spend_pubkey{};
    };
    struct TxMatchOutput {
        std::vector<unsigned char> m_key;
        size_t m_index{0};
        uint64_t m_amount{0};
    };
    struct TxMatchStatus {
        TxMatchStates m_state{TxMatchStates::FAILED};
        std::vector<TxMatchOutput> m_outputs;
        std::string m_error;
    };
    // The outputs of a confirmed tx each key decodes, the tx read from as many daemons as must agree
    void startTxMatch(int64_t id, const std::array<unsigned char, 32> &txid,
                      std::vector<TxMatchKey> keys);
    TxMatchStatus txMatch(int64_t id) const;
    void dropTxMatch(int64_t id);

    Scanner &scanner() { return m_scanner; }
    // The tip and the daemons' info are read on the next update, not at their intervals
    void refreshTip();
    // wallet2's default tier and its rate, from the last finished refresh.
    int feeRate(uint32_t &tier, uint64_t &base_fee, uint64_t &quantization_mask,
                uint32_t priority = 0) const;

    int64_t m_info_refresh_seconds{60};
    int64_t m_info_retry_seconds{10};
    int64_t m_tx_refresh_seconds{30};
    // An update stops handling daemon answers after this long and leaves the rest for the next:
    // a spend build or a block batch takes seconds under load, under the caller's lock
    int64_t m_response_budget_ms{1000};
    // Blocks this far below the tip are cached; the rest is fetched for each build.
    uint64_t m_cache_margin{720};

  private:
    void refresh(int64_t now);
    void handle(const DaemonResponse &response, int64_t now);
    bool handleResult(const DaemonResponse &response);
    void fail(const DaemonResponse &response, DaemonRequests request);
    void finishRound(int64_t now);
    bool track(size_t daemon, size_t request_id, DaemonRequests request);
    bool askInfo();
    bool askFee();

    enum class Jobs {
        DISTRIBUTION,
        OUTS,
        KEY_IMAGES,
        SEND,
        TX,
        SEARCH,
        SPENT,
        PROOF_TXS,
        PROOF_SPENT,
        MATCH_TX,
        BLOCK_TIME
    };
    struct Sweep {
        enum class Stages { DISTRIBUTION, OUTS, KEY_IMAGES };
        Stages m_stage{Stages::DISTRIBUTION};
        ViewKeySweep m_result;
        int64_t m_source{0};
        std::vector<std::pair<std::vector<unsigned char>, uint32_t>> m_named;
        secure_bytes m_spend_key;
        // A wallet's: each input's address's key
        std::vector<secure_bytes> m_input_keys;
        std::vector<unsigned char> m_dest;
        uint64_t m_amount{0};
        std::vector<std::pair<std::vector<unsigned char>, uint64_t>> m_outputs;
        bool m_subtract_fee{false};
        uint64_t m_base_fee{0};
        uint64_t m_quantization_mask{0};
        std::vector<ScannedOutput> m_inputs;
        std::vector<std::vector<uint64_t>> m_requests;
        std::vector<std::vector<uint64_t>> m_orders;
        // get_outs chunks still to answer, by request id, and the answers by chunk
        std::map<size_t, size_t> m_outs_chunks;
        std::vector<size_t> m_outs_sizes;
        std::vector<std::vector<OutsEntry>> m_outs_parts;
        BuiltTx m_built;
    };
    struct Sent {
        std::vector<unsigned char> m_txid;
        ViewKeyTxStatus m_status;
        int64_t m_check_at{0};
        size_t m_checks_pending{0};
        // The block each daemon last put the tx in, by daemon id
        std::map<int, uint64_t> m_heights;
        // Whether each daemon's last answer had the tx, by daemon id
        std::map<int, bool> m_seen;
    };
    struct Search {
        HeightSearch m_search;
        bool m_started{false};
        std::set<uint64_t> m_asked;
    };
    struct SpentCheck {
        ViewKeySpentCheck m_result;
        std::vector<ViewKeyOutput> m_outputs;
        std::vector<std::vector<unsigned char>> m_key_images;
        std::set<size_t> m_asked;
        std::map<int, std::vector<uint64_t>> m_answers; // by daemon id
    };
    struct ProofCheck {
        ProofCheckStatus m_status;
        ReserveProof m_proof;
        std::array<unsigned char, 32> m_spend_pubkey{}, m_view_pubkey{};
        std::string m_message;
        std::set<size_t> m_asked_txs, m_asked_spent;
        std::map<int, std::vector<Tx>> m_txs;         // by daemon id
        std::map<int, std::vector<uint64_t>> m_spent; // by daemon id
    };
    struct TxMatch {
        TxMatchStatus m_status;
        std::array<unsigned char, 32> m_txid{};
        std::vector<TxMatchKey> m_keys;
        std::set<size_t> m_asked;
        std::map<int, Tx> m_txs; // by daemon id
    };
    int parseDaemonTx(Tx &tx, std::string &error, const nlohmann::json &entry,
                      std::span<const unsigned char> txid) const;
    void onMatchTx(TxMatch &match, const DaemonResponse &response);
    void failTxMatch(TxMatch &match, const std::string &error);
    void finishTxMatch(TxMatch &match);
    void onProofTxs(ProofCheck &check, const DaemonResponse &response);
    void onProofSpent(ProofCheck &check, const DaemonResponse &response);
    void failProofCheck(ProofCheck &check, const std::string &error);
    void finishProofCheck(ProofCheck &check);
    bool job(Jobs kind, int64_t id, size_t daemon, size_t request_id);
    bool handleJob(const DaemonResponse &response, int64_t now);
    void updateJobs(int64_t now);
    void failSweep(int64_t id, const std::string &error);
    int beginSpend(int64_t id, Sweep &sweep);
    void requestOuts(int64_t id, Sweep &sweep);
    void onDistribution(const DaemonResponse &response);
    void onOuts(int64_t id, Sweep &sweep, const DaemonResponse &response);
    void onKeyImages(int64_t id, Sweep &sweep, const DaemonResponse &response);
    void onSend(Sent &sent, const DaemonResponse &response);
    void onTx(Sent &sent, const DaemonResponse &response);
    void stepSearch(int64_t id, Search &search);
    void onSearchBlock(int64_t id, Search &search, const DaemonResponse &response);
    void failSearch(Search &search, const std::string &error);
    void onSpentCheck(SpentCheck &check, const DaemonResponse &response);
    // A restored output's block time comes from its block, which a pruned daemon still serves
    void askBlockTimes(int64_t now);
    void onBlockTime(uint64_t height, const DaemonResponse &response, int64_t now);

    const Interface &m_ci;
    std::vector<std::shared_ptr<DaemonClient>> m_daemons;
    Scanner m_scanner;
    std::unique_ptr<Scanner> m_catch_up;
    std::map<int64_t, uint64_t> m_catch_up_below;
    size_t m_daemon{0};
    int64_t m_refresh_at{0};
    std::map<std::pair<int, size_t>, DaemonRequests> m_pending;
    size_t m_info_tries{0};
    size_t m_fee_start{0};
    size_t m_fee_asked{0};
    struct Snapshot {
        std::optional<uint64_t> m_count;
        uint64_t m_block_weight_limit{0};
        std::optional<FeeEstimate> m_fee_estimate;
        std::vector<FeeEstimate> m_fee_estimates;
        size_t m_fee_answers{0};
        bool m_fee_disputed{false};
        std::optional<std::vector<BacklogEntry>> m_backlog;
        std::optional<std::vector<uint64_t>> m_recent_weights;
    };
    Snapshot m_current;
    Snapshot m_next;

    std::map<int64_t, ViewKeyLock> m_locks;
    std::map<int64_t, ViewKeyWallet> m_wallets;
    Pool m_pool;
    std::map<int64_t, Sweep> m_sweeps;
    std::map<int64_t, Sent> m_sent;
    std::map<int64_t, Search> m_searches;
    std::map<int64_t, SpentCheck> m_spent_checks;
    std::map<int64_t, ProofCheck> m_proof_checks;
    std::map<int64_t, TxMatch> m_tx_matches;
    std::set<uint64_t> m_block_times_asked;
    int64_t m_block_times_at{0};
    std::map<std::pair<int, size_t>, std::pair<Jobs, int64_t>> m_jobs;
    std::deque<DaemonResponse> m_queued_responses;

    // Cumulative RingCT output counts from m_rct_start; the first m_cached of them are kept.
    std::vector<uint64_t> m_rct_offsets;
    uint64_t m_rct_start{0};
    size_t m_cached{0};
    bool m_cache_changed{false};
    bool m_distribution_pending{false};
    uint64_t m_distribution_from{0};
    uint64_t m_distribution_to{0};
    std::optional<uint64_t> m_distribution_fresh_to;
};

} // namespace xmr
} // namespace bsx
