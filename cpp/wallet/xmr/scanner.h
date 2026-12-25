/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "coins/xmr/xmr.h"
#include "wallet/xmr/daemon.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace bsx {
namespace xmr {

struct ScanWatch {
    int64_t m_id{0};
    secure_bytes m_view_key;
    std::vector<std::vector<unsigned char>> m_spend_pubkeys;
    // A wallet's: each address's spend secret, so its outputs' key images, and so their spends,
    // are known
    std::vector<secure_bytes> m_spend_keys;
    uint64_t m_start_height{0};
    // Set for a lock B: the swap's value, and the depth its release waits for.
    uint64_t m_lock_amount{0};
    uint64_t m_lock_depth{0};
    // Nothing above a block that pays this watch is committed until releaseHold
    bool m_hold{false};
};

struct ScannedOutput {
    int64_t m_watch_id{0};
    std::array<unsigned char, 32> m_txid{};
    uint64_t m_height{0};
    // Its block's header timestamp
    uint64_t m_block_time{0};
    uint64_t m_unlock_time{0};
    std::array<unsigned char, 32> m_key{};
    std::array<unsigned char, 32> m_commitment{};
    uint64_t m_global_index{0};
    OwnedOutput m_output;
    // A lock watch's: the tx pruned, then its prunable hash
    std::vector<unsigned char> m_tx_data;
    // A wallet watch's
    std::optional<std::array<unsigned char, 32>> m_key_image;
};

struct RestoreAnchor {
    uint64_t m_height{0};
    std::array<unsigned char, 32> m_id{};
};

// An input spending one of a wallet watch's outputs
struct ScannedSpend {
    int64_t m_watch_id{0};
    std::array<unsigned char, 32> m_key_image{};
    std::array<unsigned char, 32> m_txid{};
    uint64_t m_height{0};
};

enum class LockBStates {
    SCANNING,
    MISSING,
    CONFIRMING,
    CONFIRMED,
};

enum class AnchorStates {
    NONE,
    PENDING,
    VERIFIED,
    DISPUTED,
};

struct LockBStatus {
    LockBStates m_state{LockBStates::SCANNING};
    // A payment to the lock with a nonzero unlock_time: bsx's LOCK_TX_B_INVALID.
    bool m_invalid_seen{false};
    bool m_disputed{false};
    uint64_t m_depth{0};
    std::optional<ScannedOutput> m_lock;
};

// Not thread-safe: the module's main loop drives it and hands it each daemon's responses.
class Scanner {
  public:
    Scanner(const Interface &ci, std::vector<std::shared_ptr<DaemonClient>> daemons);

    void addWatch(const ScanWatch &watch);
    void removeWatch(int64_t watch_id);
    // More addresses for a wallet watch: what it found stays, and the scan looks for them from here
    void addWatchKeys(int64_t watch_id,
                      const std::vector<std::vector<unsigned char>> &spend_pubkeys,
                      const std::vector<secure_bytes> &spend_keys,
                      std::optional<uint64_t> from_height = std::nullopt);

    void update(int64_t now);
    // False when the response answers a request the scanner didn't make.
    bool handleResponse(const DaemonResponse &response, int64_t now);

    std::vector<ScannedOutput> outputs(int64_t watch_id) const;
    // Outputs a restarted scan found before the height its watch resumes at
    void restoreOutputs(const std::vector<ScannedOutput> &outputs);
    // Heights of restored outputs saved without their block's time
    std::set<uint64_t> untimedHeights() const;
    void setBlockTime(uint64_t height, uint64_t time);
    // Another block met at the anchor's height drops the restored outputs, rescanning from_height
    bool anchorRestored(int64_t watch_id, const RestoreAnchor &anchor, uint64_t from_height);
    // A block at or above below_height - 1 that the watch's outputs below below_height are under
    std::optional<RestoreAnchor> savedAnchor(int64_t watch_id, uint64_t below_height) const;
    std::vector<ScannedSpend> spends(int64_t watch_id) const;
    void restoreSpends(const std::vector<ScannedSpend> &spends);
    void releaseHold();
    bool held() const { return m_held; }
    std::optional<ScanWatch> watch(int64_t watch_id) const;
    // A scanner serving only rescans takes every block pruned, and scans no further than the stop
    bool m_rescan_only{false};
    std::optional<uint64_t> m_stop_height;
    LockBStatus lockB(int64_t watch_id) const;
    // Every watch is scanned up to here, or starts above it; -1 before the first.
    int64_t scannedHeight() const;
    // The highest block verified for the watch, contiguously from its start, or -1.
    int64_t scannedHeight(int64_t watch_id) const;
    bool atTip() const;
    bool atTip(int64_t watch_id) const;
    void refreshTip() { m_tip_at = 0; }

    // The glue's block at height: until agreementsNeeded() daemons serve it, no depth counts.
    void setAnchor(uint64_t height, const std::array<unsigned char, 32> &hash, int64_t now);
    AnchorStates anchorState() const;
    uint64_t anchorHeight() const;
    // The highest block the clock allows since the anchor, or -1 without one or on regtest.
    int64_t maxHeight() const;
    // k: two daemons, or every one when fewer are configured.
    size_t agreementsNeeded() const;

    int64_t m_tip_refresh_seconds{30};
    int64_t m_agreement_refresh_seconds{60};
    int64_t m_anchor_recheck_seconds{30};
    static constexpr int ANCHOR_HEIGHT_AHEAD_TOLERANCE = 30;
    // Longer than an honest daemon takes to reach a height the clock still allows
    int64_t m_not_yet_hold_blocks{ANCHOR_HEIGHT_AHEAD_TOLERANCE + 15};
    // Blocks a /getblocks.bin request asks for, and how many such requests go at once.
    static constexpr uint64_t BATCH_BLOCKS = 100;
    static constexpr size_t BATCHES_IN_FLIGHT = 2;
    static constexpr uint64_t MIN_BATCH_BLOCKS = 5;
    static constexpr int64_t MEMORY_RETRY_SECONDS = 10;
    // The batches that must fit before a halved batch size is doubled
    int m_grow_after_batches{100};
    // The block ids kept behind the scan, far past any reorg
    uint64_t m_keep_block_ids{1000};

  private:
    enum class Requests { TIP, BLOCKS, AGREEMENT, ANCHOR };
    struct Pending {
        Requests m_request;
        size_t m_daemon;
        uint64_t m_height;
        uint64_t m_scan_epoch;
    };
    struct Answer {
        bool m_agrees{false};
        int64_t m_at{0};
        bool m_not_yet{false};
        int64_t m_not_yet_since{0};
    };
    struct Agreement {
        uint64_t m_height{0};
        std::array<unsigned char, 32> m_block_id{};
        std::map<size_t, Answer> m_answers;
    };
    struct Anchor {
        uint64_t m_height{0};
        int64_t m_time{0};
        std::array<unsigned char, 32> m_hash{};
        // Each daemon's block at the anchor's height, empty while it has none
        std::map<size_t, std::pair<std::optional<std::array<unsigned char, 32>>, int64_t>>
            m_answers;
    };
    struct CurrentBlock {
        uint64_t m_height{0};
        uint64_t m_time{0};
        std::array<unsigned char, 32> m_id{};
        std::array<unsigned char, 32> m_prev_id{};
        std::vector<std::array<unsigned char, 32>> m_txids;
        size_t m_next_tx{0};
        std::vector<ScannedOutput> m_outputs;
        // Each input's key image and its tx, matched at commit: batches can scan out of order
        std::vector<std::pair<std::array<unsigned char, 32>, std::array<unsigned char, 32>>>
            m_inputs;
        uint8_t m_block_version{0};
    };

    bool request(size_t daemon, Requests kind, uint64_t height, size_t request_id);
    void failPrimary(const char *reason);
    void rewind(uint64_t height);
    // Scans again from height for watches not yet there, leaving the others' finds
    void scanBackTo(uint64_t height);
    uint64_t watchNext(int64_t watch_id) const;
    void resetScan();
    void skipUnwatched();
    void commitBlocks();
    void commitBlock(const CurrentBlock &block);
    void dropBlockId(uint64_t height);
    void outOfMemory(int64_t now);
    void batchFitted();
    void onTip(const DaemonResponse &response, int64_t now);
    void onBlocks(const DaemonResponse &response, uint64_t start, bool pruned);
    bool scanTx(CurrentBlock &block, const Tx &tx, const std::array<unsigned char, 32> &txid,
                const nlohmann::json &indices, const std::vector<unsigned char> &tx_data);
    void onAgreement(const DaemonResponse &response, size_t daemon, uint64_t height, int64_t now);
    void requestAgreements(int64_t now);
    void onAnchor(const DaemonResponse &response, size_t daemon, uint64_t height, int64_t now);
    void requestAnchor(int64_t now);
    uint64_t cappedDepth(uint64_t height, int64_t watch_id) const;
    const ScannedOutput *lockOutput(const ScanWatch &watch) const;
    void keyImageOf(ScannedOutput &output, const ScanWatch &watch);
    void indexKeyImages();
    bool watchesSpends() const;

    const Interface &m_ci;
    std::vector<std::shared_ptr<DaemonClient>> m_daemons;
    size_t m_primary{0};
    std::map<int64_t, ScanWatch> m_watches;
    std::vector<ScannedSpend> m_spends;
    // The key images of each wallet watch's outputs, those of blocks not yet committed too
    std::map<int64_t, std::set<std::array<unsigned char, 32>>> m_key_images;

    std::optional<uint64_t> m_tip;
    int64_t m_tip_at{0};
    std::optional<uint64_t> m_next_height;
    std::optional<uint64_t> m_base_height;
    std::map<uint64_t, std::array<unsigned char, 32>> m_block_ids;
    struct Restored {
        RestoreAnchor m_anchor;
        uint64_t m_from_height{0};
    };
    std::map<int64_t, Restored> m_restored;
    std::map<uint64_t, CurrentBlock> m_ahead;
    struct Batch {
        uint64_t m_end{0};
        bool m_pruned{false};
        std::chrono::steady_clock::time_point m_asked;
    };
    // A /getblocks.bin request's start height, to the height after the last it asked for
    std::map<uint64_t, Batch> m_batches;
    // Halved each time a batch doesn't fit in memory
    uint64_t m_batch_blocks{BATCH_BLOCKS};
    int m_batches_fitted{0};
    int64_t m_memory_retry_at{0};
    bool m_held{false};
    // Bumped when the scan restarts, so answers to its dropped requests are ignored
    uint64_t m_scan_epoch{0};
    bool m_tip_pending{false};

    std::vector<ScannedOutput> m_outputs;
    std::set<int64_t> m_invalid_seen;
    // Each watch's next height to scan: a new watch's rescan passes blocks the others have
    std::map<int64_t, uint64_t> m_watch_next;
    std::map<int64_t, Agreement> m_agreements;
    std::map<std::pair<int, size_t>, Pending> m_pending;
    std::optional<Anchor> m_anchor;
    int64_t m_now{0};
};

} // namespace xmr
} // namespace bsx
