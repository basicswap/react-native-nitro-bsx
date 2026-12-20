/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <contrib/nlohmann/json.hpp>
#include <crypto/secure_bytes.h>

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace bsx {

struct ViewKeyLock {
    secure_bytes m_view_key;
    std::vector<unsigned char> m_spend_pubkey;
    uint64_t m_start_height{0};
    uint64_t m_amount{0};
    uint64_t m_depth{0};
    // The chain's scan stops after a block that pays it, until releaseHold
    bool m_hold{false};
    // Optional: with it the outputs' key images, and so their spends, are known
    secure_bytes m_spend_key;
};

namespace ViewKeyLockStates {
enum ViewKeyLockStates {
    SCANNING,
    MISSING,
    CONFIRMING,
    CONFIRMED,
};
inline const char *to_str(int state)
{
    switch (state) {
        case SCANNING:
            return "SCANNING";
        case MISSING:
            return "MISSING";
        case CONFIRMING:
            return "CONFIRMING";
        case CONFIRMED:
            return "CONFIRMED";
        default:
            break;
    }
    return "Unknown";
}
} // namespace ViewKeyLockStates

namespace ViewKeyAnchorStates {
enum ViewKeyAnchorStates {
    NONE,
    PENDING,
    VERIFIED,
    DISPUTED,
};
inline const char *to_str(int state)
{
    switch (state) {
        case NONE:
            return "NONE";
        case PENDING:
            return "PENDING";
        case VERIFIED:
            return "VERIFIED";
        case DISPUTED:
            return "DISPUTED";
        default:
            break;
    }
    return "Unknown";
}
} // namespace ViewKeyAnchorStates

struct ViewKeyLockStatus {
    int m_state{ViewKeyLockStates::SCANNING};
    // A payment to the lock with a nonzero unlock_time.
    bool m_invalid_seen{false};
    bool m_disputed{false};
    uint64_t m_depth{0};
    std::vector<unsigned char> m_txid;
    uint64_t m_height{0};
    uint64_t m_value{0};
    // For the coin's verifyTxFeeOutputs
    std::vector<unsigned char> m_tx_data;
};

namespace ViewKeySweepStates {
enum ViewKeySweepStates {
    NONE,
    BUILDING,
    BUILT,
    FAILED,
};
} // namespace ViewKeySweepStates

struct ViewKeySweep {
    int m_state{ViewKeySweepStates::NONE};
    std::vector<unsigned char> m_txid;
    std::vector<unsigned char> m_tx_data;
    std::string m_error;
    uint64_t m_fee{0};
    uint64_t m_amount{0};
    uint64_t m_change{0};
};

namespace ViewKeySearchStates {
enum ViewKeySearchStates {
    NONE,
    SEARCHING,
    FOUND,
    FAILED,
};
} // namespace ViewKeySearchStates

namespace ViewKeyCatchUpStates {
enum ViewKeyCatchUpStates {
    NONE,
    RUNNING,
    DONE,
};
} // namespace ViewKeyCatchUpStates

struct ViewKeyHeightSearch {
    int m_state{ViewKeySearchStates::NONE};
    uint64_t m_height{0};
    std::string m_error;
};

struct ViewKeyOutput {
    std::vector<unsigned char> m_txid;
    uint32_t m_index{0};
    uint64_t m_height{0};
    uint64_t m_amount{0};
    uint64_t m_unlock_time{0};
    bool m_spendable{false};
    // Which of the watch's spend pubkeys it pays
    uint32_t m_address{0};
    // A wallet's output's; empty for a lock's or a deposit's
    std::vector<unsigned char> m_key_image;
};

// A wallet: one view key over its addresses, each with its spend secret, so the scan also sees
// what spends the wallet's outputs
struct ViewKeyWallet {
    secure_bytes m_view_key;
    std::vector<std::vector<unsigned char>> m_spend_pubkeys;
    std::vector<secure_bytes> m_spend_keys;
    uint64_t m_start_height{0};
    // Where keys past those already watched scan from; absent, from the scan's height
    std::optional<uint64_t> m_keys_from_height;
};

struct ViewKeySeenSpend {
    std::vector<unsigned char> m_key_image;
    std::vector<unsigned char> m_txid;
    uint64_t m_height{0};
};

struct ViewKeySpentCheck {
    int m_state{ViewKeySearchStates::NONE};
    // The watch's outputs when the check started, split by the daemon's answer
    std::vector<ViewKeyOutput> m_unspent;
    std::vector<ViewKeyOutput> m_spent;
    std::string m_error;
};

struct ViewKeySpend {
    // The watch whose outputs are spent, and whose address takes any change
    int64_t m_source{0};
    std::vector<std::pair<std::vector<unsigned char>, uint32_t>> m_inputs;
    secure_bytes m_spend_key;
    std::vector<unsigned char> m_dest;
    // 0 sends everything less the fee
    uint64_t m_amount{0};
    // Paid beside m_amount, each its own output
    std::vector<std::pair<std::vector<unsigned char>, uint64_t>> m_outputs;
    // Monero's fee priority, 1 to 4; 0 picks one as wallet2 does
    uint32_t m_priority{0};
    // The fee comes off m_amount, not the change
    bool m_subtract_fee{false};
};

struct ViewKeyTxStatus {
    bool m_accepted{false};
    std::string m_error;
    // Blocks deep, or 0 while it isn't in one.
    uint64_t m_depth{0};
    // The block it's in, while m_depth is above 0.
    uint64_t m_height{0};
    // Enough daemons answered without it, in no pool or block, and none with it.
    bool m_missing{false};
    // Enough daemons answered without it, whatever another says.
    bool m_unseen{false};
};

// A viewKeyChain coin's chain: the module's own wallet under BSX_WALLET_XMR, or the host's.
// Each id is one swap's: its lock, the lock's sweep and the sweep's tx.
class ViewKeyChain {
  public:
    virtual ~ViewKeyChain() = default;
    virtual int start() = 0;
    virtual void stop() = 0;
    virtual void update(int64_t now) = 0;
    // Daemon answers left for the next update, past its time budget.
    virtual bool responsesQueued() const = 0;
    // The tip's height, or -1 before a daemon has answered.
    virtual int64_t chainHeight() const = 0;
    // The highest block scanned for every watch, or -1 before the first.
    virtual int64_t scannedHeight() const = 0;
    virtual void getInfo(nlohmann::json &j) const = 0;
    // The glue's block at height: until the daemons serve it, every depth is 0.
    virtual void setAnchor(uint64_t height, const std::array<unsigned char, 32> &hash,
                           int64_t now) = 0;
    virtual int anchorState() const = 0;
    virtual uint64_t anchorHeight() const = 0;

    virtual void watchLock(int64_t id, const ViewKeyLock &lock) = 0;
    virtual void forget(int64_t id) = 0;
    virtual ViewKeyLockStatus lockStatus(int64_t id) const = 0;
    // Everything found for the watch: a deposit's is a lock with no amount.
    virtual std::vector<ViewKeyOutput> outputs(int64_t id) const = 0;
    // A wallet that only gains addresses keeps what its watch found
    virtual void watchWallet(int64_t id, const ViewKeyWallet &wallet) = 0;
    // The inputs, in blocks scanned, that spend the wallet's outputs
    virtual std::vector<ViewKeySeenSpend> spends(int64_t id) const = 0;
    // A watch's outputs below height, which a scan resumed above it won't find again
    virtual std::string savedOutputs(int64_t id, uint64_t below_height) const = 0;
    // Outputs saved with their block are dropped, and rescanned from from_height, if it's replaced
    virtual int restoreOutputs(int64_t id, const std::string &saved, uint64_t from_height) = 0;
    virtual void releaseHold() = 0;
    // Scans watches again from from_height to to_height on a scanner of their own; finishing keeps
    // each watch's outputs below its height in below
    virtual void startCatchUp(uint64_t from_height, uint64_t to_height,
                              const std::map<int64_t, uint64_t> &below) = 0;
    virtual int catchUpState() const = 0;
    virtual void finishCatchUp() = 0;

    // The lock's largest spendable outputs, as many as one sweep carries, to dest; 2 while none is
    virtual int startLockSweep(int64_t id, const secure_bytes &spend_key,
                               const std::vector<unsigned char> &dest, uint32_t priority = 0) = 0;
    // Built under id; the same spend asked again keeps its build. A wallet's inputs each spend
    // with their own address's key.
    virtual int startSpend(int64_t id, const ViewKeySpend &spend) = 0;
    virtual ViewKeySweep sweep(int64_t id) const = 0;
    // Forgets the build under id, so the next startLockSweep builds another.
    virtual void dropSweep(int64_t id) = 0;
    // The depth at which an output can be spent.
    virtual uint64_t spendableDepth() const = 0;
    // The block count depths are taken from: 0 until the anchor is verified, and capped by the clock.
    virtual uint64_t trustedCount() const = 0;
    // A spend of n_inputs to n_outputs, change included, at the chain's rate.
    virtual int estimateFee(uint64_t &fee, size_t n_inputs, size_t n_outputs,
                            uint32_t priority = 0) const = 0;
    // The chain's rate per 1000 bytes, as bsx reports a fee rate.
    virtual int feePerKb(uint64_t &rate) const = 0;
    // wallet2's fractional threshold at priority: outputs worth less cost more to spend
    virtual int fractionalThreshold(uint64_t &threshold, uint32_t priority) const = 0;
    // A reserve proof of the watch's named outputs, from the keys of the address they were paid to.
    virtual int
    reserveProof(std::string &proof, int64_t id,
                 const std::vector<std::pair<std::vector<unsigned char>, uint32_t>> &outputs,
                 const secure_bytes &spend_key, const secure_bytes &view_key,
                 const std::string &message) const = 0;
    virtual void sendTx(int64_t id, const std::vector<unsigned char> &txid,
                        const std::vector<unsigned char> &tx_data) = 0;
    // Checks the tx under id as sendTx does, without sending it.
    virtual void trackTx(int64_t id, const std::vector<unsigned char> &txid) = 0;
    virtual ViewKeyTxStatus txStatus(int64_t id) const = 0;

    // The height to scan from for keys made at timestamp: wallet2's get_blockchain_height_by_date
    virtual void startHeightSearch(int64_t id, uint64_t timestamp) = 0;
    virtual ViewKeyHeightSearch heightSearch(int64_t id) const = 0;
    // Which of the watch's outputs the daemon has spent, by key images from the spend key
    virtual void startSpentCheck(int64_t id, const secure_bytes &spend_key) = 0;
    virtual ViewKeySpentCheck spentCheck(int64_t id) const = 0;

    // Persisted by the module: loaded before start, saved whenever taken.
    virtual void loadCache(const std::vector<unsigned char> &data) = 0;
    virtual bool takeCache(std::vector<unsigned char> &data) = 0;
};

} // namespace bsx
