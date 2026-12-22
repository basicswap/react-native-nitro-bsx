/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "coins/xmr/xmr.h"
#include "view_key_chain.h"
#include "wallet/xmr/daemon.h"

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <vector>

namespace bsx {
namespace xmr {

// The txs in one daemon's pool, read while somebody asks what they pay. That daemon's word only:
// what's here may never be mined, and another tx can take its place.
class Pool {
  public:
    using TxId = std::array<unsigned char, 32>;
    static constexpr int64_t REFRESH_SECONDS{20};
    static constexpr int64_t RETRY_SECONDS{5};
    // Reading stops this long after the last question
    static constexpr int64_t WANTED_SECONDS{10 * 60};

    Pool(const Interface &ci, std::vector<std::shared_ptr<DaemonClient>> daemons)
        : m_ci(ci), m_daemons(std::move(daemons))
    {
    }
    // tip is the chain's height, -1 before it is known; scanned what every watch has read to
    void update(int64_t now, int64_t tip, int64_t scanned);
    // False for a response to somebody else's request
    bool handleResponse(const DaemonResponse &response, int64_t now, int64_t tip);
    // Drops a reading under way and starts another
    void refresh();
    // What the pool's txs pay the keys, by a watch's id. A tx that left the pool counts until the
    // watch has scanned the blocks it can be in
    std::vector<ViewKeyOutput> payments(int64_t id, std::span<const unsigned char> view_key,
                                        const std::vector<std::vector<unsigned char>> &pubkeys,
                                        int64_t scanned_height);
    void forget(int64_t id) { m_found.erase(id); }
    // How often the whole pool was read; none of it is known at 0
    uint64_t reads() const { return m_reads; }

    // The most txs kept; a reading of a pool with more doesn't count as a whole one
    size_t m_max_txs{5000};

  private:
    struct Entry {
        Tx m_tx;
        // The chain's height when it was first missing
        std::optional<int64_t> m_gone_at;
    };
    struct Found {
        size_t m_n_pubkeys{0};
        std::set<TxId> m_looked_at;
        std::map<TxId, std::vector<ViewKeyOutput>> m_outputs;
    };
    void askTxs(int64_t now);
    void forget(TxId id);
    void fail(int64_t now, const std::string &error);
    void clear();

    const Interface &m_ci;
    std::vector<std::shared_ptr<DaemonClient>> m_daemons;
    size_t m_daemon{0};
    size_t m_request{0};
    std::vector<std::vector<unsigned char>> m_missing;
    // What the request under way asked for, less what its reply has given
    std::set<std::vector<unsigned char>> m_batch;
    std::map<TxId, Entry> m_txs;
    std::map<int64_t, Found> m_found;
    int64_t m_refresh_at{0};
    int64_t m_wanted_until{0};
    // Since the last update
    bool m_asked{false};
    uint64_t m_reads{0};
    bool m_partial{false};
};

} // namespace xmr
} // namespace bsx
