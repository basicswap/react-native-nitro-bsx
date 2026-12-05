/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "crypto/secure_bytes.h"
#include "network/bridge_link.h"
#include "network/nostr_relay.h"
#include "support/coop.h"
#include "util/mutex.h"
#include "util/time.h"

#include <atomic>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace bsx {
namespace nostr {

constexpr int64_t EVENT_KIND{4859};
constexpr const char *GLUE_TAG{"mbsx-glue"};
// The glue's NIP-33 replaceable event naming the proof of work a new app's events need
constexpr int64_t POW_INFO_KIND{34859};
constexpr const char *POW_INFO_TAG{"mbsx-glue-pow"};
// Above this the app doesn't handshake, rather than mine for minutes
constexpr int MAX_REQUIRED_POW_BITS{24};
constexpr uint8_t PART_VERSION{1};
constexpr size_t PART_HEADER_SIZE{19}; // version, index, count, 16-byte message id

struct TransportOptions {
    std::vector<std::string> relays;
    secure_bytes seckey;     // this side's 32-byte Nostr key
    std::string peer_pubkey; // hex x-only key of the other side
    int64_t ttl_seconds{3600};
    size_t part_size{32000};
    size_t max_message_size{200000};
    int64_t part_timeout_seconds{120};
    TlsOptions tls_options{VerifyCertsMode::STRICT};
    ProxyOptions proxy;
    CertVerifier cert_verifier;
    // Per relay, before it connects: the trust anchors for that host
    std::function<int(const std::string &host, uint16_t port, TlsOptions &tls)> prepare_tls;
};

int splitMessage(std::vector<std::vector<unsigned char>> &parts, const unsigned char *data,
                 size_t len, size_t part_size, size_t max_message_size);

class PartAssembler {
  public:
    // 0 consumed, 1 refused; a completed message is appended to complete.
    int add(const std::vector<unsigned char> &part, int64_t now,
            std::vector<std::vector<unsigned char>> &complete);
    void expire(int64_t now);
    size_t pending() const { return m_pending.size(); }

    size_t m_max_message_size{200000};
    int64_t m_timeout_seconds{120};
    static constexpr size_t MAX_PENDING{32};

  private:
    struct Pending {
        int64_t first_seen{0};
        std::vector<std::vector<unsigned char>> chunks;
        size_t received{0};
        size_t bytes{0};
    };
    std::map<std::string, Pending> m_pending;
};

// Messages go to every connected relay; what comes back is verified and deduplicated before reassembly
class NostrTransport : public BridgeLink {
  public:
    NostrTransport(const secp256k1_context *ctx, std::shared_ptr<TimeKeeper> time_keeper)
        : BridgeLink(std::move(time_keeper)), m_ctx(ctx)
    {
    }
    ~NostrTransport() { finalise(); }

    int configure(const TransportOptions &options);
    int connect() override;
    int finalise() override;
    int send(const std::vector<unsigned char> &msg) override;
    int sendHandshake(const std::vector<unsigned char> &msg) override;
    bool isConnected() const override { return m_connected; }
    bool hasReceived() override;
    bool popReceived(std::vector<unsigned char> &msg) override;
    bool maintain(int64_t now) override;
    bool wantsKeepalive() const override { return true; }
    const std::string &pubkey() const { return m_pubkey; }
    int requiredPow() const { return m_required_pow; }

    static constexpr size_t MAX_RECEIVED{32};
    static constexpr size_t MAX_SEEN_IDS{4096};

  private:
    void supervise(size_t index);
    void updateConnected();
    nlohmann::json filters(int64_t now) const;
    void drain() REQUIRES(m_mtx_received);
    bool accept(const Event &event) const;
    void notePowInfo(const Event &event) REQUIRES(m_mtx_received);
    int partEvents(std::vector<Event> &events, const std::vector<unsigned char> &msg,
                   int64_t now) const;
    int publishSigned(std::vector<Event> &events);
    void joinMiner();

    const secp256k1_context *m_ctx;
    TransportOptions m_options;
    std::string m_pubkey;
    std::vector<std::unique_ptr<Relay>> m_relays;
    std::vector<CoopThread> m_threads;
    std::atomic<bool> m_running{false};
    std::atomic<bool> m_connected{false};
    int64_t m_last_connect_attempt{0};
    BSX_MUTEX m_mtx_state;

    BSX_MUTEX m_mtx_received;
    PartAssembler m_assembler GUARDED_BY(m_mtx_received);
    std::deque<std::vector<unsigned char>> m_received GUARDED_BY(m_mtx_received);
    std::set<std::string> m_seen GUARDED_BY(m_mtx_received);
    std::deque<std::string> m_seen_order GUARDED_BY(m_mtx_received);
    int64_t m_pow_info_created_at GUARDED_BY(m_mtx_received){0};

    std::atomic<int> m_required_pow{0};
    std::atomic<bool> m_mining{false};
    CoopThread m_miner;
};

} // namespace nostr
} // namespace bsx
