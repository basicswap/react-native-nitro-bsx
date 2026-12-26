/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "chain_client.h"
#include "coins/interface.h"
#include "network/transport.h"
#include "network/url.h"
#include "support/coop.h"
#include "util/mutex.h"
#include "util/random.h"
#include "util/thread.h"
#include "util/time.h"
#include <atomic>
#include <condition_variable>
#include <contrib/nlohmann/json.hpp>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace bsx {
class ElectrumClient : public ChainClient {
  public:
    ElectrumClient(std::shared_ptr<TimeKeeper> time_keeper) : ChainClient(time_keeper) {};
    ~ElectrumClient() override;
    int initialise(const std::string &url, CoinInterface *ci, int random_seed, int id);
    int start(int64_t now) override;
    void requestStop() override;
    int stop() override;
    int reset(int64_t now);
    // Stale entries would otherwise suppress new requests until m_request_timeout
    int clearPending() override;
    void tcpListener();
    void setCertVerifier(CertVerifier verifier) { m_cert_verifier = std::move(verifier); }
    void setTlsOptions(const TlsOptions &options) { m_tls_options = options; }
    void setProxy(const ProxyOptions &proxy) { m_proxy = proxy; }
    const TlsOptions &tlsOptions() const { return m_tls_options; }
    // Whether this client validates a chain, and so has anchors to reload.
    bool usesAnchors() const
    {
        return VerifyCertsMode::OPTIONAL == m_tls_options.mode ||
               VerifyCertsMode::STRICT == m_tls_options.mode;
    }
    void wsListener();
    void update(int64_t time) override;
    bool live(int64_t now) override;
    bool active() const override { return m_active; }
    bool connected() override;
    std::string lastError() const;
    std::string remoteVersion() const;
    int getServerVersion();
    std::string versionRequestParams() const;
    int subscribeHeaders();
    int estimateFee(int conf_target,
                    ElectrumMessageTypes msg_type = ElectrumMessageTypes::ESTIMATE_FEE) override;
    int relayFee() override;
    int
    listUnspent(int64_t watched_id, const std::vector<unsigned char> &script_pk,
                ElectrumMessageTypes message_type = ElectrumMessageTypes::LIST_UNSPENT) override;
    int getHistory(int64_t watched_id, const std::vector<unsigned char> &script_pk,
                   ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_HISTORY) override;
    int subscribeScripthash(
        int64_t watched_id, const std::vector<unsigned char> &script_pk,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::SUBSCRIBE_SCRIPTHASH) override;
    int forgetScripthash(const std::vector<unsigned char> &script_pk) override;
    int unsubscribeScripthash(const std::vector<unsigned char> &script_pk) override;
    int getTransaction(
        int64_t watched_id, const std::vector<unsigned char> &txid,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_TRANSACTION) override;
    int getBlockHeader(
        int64_t watched_id, int block_height,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_BLOCK_HEADER) override;
    int getBlockHeaders(
        int64_t watched_id, int start_height, int count,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_BLOCK_HEADERS) override;
    int getStakeProofs(
        int64_t watched_id, int start_height, int count, int cp_height,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_STAKE_PROOFS) override;
    int getMerklePath(
        int64_t watched_id, const std::vector<unsigned char> &txid, int block_height,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_MERKLE_PATH) override;

    int submitTransaction(int64_t action_id, const std::vector<unsigned char> &tx_data) override;

    int processNewHeaderMessage(nlohmann::json &jbody);       // blockchain.headers.subscribe
    int processScripthashNotification(nlohmann::json &jbody); // blockchain.scripthash.subscribe
    int processVersionMessage(nlohmann::json &jbody) REQUIRES(m_mtx_req);
    int processMessage(nlohmann::json &jbody);
    void noteBadReply() REQUIRES(m_mtx_req);
    void noteDropped();
    bool failing(int64_t now) const { return m_failing_until > now; }

    bool waitingForResponse(int64_t watched_id, ElectrumMessageTypes message_type) const override;

    std::string m_protocol;
    std::string m_path;
    std::string m_remote_name;
    int m_port;
    std::atomic<bool> m_running{false};
    std::atomic<bool> m_active{true};
    std::atomic<int64_t> m_cooldown_until{0};
    int m_bad_replies GUARDED_BY(m_mtx_req){0};
    std::atomic<int64_t> m_failing_until{0};
    int m_max_bad_replies{3};
    int64_t m_failing_seconds{600};
    int64_t m_down_since{0};
    CoopThread m_listener_thread;
    mutable BSX_MUTEX m_mtx_req;
    mutable BSX_MUTEX m_mtx_version;
    std::string m_remote_version GUARDED_BY(m_mtx_version);
    // The interface owns its clients, so this must not own it back.
    CoinInterface *m_ci{nullptr};
    // Held only to swap or copy the pointer, never across I/O: getInfo reads it from js
    mutable BSX_MUTEX m_mtx_transport;
    std::shared_ptr<Transport> m_transport GUARDED_BY(m_mtx_transport);
    CertVerifier m_cert_verifier;
    TlsOptions m_tls_options;
    ProxyOptions m_proxy;

    RandomContext m_random_context;
    // std::shared_ptr<BSXModule> m_module;
    int64_t m_last_updated{0};
    int64_t m_update_seconds{5};
    // Reconnect backoff: doubles per attempt while the server stays down, so a
    // dead server does not cost a thread spawn and TLS handshake every pass.
    int64_t m_reconnect_delay_min{5};
    int64_t m_reconnect_delay_max{5 * 60};
    int64_t m_reconnect_delay{5};
    int64_t m_next_connect_at{0};
    int64_t m_ping_interval{
        240}; // server can disconnect client that has not sent any requests in 10 minutes
    int64_t m_time_last_pinged{0};
    int64_t m_fee_estimate_interval{600};
    int64_t m_time_last_fee_estimate{0};
    int64_t m_time_last_msg_sent{0};
    std::atomic<int64_t> m_time_last_recv{0};
    std::atomic<int64_t> m_time_last_timeout{0};

    std::atomic<size_t> m_request_id{0};

    std::map<size_t, ElectrumMessage> m_request_map GUARDED_BY(m_mtx_req);
    struct ScripthashSubscription {
        int64_t m_watched_id;
        ElectrumMessageTypes m_message_type;
    };
    std::map<std::string, ScripthashSubscription> m_scripthash_subscriptions GUARDED_BY(m_mtx_req);
    std::string m_last_error GUARDED_BY(m_mtx_req);

  private:
    SendResult sendBytes(const std::string &body);
    int sendScripthashSubscribe(const std::string &scripthash,
                                const ScripthashSubscription &subscription);
    std::shared_ptr<Transport> currentTransport() const;

    int sentMessage(ElectrumMessageTypes msg_type, size_t message_id, int64_t watched_id,
                    int height = -1, const std::vector<unsigned char> &txid = {});
    int sentMessage(ElectrumMessageTypes msg_type, size_t message_id);
    int64_t getTimeLastMsgSent() const;
    void setTimeLastMsgSent(int64_t time_sent);

    std::string m_client_name{"electrum/3.3.8"};
    std::string m_client_version{"1.4"};
    std::string m_stake_proofs_version{"1.4.4"};
};
} // namespace bsx
