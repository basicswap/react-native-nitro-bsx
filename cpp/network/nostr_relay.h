/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "network/nostr_event.h"
#include "network/transport.h"
#include "network/websocket.h"
#include "support/coop.h"
#include "util/mutex.h"
#include "util/time.h"

#include <atomic>
#include <deque>
#include <map>
#include <memory>
#include <string>

namespace bsx {
namespace nostr {

// wss://host[:port][/path] or ws://..., the port defaulting to the scheme's.
int parseRelayUrl(const std::string &url, std::string &host, uint16_t &port, std::string &path,
                  bool &use_ssl, std::string &str_error);

struct OkResult {
    std::string event_id;
    bool accepted{false};
    std::string message;
};

// One relay connection speaking NIP-01. The owner reconnects it; subscriptions survive reconnects.
class Relay : public TimeBase {
  public:
    Relay(std::string url, std::shared_ptr<TimeKeeper> time_keeper)
        : TimeBase(std::move(time_keeper)), m_url(std::move(url))
    {
    }
    ~Relay() { finalise(); }

    int connect();
    int finalise();
    bool isConnected() const { return m_connected; }
    const std::string &url() const { return m_url; }

    int subscribe(const std::string &sub_id, const nlohmann::json &filters);
    int unsubscribe(const std::string &sub_id);
    int publish(const Event &event);

    // Events in arrival order, unverified: the signature is the caller's to check.
    bool popEvent(std::string &sub_id, Event &event);
    bool popOk(OkResult &ok);

    void setCertVerifier(CertVerifier verifier) { m_cert_verifier = std::move(verifier); }
    void setProxy(const ProxyOptions &proxy) { m_proxy = proxy; }
    TlsOptions m_tls_options{VerifyCertsMode::STRICT};
    int64_t m_last_connection_attempt{0};

    static constexpr size_t MAX_MESSAGE_SIZE{131072};
    static constexpr size_t MAX_QUEUED_EVENTS{512};
    static constexpr size_t MAX_QUEUED_OKS{512};
    // A relay with nothing to send can stay silent, so it's asked for a PONG
    static constexpr int64_t PING_SILENT_SECONDS{240};
    static constexpr int64_t PING_TIMEOUT_SECONDS{60};

  private:
    void listener();
    int drainAssembler();
    int handleText(const std::vector<unsigned char> &payload);
    int sendText(const std::string &text);
    int sendFrame(int opcode, const unsigned char *payload, size_t len);

    std::string m_url;
    CertVerifier m_cert_verifier;
    ProxyOptions m_proxy;
    std::unique_ptr<Transport> m_transport;
    CoopThread m_listener_thread;
    std::atomic<bool> m_running{false};
    std::atomic<bool> m_connected{false};
    int64_t m_last_received{0};
    int64_t m_ping_sent{0}; // 0 when no ping is waiting for an answer
    ws::MessageAssembler m_assembler;

    BSX_MUTEX m_mtx_send;
    BSX_MUTEX m_mtx_subscriptions;
    std::map<std::string, nlohmann::json> m_subscriptions GUARDED_BY(m_mtx_subscriptions);
    BSX_MUTEX m_mtx_received;
    std::deque<std::pair<std::string, Event>> m_events GUARDED_BY(m_mtx_received);
    std::deque<OkResult> m_oks GUARDED_BY(m_mtx_received);
};

} // namespace nostr
} // namespace bsx
