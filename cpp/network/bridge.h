/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "network/bridge_link.h"
#include "network/transport.h"
#include "network/websocket.h"
#include "support/coop.h"
#include "util/mutex.h"
#include "util/random.h"
#include "util/time.h"

#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace bsx {

class CircularBuffer {
  private:
    std::vector<std::vector<unsigned char>> m_buffer;
    size_t m_capacity;
    size_t m_head;
    size_t m_tail;
    bool m_full;

  public:
    CircularBuffer(size_t size)
        : m_buffer(size), m_capacity(size), m_head(0), m_tail(0), m_full(false)
    {
    }

    std::vector<unsigned char> &insert()
    {
        size_t rv = m_head;
        if (m_full) {
            m_tail = (m_tail + 1) % m_capacity;
        }
        m_head = (m_head + 1) % m_capacity;
        m_full = m_head == m_tail;
        return m_buffer[rv];
    }

    std::vector<unsigned char> &pop_front()
    {
        size_t rv = m_tail;
        m_tail = (m_tail + 1) % m_capacity;
        m_full = false;
        return m_buffer[rv];
    }

    bool empty() const { return (!m_full && m_head == m_tail); }

    bool full() const { return m_full; }

    int reset()
    {
        m_head = 0;
        m_tail = 0;
        m_full = false;

        // clear buffers?
        return 0;
    }
};

// The websocket connection to the glue server: the module's own codec over a
// Transport, so wss:// gets the same certificate handling as the electrum
// clients.
class Bridge : public BridgeLink {
  public:
    ~Bridge() override { finalise(); }
    int finalise() override;
    int connect() override;
    int send(const std::vector<unsigned char> &msg) override;
    bool isConnected() const override { return m_connected; }
    bool hasReceived() override;
    bool popReceived(std::vector<unsigned char> &msg) override;
    bool maintain(int64_t now) override;
    void setCertVerifier(CertVerifier verifier) { m_cert_verifier = std::move(verifier); }
    void setProxy(const ProxyOptions &proxy) { m_proxy = proxy; }

    std::string m_host{"127.0.0.1"};
    int m_port{9002};
    bool m_use_ssl{false};
    TlsOptions m_tls_options;
    ProxyOptions m_proxy;
    int64_t m_last_connection_attempt{0};
    // The glue pings a client it has heard nothing from in 240 seconds
    static constexpr int64_t MAX_SILENT_SECONDS{600};

  private:
    void listener();
    void setConnected(bool connected);
    int sendFrame(int opcode, const unsigned char *payload, size_t len);
    // 0, or 1 when a close frame ends the connection.
    int drainAssembler();
    void resetAssembler();

    CertVerifier m_cert_verifier;
    std::unique_ptr<Transport> m_transport;
    CoopThread m_listener_thread;
    std::atomic<bool> m_running{false};
    std::atomic<bool> m_connected{false};
    int64_t m_last_received{0};
    ws::MessageAssembler m_assembler;
    BSX_MUTEX m_mtx_send;
    BSX_MUTEX m_mtx_received;
    CircularBuffer m_received = CircularBuffer(32);
};

} // namespace bsx
