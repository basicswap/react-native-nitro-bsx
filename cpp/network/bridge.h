/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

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
class Bridge : public TimeBase {
  public:
    int finalise();
    int connect();
    int send(const std::vector<unsigned char> &msg);
    bool isConnected() const { return m_connected; }
    bool hasReceived();
    bool popReceived(std::vector<unsigned char> &msg);
    void setCertVerifier(CertVerifier verifier) { m_cert_verifier = std::move(verifier); }
    void setProxy(const ProxyOptions &proxy) { m_proxy = proxy; }
    // Called on a change only, from whichever thread made it.
    void setStateCallback(std::function<void(bool)> cb) { m_on_state = std::move(cb); }

    std::string m_host{"127.0.0.1"};
    int m_port{9002};
    bool m_use_ssl{false};
    TlsOptions m_tls_options;
    ProxyOptions m_proxy;
    int64_t m_last_connection_attempt{0};
    int64_t m_last_handshake{0};
    std::atomic<int> m_state{0};

  private:
    void listener();
    void setConnected(bool connected);
    int sendFrame(int opcode, const unsigned char *payload, size_t len);
    // 0, or 1 when a close frame ends the connection.
    int drainAssembler();
    void resetAssembler();

    CertVerifier m_cert_verifier;
    std::function<void(bool)> m_on_state;
    std::unique_ptr<Transport> m_transport;
    CoopThread m_listener_thread;
    std::atomic<bool> m_running{false};
    std::atomic<bool> m_connected{false};
    ws::MessageAssembler m_assembler;
    BSX_MUTEX m_mtx_send;
    BSX_MUTEX m_mtx_received;
    CircularBuffer m_received = CircularBuffer(32);
};

} // namespace bsx
