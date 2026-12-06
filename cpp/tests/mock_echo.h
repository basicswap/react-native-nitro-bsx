/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <mbedtls/net_sockets.h>

#include <atomic>
#include <mutex>
#include <string>
#include <thread>

namespace mock {

/** A plain tcp server that echoes each connection in turn until stopped. */
class EchoServer {
  public:
    explicit EchoServer(bool echo = true) : m_echo(echo) {}

    // Sent to each connection as it is accepted; set before start()
    void greet(std::string text) { m_greeting = std::move(text); }

    bool start(const char *port)
    {
        mbedtls_net_init(&m_listen);
        if (0 != mbedtls_net_bind(&m_listen, "127.0.0.1", port, MBEDTLS_NET_PROTO_TCP)) {
            return false;
        }
        m_running = true;
        m_thread = std::thread(&EchoServer::run, this);
        return true;
    }

    // Everything every connection sent, in order
    std::string received() const
    {
        std::lock_guard<std::mutex> lock(m_mtx_received);
        return m_received;
    }

    void stop()
    {
        m_running = false;
        mbedtls_net_free(&m_listen);
        if (m_thread.joinable()) {
            m_thread.join();
        }
    }

  private:
    void run()
    {
        unsigned char buf[512];
        while (m_running) {
            mbedtls_net_context client;
            mbedtls_net_init(&client);
            if (0 != mbedtls_net_accept(&m_listen, &client, nullptr, 0, nullptr)) {
                return;
            }
            for (size_t sent = 0; sent < m_greeting.size();) {
                const int rv =
                    mbedtls_net_send(&client, (const unsigned char *)m_greeting.data() + sent,
                                     m_greeting.size() - sent);
                if (rv <= 0) {
                    break;
                }
                sent += (size_t)rv;
            }
            while (m_running) {
                const int rv = mbedtls_net_recv_timeout(&client, buf, sizeof(buf), 20);
                if (rv == 0) {
                    break;
                }
                if (rv > 0) {
                    std::lock_guard<std::mutex> lock(m_mtx_received);
                    m_received.append((const char *)buf, (size_t)rv);
                }
                if (rv > 0 && m_echo && 0 >= mbedtls_net_send(&client, buf, (size_t)rv)) {
                    break;
                }
                if (rv < 0 && MBEDTLS_ERR_SSL_TIMEOUT != rv) {
                    break;
                }
            }
            mbedtls_net_free(&client);
        }
    }

    mbedtls_net_context m_listen;
    std::thread m_thread;
    std::atomic<bool> m_running{false};
    bool m_echo{true};
    std::string m_greeting;
    mutable std::mutex m_mtx_received;
    std::string m_received;
};

} // namespace mock
