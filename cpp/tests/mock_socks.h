/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <mbedtls/net_sockets.h>

#include <atomic>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

namespace mock {

/** A proxy that answers one CONNECT with whatever the test tells it to. */
class SocksServer {
  public:
    unsigned char m_method_version{0x05};
    unsigned char m_method{0x00};
    unsigned char m_reply{0x00};
    unsigned char m_reply_atyp{0x01};
    bool m_truncate_reply{false};
    bool m_stall_greeting{false};
    bool m_stall_reply{false};
    bool m_relay{false};
    std::string m_payload;
    std::vector<unsigned char> m_request;

    bool start(const char *port)
    {
        mbedtls_net_init(&m_listen);
        if (0 != mbedtls_net_bind(&m_listen, "127.0.0.1", port, MBEDTLS_NET_PROTO_TCP)) {
            return false;
        }
        m_running = true;
        m_thread = std::thread(&SocksServer::run, this);
        return true;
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
        mbedtls_net_context client;
        mbedtls_net_init(&client);
        if (0 != mbedtls_net_accept(&m_listen, &client, nullptr, 0, nullptr)) {
            return;
        }

        unsigned char greeting[3];
        if (sizeof(greeting) != readExact(client, greeting, sizeof(greeting))) {
            mbedtls_net_free(&client);
            return;
        }
        if (m_stall_greeting) {
            hold(client);
            return;
        }
        const unsigned char method_reply[2] = {m_method_version, m_method};
        mbedtls_net_send(&client, method_reply, sizeof(method_reply));
        if (0x00 != m_method) {
            mbedtls_net_free(&client);
            return;
        }

        unsigned char head[5];
        if (sizeof(head) != readExact(client, head, sizeof(head))) {
            mbedtls_net_free(&client);
            return;
        }
        // head[4] is the domain length for ATYP 0x03, then the name and the port.
        std::vector<unsigned char> rest(head[4] + 2u);
        if ((int)rest.size() != readExact(client, rest.data(), rest.size())) {
            mbedtls_net_free(&client);
            return;
        }
        m_request.assign(head, head + sizeof(head));
        m_request.insert(m_request.end(), rest.begin(), rest.end());

        if (m_stall_reply) {
            hold(client);
            return;
        }
        std::vector<unsigned char> reply{0x05, m_reply, 0x00, m_reply_atyp};
        if (!m_truncate_reply) {
            if (0x01 == m_reply_atyp) {
                reply.insert(reply.end(), {127, 0, 0, 1});
            } else if (0x03 == m_reply_atyp) {
                reply.push_back(4);
                reply.insert(reply.end(), {'h', 'o', 's', 't'});
            } else {
                reply.insert(reply.end(), 16, 0);
            }
            reply.insert(reply.end(), {0x1f, 0x90});
        }
        mbedtls_net_send(&client, reply.data(), reply.size());
        if (!m_payload.empty()) {
            mbedtls_net_send(&client, (const unsigned char *)m_payload.data(), m_payload.size());
        }
        if (m_relay) {
            relay(client);
            mbedtls_net_free(&client);
            return;
        }
        // Held open so the client sees a truncation rather than a closed socket.
        while (m_running) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        mbedtls_net_free(&client);
    }

    // Open and silent, which is what a timeout has to be measured against: a
    // closed socket would fail the read at once instead.
    void hold(mbedtls_net_context &client)
    {
        while (m_running) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        mbedtls_net_free(&client);
    }

    // Dials the host the request named, so what the target sees is a connection
    // from the proxy and the name never left this process resolved.
    void relay(mbedtls_net_context &client)
    {
        const std::string host((const char *)m_request.data() + 5, m_request[4]);
        const uint16_t port =
            (uint16_t)((m_request[m_request.size() - 2] << 8) | m_request[m_request.size() - 1]);
        mbedtls_net_context target;
        mbedtls_net_init(&target);
        if (0 != mbedtls_net_connect(&target, host.c_str(), std::to_string(port).c_str(),
                                     MBEDTLS_NET_PROTO_TCP)) {
            return;
        }
        unsigned char buf[4096];
        while (m_running) {
            int rv = mbedtls_net_recv_timeout(&client, buf, sizeof(buf), 20);
            if (rv > 0 && 0 >= mbedtls_net_send(&target, buf, (size_t)rv)) {
                break;
            }
            if (rv < 0 && MBEDTLS_ERR_SSL_TIMEOUT != rv) {
                break;
            }
            rv = mbedtls_net_recv_timeout(&target, buf, sizeof(buf), 20);
            if (rv > 0 && 0 >= mbedtls_net_send(&client, buf, (size_t)rv)) {
                break;
            }
            if (rv < 0 && MBEDTLS_ERR_SSL_TIMEOUT != rv) {
                break;
            }
        }
        mbedtls_net_free(&target);
    }

    // Bounded: a client that refuses mid-handshake sends nothing more, and an
    // unbounded read here would outlive the test that started it.
    int readExact(mbedtls_net_context &client, unsigned char *out, size_t len)
    {
        size_t have = 0;
        while (have < len && m_running) {
            int rv = mbedtls_net_recv_timeout(&client, out + have, len - have, 50);
            if (MBEDTLS_ERR_SSL_TIMEOUT == rv) {
                continue;
            }
            if (rv <= 0) {
                return (int)have;
            }
            have += (size_t)rv;
        }
        return (int)have;
    }

    mbedtls_net_context m_listen;
    std::thread m_thread;
    std::atomic<bool> m_running{false};
};

} // namespace mock
