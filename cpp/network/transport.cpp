/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "network/transport.h"

#include "network/socks5.h"
#include "network/tls_transport.h"
#ifdef __EMSCRIPTEN__
#include "network/ws_transport.h"
#endif
#include "util/log.h"
#include "util/mutex.h"
#include "util/rpc.h"

#include <atomic>

namespace bsx {

class TcpTransport final : public Transport {
  public:
    explicit TcpTransport(const ProxyOptions &proxy) : m_proxy(proxy) {}

    bool setAddress(const char *host, uint16_t port) override
    {
        m_host = host;
        m_port = port;
        BSX_SCOPED_LOCK lock(m_mtx);
        if (m_proxy.inUse()) {
            return m_client.set_address(m_proxy.host.c_str(), m_proxy.port);
        }
        return m_client.set_address(host, port);
    }

    bool connect() override
    {
        {
            BSX_SCOPED_LOCK lock(m_mtx);
            if (!m_client.connect(CONNECT_TIMEOUT_MILLIS)) {
                return false;
            }
            m_active = true;
        }
        if (!m_proxy.inUse()) {
            return true;
        }
        // Unlocked: the handshake sends and receives through this transport
        std::string str_error;
        if (!socks5Connect(*this, m_host, m_port, m_proxy.greeting_timeout_millis,
                           m_proxy.connect_timeout_millis, str_error)) {
            LOGE("TcpTransport: proxy could not reach %s:%d: %s", m_host.c_str(), m_port,
                 str_error.c_str());
            close();
            return false;
        }
        return true;
    }

    bool close() override
    {
        BSX_SCOPED_LOCK lock(m_mtx);
        m_active = false;
        return m_client.close();
    }

    bool isActive() override { return m_active; }

    SendResult send(const unsigned char *data, size_t len) override
    {
        BSX_SCOPED_LOCK lock(m_mtx);
        const bool sent = m_client.send(data, len) == dc::RET_SEND_SUCCESS;
        m_active = m_client.is_active();
        return sent ? SendResult::OK : SendResult::FAILED;
    }
    void interrupt() override
    {
        BSX_SCOPED_LOCK lock(m_mtx);
        if (m_client.is_active()) {
            ::shutdown(m_client.connection_info().socket_id, SHUT_RDWR);
        }
    }

    RecvResult tryRecv(uint8_t *buffer, size_t *len, int timeout_millis) override
    {
        SOCKET fd;
        {
            BSX_SCOPED_LOCK lock(m_mtx);
            fd = m_client.connection_info().socket_id;
        }
        // Waits unlocked so a send is never held up by an idle connection
        struct pollfd pfd{fd, POLLRDNORM, 0};
        if (::poll(&pfd, 1, timeout_millis) <= 0 || !(pfd.revents & POLLRDNORM)) {
            return RecvResult::TIMEOUT;
        }
        BSX_SCOPED_LOCK lock(m_mtx);
        if (m_client.connection_info().socket_id != fd) {
            return RecvResult::FAILED;
        }
        const dc::ret_recv rv = m_client.recv(buffer, len);
        m_active = m_client.is_active();
        switch (rv) {
            case dc::RET_RECV_SUCCESS:
                return RecvResult::OK;
            // A closed connection is not an error, but the transport is done either
            // way: it has closed itself, and the listener reconnects on both.
            default:
                return RecvResult::FAILED;
        }
    }

  private:
    BSX_MUTEX m_mtx;
    dc::tcp_client m_client GUARDED_BY(m_mtx);
    std::atomic<bool> m_active{false};
    ProxyOptions m_proxy;
    std::string m_host;
    uint16_t m_port{0};
};

bool verifyCertsModeFromString(const std::string &name, VerifyCertsMode &mode_out)
{
    if (name == "none") {
        mode_out = VerifyCertsMode::NONE;
    } else if (name == "pinned") {
        mode_out = VerifyCertsMode::PINNED;
    } else if (name == "optional") {
        mode_out = VerifyCertsMode::OPTIONAL;
    } else if (name == "strict") {
        mode_out = VerifyCertsMode::STRICT;
    } else {
        return false;
    }
    return true;
}

const char *verifyCertsModeToString(VerifyCertsMode mode)
{
    switch (mode) {
        case VerifyCertsMode::NONE:
            return "none";
        case VerifyCertsMode::PINNED:
            return "pinned";
        case VerifyCertsMode::OPTIONAL:
            return "optional";
        case VerifyCertsMode::STRICT:
            return "strict";
    }
    return "?";
}

std::unique_ptr<Transport> makeTransport(const std::string &protocol, CertVerifier verifier,
                                         const TlsOptions &tls_options, const ProxyOptions &proxy)
{
    if (protocol == "tcp") {
#ifdef __EMSCRIPTEN__
        // The browser has no sockets; a proxy opens the tcp connection.  A socks
        // proxy would be the tcp proxy's business, so none is taken here.
        return std::make_unique<WsTransport>();
#else
        return std::make_unique<TcpTransport>(proxy);
#endif
    }
    if (protocol == "ssl") {
        return std::make_unique<TlsTransport>(std::move(verifier), tls_options, proxy);
    }
    return nullptr;
}

} // namespace bsx
