/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "network/transport.h"
#include "util/mutex.h"

#include <atomic>
#include <memory>

#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

namespace bsx {

#ifdef __EMSCRIPTEN__
class WsTransport;
#endif

class TlsTransport final : public Transport {
  public:
    TlsTransport(CertVerifier verifier, const TlsOptions &options = {},
                 const ProxyOptions &proxy = {});
    ~TlsTransport() override;

    bool setAddress(const char *host, uint16_t port) override;
    bool connect() override;
    bool close() override;
    bool isActive() override;

    SendResult send(const unsigned char *data, size_t len) override;
    RecvResult tryRecv(uint8_t *buffer, size_t *len, int timeout_millis) override;
    void interrupt() override;

  private:
    bool checkPeerCert(bool chain_valid);
    bool closeLocked();

    CertVerifier m_verifier;
    TlsOptions m_options;
    ProxyOptions m_proxy;
    std::string m_host;
    uint16_t m_port{0};
    std::atomic<bool> m_active{false};
    bool m_setup{false};

    // An ssl context is not safe across threads, and the listener reads while the main loop writes
    BSX_MUTEX m_mtx_ssl;
    mbedtls_net_context m_net;
#ifdef __EMSCRIPTEN__
    // The browser has no sockets, so the records travel over a proxied stream.
    std::shared_ptr<WsTransport> m_stream;
#endif
    mbedtls_ssl_context m_ssl;
    mbedtls_ssl_config m_conf;
    mbedtls_x509_crt m_ca_chain;
};

} // namespace bsx
