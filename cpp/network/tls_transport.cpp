/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "network/tls_transport.h"

#include "network/socks5.h"

#include "util/log.h"
#include "util/platform.h"
#include "util/rpc.h"
#ifdef __EMSCRIPTEN__
#include "network/ws_transport.h"
#endif

#include <mbedtls/error.h>
#include <psa/crypto.h>

#include <chrono>

#include <cstring>

namespace bsx {

static std::string mbedErr(int rv)
{
    char buf[128];
    mbedtls_strerror(rv, buf, sizeof(buf));
    return std::string(buf);
}

/** Clears only the name mismatch, so the rest of the chain is still judged. */
// The most a read holds the lock waiting for the rest of a record
static const uint32_t LOCKED_READ_MILLIS = 200;

#ifndef __EMSCRIPTEN__
static int dialWithTimeout(mbedtls_net_context &net, const std::string &host,
                           const std::string &port, int timeout_millis)
{
    struct addrinfo hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    struct addrinfo *list{nullptr};
    if (0 != getaddrinfo(host.c_str(), port.c_str(), &hints, &list)) {
        return MBEDTLS_ERR_NET_UNKNOWN_HOST;
    }
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_millis);
    int rv = MBEDTLS_ERR_NET_CONNECT_FAILED;
    for (struct addrinfo *cur = list; cur; cur = cur->ai_next) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                              deadline - std::chrono::steady_clock::now())
                              .count();
        if (left <= 0) {
            break;
        }
        const SOCKET fd = socket(cur->ai_family, cur->ai_socktype, cur->ai_protocol);
        if (!bsx_compat::socket_valid(fd)) {
            rv = MBEDTLS_ERR_NET_SOCKET_FAILED;
            continue;
        }
        if (0 ==
            dc::connect_with_timeout(fd, cur->ai_addr, (socklen_t)cur->ai_addrlen, (int)left)) {
            net.fd = (int)fd;
            rv = 0;
            break;
        }
        bsx_compat::close_socket(fd);
    }
    freeaddrinfo(list);
    return rv;
}
#endif

// mbedtls_net_send writes with write(), which raises SIGPIPE on a socket the peer reset
static int netSend(void *ctx, const unsigned char *buf, size_t len)
{
#if defined(_WIN32) || defined(__EMSCRIPTEN__)
    return mbedtls_net_send(ctx, buf, len);
#else
    const int fd = static_cast<mbedtls_net_context *>(ctx)->fd;
    if (fd < 0) {
        return MBEDTLS_ERR_NET_INVALID_CONTEXT;
    }
    const ssize_t ret = bsx_compat::send_no_sigpipe(fd, buf, len);
    if (ret >= 0) {
        return (int)ret;
    }
    const int e = errno;
    const int flags = fcntl(fd, F_GETFL);
    if (flags >= 0 && (flags & O_NONBLOCK) && (e == EAGAIN || e == EWOULDBLOCK)) {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    if (e == EPIPE || e == ECONNRESET) {
        return MBEDTLS_ERR_NET_CONN_RESET;
    }
    if (e == EINTR) {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    return MBEDTLS_ERR_NET_SEND_FAILED;
#endif
}

#ifdef __EMSCRIPTEN__
// mbedtls bio over the proxied stream.  Zero means "no timeout" to mbedtls, which
// here becomes the connect timeout so a dead proxy cannot hang a thread forever.
static int streamSend(void *ctx, const unsigned char *buf, size_t len)
{
    WsTransport *stream = static_cast<WsTransport *>(ctx);
    if (SendResult::OK != stream->send(buf, len)) {
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return (int)len;
}

static int streamRecvTimeout(void *ctx, unsigned char *buf, size_t len, uint32_t timeout)
{
    WsTransport *stream = static_cast<WsTransport *>(ctx);
    size_t n = len;
    const RecvResult rv =
        stream->tryRecv(buf, &n, 0 == timeout ? CONNECT_TIMEOUT_MILLIS : (int)timeout);
    if (RecvResult::OK == rv) {
        return (int)n;
    }
    return RecvResult::TIMEOUT == rv ? MBEDTLS_ERR_SSL_TIMEOUT : MBEDTLS_ERR_NET_CONN_RESET;
}

static int streamRecv(void *ctx, unsigned char *buf, size_t len)
{
    return streamRecvTimeout(ctx, buf, len, 0);
}
#endif

static int allowNameMismatch(void *, mbedtls_x509_crt *, int depth, uint32_t *flags)
{
    if (0 == depth && flags) {
        *flags &= ~static_cast<uint32_t>(MBEDTLS_X509_BADCERT_CN_MISMATCH);
    }
    return 0;
}

struct HandshakeBio {
    void *ctx;
    mbedtls_ssl_send_t *send;
    mbedtls_ssl_recv_timeout_t *recv_timeout;
    std::chrono::steady_clock::time_point deadline;
};

static int handshakeSend(void *ctx, const unsigned char *buf, size_t len)
{
    const HandshakeBio *bio = static_cast<const HandshakeBio *>(ctx);
    return bio->send(bio->ctx, buf, len);
}

static int handshakeRecvTimeout(void *ctx, unsigned char *buf, size_t len, uint32_t timeout)
{
    const HandshakeBio *bio = static_cast<const HandshakeBio *>(ctx);
    const int64_t left = std::chrono::duration_cast<std::chrono::milliseconds>(
                             bio->deadline - std::chrono::steady_clock::now())
                             .count();
    if (left <= 0) {
        return MBEDTLS_ERR_SSL_TIMEOUT;
    }
    const uint32_t wait = 0 == timeout || (int64_t)timeout > left ? (uint32_t)left : timeout;
    return bio->recv_timeout(bio->ctx, buf, len, wait);
}

TlsTransport::TlsTransport(CertVerifier verifier, const TlsOptions &options,
                           const ProxyOptions &proxy)
    : m_verifier(std::move(verifier)), m_options(options), m_proxy(proxy)
{
    platform_init();
    mbedtls_net_init(&m_net);
    mbedtls_ssl_init(&m_ssl);
    mbedtls_ssl_config_init(&m_conf);
    mbedtls_x509_crt_init(&m_ca_chain);
}

TlsTransport::~TlsTransport()
{
    close();
    mbedtls_ssl_free(&m_ssl);
    mbedtls_ssl_config_free(&m_conf);
    mbedtls_x509_crt_free(&m_ca_chain);
}

bool TlsTransport::setAddress(const char *host, uint16_t port)
{
    m_host = host ? host : "";
    m_port = port;
    return !m_host.empty();
}

bool TlsTransport::checkPeerCert(bool chain_valid)
{
    const mbedtls_x509_crt *peer = mbedtls_ssl_get_peer_cert(&m_ssl);
    if (!peer) {
        LOGE("TlsTransport: %s presented no certificate", m_host.c_str());
        return false;
    }

    // Over the der, so the fingerprint is of the certificate as sent rather than
    // of any re-encoding of it.
    std::vector<unsigned char> fingerprint(32);
    size_t hashed = 0;
    if (PSA_SUCCESS != psa_hash_compute(PSA_ALG_SHA_256, peer->raw.p, peer->raw.len,
                                        fingerprint.data(), fingerprint.size(), &hashed) ||
        fingerprint.size() != hashed) {
        LOGE("TlsTransport: could not hash the certificate");
        return false;
    }

    if (!m_verifier) {
        LOGE("TlsTransport: no certificate verifier, refusing %s", m_host.c_str());
        return false;
    }
    return m_verifier(m_host, m_port, fingerprint, chain_valid);
}

bool TlsTransport::connect()
{
    BSX_SCOPED_LOCK lock(m_mtx_ssl);
    closeLocked();

    int rv = 0;
    if (!m_setup) {
        // The library takes its randomness from psa now, so nothing below works
        // until this has run.
        const psa_status_t ps = psa_crypto_init();
        if (PSA_SUCCESS != ps) {
            LOGE("TlsTransport: psa_crypto_init failed: %d", (int)ps);
            return false;
        }

        rv = mbedtls_ssl_config_defaults(&m_conf, MBEDTLS_SSL_IS_CLIENT,
                                         MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
        if (0 != rv) {
            LOGE("TlsTransport: config failed: %s", mbedErr(rv).c_str());
            return false;
        }

        // Most public electrum servers are self signed, so a required chain check
        // would reject the network. Under NONE and PINNED the pin is what
        // establishes identity, and it is checked before a single byte of
        // application data is sent.
        int authmode = MBEDTLS_SSL_VERIFY_NONE;
        if (VerifyCertsMode::OPTIONAL == m_options.mode) {
            authmode = MBEDTLS_SSL_VERIFY_OPTIONAL;
        } else if (VerifyCertsMode::STRICT == m_options.mode) {
            authmode = MBEDTLS_SSL_VERIFY_REQUIRED;
        }

        if (MBEDTLS_SSL_VERIFY_NONE != authmode) {
            if (m_options.ca_pem.empty()) {
                LOGE("TlsTransport: %s needs trust anchors for %s", m_host.c_str(),
                     verifyCertsModeToString(m_options.mode));
                return false;
            }
            // A failed setup leaves m_setup false, so this can run twice; parse
            // appends, and a second pass would stack duplicate anchors.
            mbedtls_x509_crt_free(&m_ca_chain);
            mbedtls_x509_crt_init(&m_ca_chain);
            // The parser counts the terminator, and rejects the buffer without it.
            rv = mbedtls_x509_crt_parse(
                &m_ca_chain, reinterpret_cast<const unsigned char *>(m_options.ca_pem.c_str()),
                m_options.ca_pem.size() + 1);
            if (0 != rv) {
                LOGE("TlsTransport: %s could not parse trust anchors: %s", m_host.c_str(),
                     mbedErr(rv).c_str());
                return false;
            }
            mbedtls_ssl_conf_ca_chain(&m_conf, &m_ca_chain, nullptr);
            if (!m_options.verify_hostname) {
                mbedtls_ssl_conf_verify(&m_conf, allowNameMismatch, nullptr);
            }
        }

        mbedtls_ssl_conf_authmode(&m_conf, authmode);
        mbedtls_ssl_conf_read_timeout(&m_conf, 0);

        if (0 != (rv = mbedtls_ssl_setup(&m_ssl, &m_conf))) {
            LOGE("TlsTransport: setup failed: %s", mbedErr(rv).c_str());
            return false;
        }
        m_setup = true;
    }

#ifdef __EMSCRIPTEN__
    // The tcp proxy is the only route out of the browser; a socks proxy on top
    // would be its business, so one configured here is not honoured.
    const bool proxied = false;
    m_stream = std::make_shared<WsTransport>();
    m_stream->setAddress(m_host.c_str(), m_port);
    if (!m_stream->connect()) {
        LOGE("TlsTransport: %s:%d connect failed", m_host.c_str(), m_port);
        m_stream.reset();
        return false;
    }
#else
    const bool proxied = m_proxy.inUse();
    const std::string dial_host = proxied ? m_proxy.host : m_host;
    const std::string dial_port = std::to_string(proxied ? m_proxy.port : m_port);
    rv = dialWithTimeout(m_net, dial_host, dial_port, CONNECT_TIMEOUT_MILLIS);
    if (0 != rv) {
        LOGE("TlsTransport: %s:%s connect failed: %s", dial_host.c_str(), dial_port.c_str(),
             mbedErr(rv).c_str());
        return false;
    }
#endif

    // Before the bio is set, so the handshake below runs over the tunnel and
    // still judges the target's certificate rather than the proxy's.
    if (proxied) {
        const Socks5Send send_fn = [this](const unsigned char *data, size_t len) -> int {
            return netSend(&m_net, data, len);
        };
        const Socks5Recv recv_fn = [this](unsigned char *out, size_t len, int millis) -> int {
            return mbedtls_net_recv_timeout(&m_net, out, len, (uint32_t)millis);
        };
        std::string str_error;
        if (!socks5Connect(send_fn, recv_fn, m_host, m_port, m_proxy.greeting_timeout_millis,
                           m_proxy.connect_timeout_millis, str_error)) {
            LOGE("TlsTransport: proxy could not reach %s:%d: %s", m_host.c_str(), m_port,
                 str_error.c_str());
            mbedtls_net_free(&m_net);
            return false;
        }
    }

    if (0 != (rv = mbedtls_ssl_set_hostname(&m_ssl, m_host.c_str()))) {
        LOGE("TlsTransport: set_hostname failed: %s", mbedErr(rv).c_str());
        return false;
    }
#ifdef __EMSCRIPTEN__
    HandshakeBio bio{m_stream.get(), streamSend, streamRecvTimeout, {}};
#else
    HandshakeBio bio{&m_net, netSend, mbedtls_net_recv_timeout, {}};
#endif
    bio.deadline = std::chrono::steady_clock::now() +
                   std::chrono::milliseconds(m_options.handshake_timeout_millis);
    mbedtls_ssl_set_bio(&m_ssl, &bio, handshakeSend, nullptr, handshakeRecvTimeout);
    mbedtls_ssl_conf_read_timeout(&m_conf, CONNECT_TIMEOUT_MILLIS);
    while (0 != (rv = mbedtls_ssl_handshake(&m_ssl))) {
        if (rv != MBEDTLS_ERR_SSL_WANT_READ && rv != MBEDTLS_ERR_SSL_WANT_WRITE) {
            break;
        }
    }
#ifdef __EMSCRIPTEN__
    mbedtls_ssl_set_bio(&m_ssl, m_stream.get(), streamSend, streamRecv, streamRecvTimeout);
#else
    mbedtls_ssl_set_bio(&m_ssl, &m_net, netSend, mbedtls_net_recv, mbedtls_net_recv_timeout);
#endif
    mbedtls_ssl_conf_read_timeout(&m_conf, 0);
    if (0 != rv) {
        LOGE("TlsTransport: %s handshake failed: %s", m_host.c_str(), mbedErr(rv).c_str());
        closeLocked();
        return false;
    }

    // Zero from get_verify_result means "nothing failed", which under VERIFY_NONE
    // means nothing ran. Only a mode that actually checked may report a chain.
    const bool checked =
        VerifyCertsMode::OPTIONAL == m_options.mode || VerifyCertsMode::STRICT == m_options.mode;
    const bool chain_valid = checked && 0 == mbedtls_ssl_get_verify_result(&m_ssl);

    if (VerifyCertsMode::NONE != m_options.mode && !checkPeerCert(chain_valid)) {
        LOGE("TlsTransport: %s:%d certificate refused", m_host.c_str(), m_port);
        closeLocked();
        return false;
    }

    m_active = true;
    return true;
}

bool TlsTransport::close()
{
    BSX_SCOPED_LOCK lock(m_mtx_ssl);
    return closeLocked();
}

bool TlsTransport::closeLocked()
{
    if (m_active) {
        mbedtls_ssl_close_notify(&m_ssl);
    }
    mbedtls_net_free(&m_net);
#ifdef __EMSCRIPTEN__
    if (m_stream) {
        m_stream->close();
        m_stream.reset();
    }
#endif
    if (m_setup) {
        mbedtls_ssl_session_reset(&m_ssl);
    }
    m_active = false;
    return true;
}

bool TlsTransport::isActive() { return m_active; }

void TlsTransport::interrupt()
{
#ifndef __EMSCRIPTEN__
    BSX_SCOPED_LOCK lock(m_mtx_ssl);
    if (m_net.fd >= 0) {
        ::shutdown((SOCKET)m_net.fd, SHUT_RDWR);
    }
#endif
}

SendResult TlsTransport::send(const unsigned char *data, size_t len)
{
    BSX_SCOPED_LOCK lock(m_mtx_ssl);
    if (!m_active) {
        return SendResult::FAILED;
    }
    size_t sent = 0;
    while (sent < len) {
        const int rv = mbedtls_ssl_write(&m_ssl, data + sent, len - sent);
        if (rv > 0) {
            sent += static_cast<size_t>(rv);
            continue;
        }
        if (rv == MBEDTLS_ERR_SSL_WANT_READ || rv == MBEDTLS_ERR_SSL_WANT_WRITE) {
            continue;
        }
        LOGW("TlsTransport: %s write failed: %s", m_host.c_str(), mbedErr(rv).c_str());
        closeLocked();
        return SendResult::FAILED;
    }
    return SendResult::OK;
}

RecvResult TlsTransport::tryRecv(uint8_t *buffer, size_t *len, int timeout_millis)
{
    if (!len) {
        return RecvResult::FAILED;
    }
    int fd{-1};
#ifdef __EMSCRIPTEN__
    std::shared_ptr<WsTransport> stream;
#endif
    {
        BSX_SCOPED_LOCK lock(m_mtx_ssl);
        if (!m_active) {
            return RecvResult::FAILED;
        }
        if (0 == mbedtls_ssl_check_pending(&m_ssl)) {
            fd = m_net.fd;
#ifdef __EMSCRIPTEN__
            stream = m_stream;
#endif
        }
    }
    // Waits unlocked so a send is never held up by an idle connection
#ifdef __EMSCRIPTEN__
    if (stream && !stream->waitReadable(timeout_millis)) {
        *len = 0;
        return stream->isActive() ? RecvResult::TIMEOUT : RecvResult::FAILED;
    }
#else
    if (fd >= 0) {
        struct pollfd pfd;
        pfd.fd = (SOCKET)fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (::poll(&pfd, 1, timeout_millis) <= 0) {
            *len = 0;
            return RecvResult::TIMEOUT;
        }
    }
#endif

    BSX_SCOPED_LOCK lock(m_mtx_ssl);
    if (!m_active) {
        return RecvResult::FAILED;
    }
    mbedtls_ssl_conf_read_timeout(&m_conf, LOCKED_READ_MILLIS);
    const int rv = mbedtls_ssl_read(&m_ssl, buffer, *len);
    if (rv > 0) {
        *len = static_cast<size_t>(rv);
        return RecvResult::OK;
    }
    *len = 0;
    // A tls 1.3 server sends its session ticket after the handshake, mid-stream.
    if (rv == MBEDTLS_ERR_SSL_TIMEOUT || rv == MBEDTLS_ERR_SSL_WANT_READ ||
        rv == MBEDTLS_ERR_SSL_WANT_WRITE || rv == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
        return RecvResult::TIMEOUT;
    }
    // Zero is the peer closing without a close notify.  Anything else leaves the
    // context unusable for reading, so it is closed here rather than read again.
    if (0 != rv && MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY != rv) {
        LOGW("TlsTransport: %s read failed: %s", m_host.c_str(), mbedErr(rv).c_str());
    }
    closeLocked();
    return RecvResult::FAILED;
}

} // namespace bsx
