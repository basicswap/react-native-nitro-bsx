/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ssl_ticket.h>
#include <mbedtls/x509_crt.h>

#include <psa/crypto.h>

#include <atomic>
#include <string>
#include <thread>
#include <vector>

namespace mock {

/**
 * A tls server good enough to handshake and echo one line.
 *
 * Its certificate is generated per run rather than committed: a private key in
 * the tree is a thing to explain forever, even a test one.
 */
class TlsServer {
  public:
    /** Serve tls 1.3 and send a session ticket once the handshake is done. */
    bool m_tls13_tickets{false};
    /** Echo until the client closes, not just the first read. */
    bool m_echo_all{false};

    bool start(const char *port)
    {
        mbedtls_pk_init(&m_key);
        mbedtls_x509_crt_init(&m_cert);
        mbedtls_net_init(&m_listen);
        mbedtls_ssl_ticket_init(&m_ticket_ctx);

        if (PSA_SUCCESS != psa_crypto_init()) {
            return false;
        }
        if (m_tls13_tickets && 0 != mbedtls_ssl_ticket_setup(&m_ticket_ctx, PSA_ALG_GCM,
                                                             PSA_KEY_TYPE_AES, 128, 86400)) {
            return false;
        }
        if (!makeSelfSigned()) {
            return false;
        }
        if (0 != mbedtls_net_bind(&m_listen, "127.0.0.1", port, MBEDTLS_NET_PROTO_TCP)) {
            return false;
        }
        m_running = true;
        m_thread = std::thread(&TlsServer::run, this);
        return true;
    }

    void stop()
    {
        m_running = false;
        mbedtls_net_free(&m_listen);
        if (m_thread.joinable()) {
            m_thread.join();
        }
        mbedtls_x509_crt_free(&m_cert);
        mbedtls_pk_free(&m_key);
        mbedtls_ssl_ticket_free(&m_ticket_ctx);
        psa_destroy_key(m_key_id);
    }

    /** sha256 of the der, which is what the transport should report. */
    std::vector<unsigned char> fingerprint() const
    {
        std::vector<unsigned char> out(32);
        size_t hashed = 0;
        psa_hash_compute(PSA_ALG_SHA_256, m_cert.raw.p, m_cert.raw.len, out.data(), out.size(),
                         &hashed);
        return out;
    }

    /** The certificate as trust anchors would be supplied in config. */
    const std::string &pem() const { return m_pem; }

  private:
    bool makeSelfSigned()
    {
        psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_set_key_type(&attributes, PSA_KEY_TYPE_RSA_KEY_PAIR);
        psa_set_key_bits(&attributes, 2048);
        psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH |
                                                 PSA_KEY_USAGE_EXPORT);
        psa_set_key_algorithm(&attributes, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256));
        if (PSA_SUCCESS != psa_generate_key(&attributes, &m_key_id)) {
            return false;
        }
        if (0 != mbedtls_pk_copy_from_psa(m_key_id, &m_key)) {
            return false;
        }

        mbedtls_x509write_cert crt;
        mbedtls_x509write_crt_init(&crt);
        const unsigned char serial[] = {1};

        bool ok = false;
        unsigned char der[4096];
        do {
            mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
            mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
            mbedtls_x509write_crt_set_subject_key(&crt, &m_key);
            mbedtls_x509write_crt_set_issuer_key(&crt, &m_key);
            // CA:TRUE so it can serve as its own trust anchor, which is what
            // openssl req -x509 produces and what the public servers present.
            if (0 != mbedtls_x509write_crt_set_basic_constraints(&crt, 1, -1) ||
                0 != mbedtls_x509write_crt_set_subject_name(&crt, "CN=127.0.0.1") ||
                0 != mbedtls_x509write_crt_set_issuer_name(&crt, "CN=127.0.0.1") ||
                0 != mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial)) ||
                0 != mbedtls_x509write_crt_set_validity(&crt, "20200101000000", "20400101000000")) {
                break;
            }
            const int len = mbedtls_x509write_crt_der(&crt, der, sizeof(der));
            if (len < 0) {
                break;
            }
            // der() writes to the end of the buffer.
            if (0 != mbedtls_x509_crt_parse_der(&m_cert, der + sizeof(der) - len,
                                                static_cast<size_t>(len))) {
                break;
            }
            unsigned char pem_buf[8192];
            if (0 != mbedtls_x509write_crt_pem(&crt, pem_buf, sizeof(pem_buf))) {
                break;
            }
            m_pem = reinterpret_cast<const char *>(pem_buf);
            ok = true;
        } while (false);

        mbedtls_x509write_crt_free(&crt);
        return ok;
    }

    void run()
    {
        while (m_running) {
            mbedtls_net_context client;
            mbedtls_net_init(&client);
            if (0 != mbedtls_net_accept(&m_listen, &client, nullptr, 0, nullptr)) {
                mbedtls_net_free(&client);
                continue;
            }

            mbedtls_ssl_context ssl;
            mbedtls_ssl_config conf;
            mbedtls_ssl_init(&ssl);
            mbedtls_ssl_config_init(&conf);

            if (0 == mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER,
                                                 MBEDTLS_SSL_TRANSPORT_STREAM,
                                                 MBEDTLS_SSL_PRESET_DEFAULT)) {
                mbedtls_ssl_conf_own_cert(&conf, &m_cert, &m_key);
                if (m_tls13_tickets) {
                    mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);
                    mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);
                    mbedtls_ssl_conf_session_tickets_cb(&conf, mbedtls_ssl_ticket_write,
                                                        mbedtls_ssl_ticket_parse, &m_ticket_ctx);
                    mbedtls_ssl_conf_new_session_tickets(&conf, 1);
                }
                if (0 == mbedtls_ssl_setup(&ssl, &conf)) {
                    mbedtls_ssl_set_bio(&ssl, &client, mbedtls_net_send, mbedtls_net_recv, nullptr);
                    int rv;
                    while ((rv = mbedtls_ssl_handshake(&ssl)) != 0) {
                        if (rv != MBEDTLS_ERR_SSL_WANT_READ && rv != MBEDTLS_ERR_SSL_WANT_WRITE) {
                            break;
                        }
                    }
                    if (rv == 0) {
                        unsigned char buf[512];
                        int got;
                        do {
                            got = mbedtls_ssl_read(&ssl, buf, sizeof(buf));
                            if (got > 0) {
                                mbedtls_ssl_write(&ssl, buf, static_cast<size_t>(got));
                            }
                        } while (m_echo_all && got > 0);
                        mbedtls_ssl_close_notify(&ssl);
                    }
                }
            }
            mbedtls_ssl_free(&ssl);
            mbedtls_ssl_config_free(&conf);
            mbedtls_net_free(&client);
        }
    }

    std::atomic<bool> m_running{false};
    std::thread m_thread;
    mbedtls_net_context m_listen;
    mbedtls_ssl_ticket_context m_ticket_ctx;
    mbedtls_svc_key_id_t m_key_id = MBEDTLS_SVC_KEY_ID_INIT;
    mbedtls_pk_context m_key;
    mbedtls_x509_crt m_cert;
    std::string m_pem;
};

} // namespace mock
