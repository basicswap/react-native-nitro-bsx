/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "mock_echo.h"
#include "mock_socks.h"
#include "mock_tls.h"
#include "network/ca_roots.h"
#include "network/pem.h"
#include "network/transport.h"
#include "util/log.h"
#include "util/rpc.h"

#include <mbedtls/x509_crt.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

MunitResult test_tls_through_proxy(const MunitParameter params[], void *data)
{
    mock::TlsServer server;
    munit_assert(server.start("15051"));
    mock::SocksServer proxy;
    proxy.m_relay = true;
    munit_assert(proxy.start("15052"));

    std::vector<unsigned char> seen;
    std::string seen_host;
    auto accept = [&](const std::string &host, uint16_t, const std::vector<unsigned char> &fp,
                      bool) {
        seen_host = host;
        seen = fp;
        return true;
    };

    bsx::ProxyOptions via;
    via.host = "127.0.0.1";
    via.port = 15052;
    auto transport = bsx::makeTransport("ssl", accept, {}, via);
    munit_assert(transport != nullptr);
    munit_assert(transport->setAddress("localhost", 15051));
    munit_assert(transport->connect());
    munit_assert(transport->isActive());

    // The certificate judged is the target's, not the proxy's, and it is judged
    // under the name asked for rather than the one dialled.
    munit_assert(seen == server.fingerprint());
    munit_assert_string_equal(seen_host.c_str(), "localhost");

    // The proxy was asked for a name: nothing resolved it before it was sent,
    // and an empty request would mean the transport had dialled past it.
    munit_assert(proxy.m_request.size() > 5);
    const std::string requested((const char *)proxy.m_request.data() + 5, proxy.m_request[4]);
    munit_assert_string_equal(requested.c_str(), "localhost");

    const std::string line = "through\n";
    munit_assert(bsx::SendResult::OK ==
                 transport->send((const unsigned char *)line.data(), line.size()));
    uint8_t buf[64];
    size_t len = sizeof(buf);
    bsx::RecvResult rv = bsx::RecvResult::TIMEOUT;
    for (int i = 0; i < 100 && rv == bsx::RecvResult::TIMEOUT; i++) {
        len = sizeof(buf);
        rv = transport->tryRecv(buf, &len, 100);
    }
    munit_assert(bsx::RecvResult::OK == rv);
    munit_assert(len == line.size());
    munit_assert(0 == memcmp(buf, line.data(), len));

    transport->close();
    proxy.stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_tls_proxy_refused(const MunitParameter params[], void *data)
{
    mock::SocksServer proxy;
    proxy.m_reply = 0x05;
    munit_assert(proxy.start("15053"));

    auto accept = [](const std::string &, uint16_t, const std::vector<unsigned char> &, bool) {
        return true;
    };
    bsx::ProxyOptions via;
    via.host = "127.0.0.1";
    via.port = 15053;
    auto transport = bsx::makeTransport("ssl", accept, {}, via);
    munit_assert(transport->setAddress("localhost", 15051));
    // Fails closed: a refusing proxy is never a direct connection.
    munit_assert(false == transport->connect());
    munit_assert(false == transport->isActive());

    proxy.stop();
    return MUNIT_OK;
}

MunitResult test_tls_transport(const MunitParameter params[], void *data)
{
    mock::TlsServer server;
    munit_assert(server.start("15044"));

    const std::vector<unsigned char> expected = server.fingerprint();

    // What the transport reports is what the server actually presented.
    std::vector<unsigned char> seen;
    bool seen_chain_valid{true};
    auto accept = [&seen, &seen_chain_valid](const std::string &, uint16_t,
                                             const std::vector<unsigned char> &fingerprint,
                                             bool chain_valid) {
        seen = fingerprint;
        seen_chain_valid = chain_valid;
        return true;
    };

    auto transport = bsx::makeTransport("ssl", accept);
    munit_assert(transport != nullptr);
    munit_assert(transport->setAddress("127.0.0.1", 15044));
    munit_assert(transport->connect());
    munit_assert(transport->isActive());
    munit_assert(seen == expected);
    // The default mode validates no chain, so it must not report one: zero from
    // get_verify_result means nothing failed, which here means nothing ran.
    munit_assert(false == seen_chain_valid);

    const std::string line = "hello\n";
    munit_assert(bsx::SendResult::OK ==
                 transport->send((const unsigned char *)line.data(), line.size()));

    uint8_t buf[64];
    size_t len = sizeof(buf);
    bsx::RecvResult rv = bsx::RecvResult::TIMEOUT;
    for (int i = 0; i < 50 && rv == bsx::RecvResult::TIMEOUT; i++) {
        len = sizeof(buf);
        rv = transport->tryRecv(buf, &len, 100);
    }
    munit_assert(bsx::RecvResult::OK == rv);
    munit_assert(len == line.size());
    munit_assert(0 == memcmp(buf, line.data(), len));

    transport->close();
    munit_assert(!transport->isActive());

    // A refused certificate fails the connection rather than merely logging:
    // this is the whole point of pinning.
    auto refuse = [](const std::string &, uint16_t, const std::vector<unsigned char> &, bool) {
        return false;
    };
    auto refused = bsx::makeTransport("ssl", refuse);
    munit_assert(refused->setAddress("127.0.0.1", 15044));
    munit_assert(false == refused->connect());
    munit_assert(false == refused->isActive());

    // No verifier at all is refused too, so a caller cannot get an unchecked
    // connection by forgetting to pass one.
    auto unchecked = bsx::makeTransport("ssl");
    munit_assert(unchecked->setAddress("127.0.0.1", 15044));
    munit_assert(false == unchecked->connect());

    server.stop();
    return MUNIT_OK;
}

/**
 * A lost connection has to leave the transport inactive.
 *
 * The listener stops reading on a failure and update() reconnects on isActive()
 * being false, so a transport that reports a failure and stays active is read
 * again immediately, for as long as nothing else intervenes.
 */
MunitResult test_tls_disconnect(const MunitParameter params[], void *data)
{
    mock::TlsServer server;
    munit_assert(server.start("15045"));

    auto accept = [](const std::string &, uint16_t, const std::vector<unsigned char> &, bool) {
        return true;
    };
    auto transport = bsx::makeTransport("ssl", accept);
    munit_assert(transport->setAddress("127.0.0.1", 15045));
    munit_assert(transport->connect());

    // The mock closes the connection once it has echoed the line back.
    const std::string line = "hello\n";
    munit_assert(bsx::SendResult::OK ==
                 transport->send((const unsigned char *)line.data(), line.size()));

    uint8_t buf[64];
    bsx::RecvResult rv = bsx::RecvResult::TIMEOUT;
    for (int i = 0; i < 100 && rv != bsx::RecvResult::FAILED; i++) {
        size_t len = sizeof(buf);
        rv = transport->tryRecv(buf, &len, 100);
    }
    munit_assert(bsx::RecvResult::FAILED == rv);
    munit_assert(false == transport->isActive());

    server.stop();
    return MUNIT_OK;
}

/**
 * Each mode has to differ from the others in what it accepts.
 *
 * The distinction that matters is what happens when the chain cannot be
 * validated: optional falls back to the pin, strict refuses.
 */
MunitResult test_tls_verify_modes(const MunitParameter params[], void *data)
{
    mock::TlsServer server;
    munit_assert(server.start("15046"));

    bool chain_seen{false};
    auto accept = [&chain_seen](const std::string &, uint16_t, const std::vector<unsigned char> &,
                                bool chain_valid) {
        chain_seen = chain_valid;
        return true;
    };

    auto connect = [&](bsx::VerifyCertsMode mode, const std::string &ca_pem, bool with_verifier) {
        bsx::TlsOptions options;
        options.mode = mode;
        options.ca_pem = ca_pem;
        auto t = bsx::makeTransport("ssl", with_verifier ? accept : bsx::CertVerifier(), options);
        munit_assert(t != nullptr);
        munit_assert(t->setAddress("127.0.0.1", 15046));
        const bool ok = t->connect();
        t->close();
        return ok;
    };

    // Asking for a chain check without anchors is a configuration mistake, and
    // silently degrading to a pin would hide it.
    munit_assert(false == connect(bsx::VerifyCertsMode::STRICT, "", true));
    munit_assert(false == connect(bsx::VerifyCertsMode::OPTIONAL, "", true));

    // Strict against a server the anchors do vouch for.
    chain_seen = false;
    munit_assert(true == connect(bsx::VerifyCertsMode::STRICT, server.pem(), true));
    munit_assert(true == chain_seen);

    // Optional reports the same when the chain validates.
    chain_seen = false;
    munit_assert(true == connect(bsx::VerifyCertsMode::OPTIONAL, server.pem(), true));
    munit_assert(true == chain_seen);

    // A different anchor vouches for nothing: strict refuses, optional connects
    // and hands the pin an honest false.
    mock::TlsServer other;
    munit_assert(other.start("15047"));
    const std::string other_pem = other.pem();
    munit_assert(false == connect(bsx::VerifyCertsMode::STRICT, other.pem(), true));
    chain_seen = true;
    munit_assert(true == connect(bsx::VerifyCertsMode::OPTIONAL, other.pem(), true));
    munit_assert(false == chain_seen);
    other.stop();

    // None skips the verifier entirely, so it connects without one.
    munit_assert(true == connect(bsx::VerifyCertsMode::NONE, "", false));

    // The certificate names 127.0.0.1, so reaching the same server by another
    // name is a mismatch. The chain is still judged: only the name is waived.
    auto connect_named = [&](const char *host, bool verify_hostname, const std::string &ca_pem) {
        bsx::TlsOptions options;
        options.mode = bsx::VerifyCertsMode::STRICT;
        options.ca_pem = ca_pem;
        options.verify_hostname = verify_hostname;
        auto t = bsx::makeTransport("ssl", accept, options);
        munit_assert(t->setAddress(host, 15046));
        const bool ok = t->connect();
        t->close();
        return ok;
    };
    munit_assert(false == connect_named("localhost", true, server.pem()));
    munit_assert(true == connect_named("localhost", false, server.pem()));
    // Waiving the name must not waive the anchors.
    munit_assert(false == connect_named("localhost", false, other_pem));

    munit_assert(bsx::verifyCertsModeToString(bsx::VerifyCertsMode::STRICT) ==
                 std::string("strict"));
    bsx::VerifyCertsMode parsed{bsx::VerifyCertsMode::NONE};
    munit_assert(bsx::verifyCertsModeFromString("optional", parsed));
    munit_assert(bsx::VerifyCertsMode::OPTIONAL == parsed);
    munit_assert(false == bsx::verifyCertsModeFromString("Strict", parsed));
    munit_assert(false == bsx::verifyCertsModeFromString("", parsed));

    server.stop();
    return MUNIT_OK;
}

/**
 * The bundled roots have to be usable, and be the ones intended.
 *
 * A bad paste would otherwise surface as a server that cannot be validated,
 * which reads as the server's fault rather than ours.
 */
MunitResult test_tls_ca_roots(const MunitParameter params[], void *data)
{
    const char *pem = bsx::isrgRoots();
    munit_assert(pem != nullptr);

    mbedtls_x509_crt chain;
    mbedtls_x509_crt_init(&chain);
    munit_assert(0 ==
                 mbedtls_x509_crt_parse(&chain, (const unsigned char *)pem, std::strlen(pem) + 1));

    std::vector<std::string> subjects;
    for (const mbedtls_x509_crt *c = &chain; c != nullptr; c = c->next) {
        char buf[256];
        munit_assert(mbedtls_x509_dn_gets(buf, sizeof(buf), &c->subject) > 0);
        subjects.push_back(buf);
        // A trust anchor mbedtls will not accept is worse than none: it fails at
        // a connection rather than here.
        munit_assert(c->MBEDTLS_PRIVATE(ca_istrue) != 0);
    }
    mbedtls_x509_crt_free(&chain);

    munit_assert(4 == subjects.size());
    for (const char *want : {"ISRG Root X1", "ISRG Root X2", "Root YR", "Root YE"}) {
        bool found = false;
        for (const auto &s : subjects) {
            found = found || s.find(want) != std::string::npos;
        }
        munit_assert(found);
    }

    return MUNIT_OK;
}

/**
 * A certificate whose line breaks were lost still has to work.
 *
 * mbedtls needs exactly two newlines - after the begin marker and before the end
 * one - and rejects a fully joined pem, which is the shape one arrives in when
 * it has been through a web page or a chat message.
 */
MunitResult test_pem_normalise(const MunitParameter params[], void *data)
{
    const std::string good = bsx::isrgRoots();
    std::string out, str_error;

    // Every newline gone: what mbedtls refuses and a paste commonly produces.
    std::string joined;
    for (char c : good) {
        if (c != '\n' && c != '\r') {
            joined += c;
        }
    }
    munit_assert(0 == bsx::normalisePem(joined, out, str_error));
    munit_assert(out.find("-----BEGIN CERTIFICATE-----\n") != std::string::npos);

    // The markers keep their own space: stripping every whitespace instead welds
    // them into -----BEGINCERTIFICATE----- and nothing recognises that.
    std::string welded;
    for (char c : good) {
        if (!std::isspace(static_cast<unsigned char>(c))) {
            welded += c;
        }
    }
    munit_assert(0 != bsx::normalisePem(welded, out, str_error));
    munit_assert(0 == bsx::normalisePem(joined, out, str_error));

    // The four roots survive as four, so a chain is not silently truncated.
    size_t found{0}, at{0};
    while ((at = out.find("-----BEGIN CERTIFICATE-----", at)) != std::string::npos) {
        ++found;
        ++at;
    }
    munit_assert(4 == found);

    // The repaired form is what the parser has to accept, which is the point.
    mbedtls_x509_crt chain;
    mbedtls_x509_crt_init(&chain);
    munit_assert(
        0 == mbedtls_x509_crt_parse(&chain, (const unsigned char *)out.c_str(), out.size() + 1));
    mbedtls_x509_crt_free(&chain);

    // Already well formed: still accepted, and still parses.
    std::string again;
    munit_assert(0 == bsx::normalisePem(good, again, str_error));
    munit_assert(again == out);

    // Not a certificate, however well shaped.
    munit_assert(0 != bsx::normalisePem("", out, str_error));
    munit_assert(0 != bsx::normalisePem("hello", out, str_error));
    munit_assert(0 != bsx::normalisePem("-----BEGIN CERTIFICATE-----\nzz\n", out, str_error));
    munit_assert(0 !=
                 bsx::normalisePem("-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n",
                                   out, str_error));
    // Base64 that is not a certificate must not pass for one.
    munit_assert(
        0 != bsx::normalisePem("-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n",
                               out, str_error));

    return MUNIT_OK;
}

// mbedtls reports the post-handshake ticket to the caller as an error code.
MunitResult test_tls_session_ticket(const MunitParameter params[], void *data)
{
    mock::TlsServer server;
    server.m_tls13_tickets = true;
    munit_assert(server.start("15048"));

    auto accept = [](const std::string &, uint16_t, const std::vector<unsigned char> &, bool) {
        return true;
    };
    auto transport = bsx::makeTransport("ssl", accept);
    munit_assert(transport != nullptr);
    munit_assert(transport->setAddress("127.0.0.1", 15048));
    munit_assert(transport->connect());

    const std::string line = "ticket\n";
    munit_assert(bsx::SendResult::OK ==
                 transport->send((const unsigned char *)line.data(), line.size()));

    uint8_t buf[64];
    size_t len = sizeof(buf);
    bsx::RecvResult rv = bsx::RecvResult::TIMEOUT;
    for (int i = 0; i < 100 && rv == bsx::RecvResult::TIMEOUT; i++) {
        len = sizeof(buf);
        rv = transport->tryRecv(buf, &len, 100);
    }
    munit_assert(bsx::RecvResult::OK == rv);
    munit_assert(len == line.size());
    munit_assert(0 == memcmp(buf, line.data(), len));
    munit_assert(transport->isActive());

    transport->close();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_tls_concurrent_send_and_recv(const MunitParameter params[], void *data)
{
    mock::TlsServer server;
    server.m_tls13_tickets = true;
    server.m_echo_all = true;
    munit_assert(server.start("15049"));

    auto accept = [](const std::string &, uint16_t, const std::vector<unsigned char> &, bool) {
        return true;
    };
    auto transport = bsx::makeTransport("ssl", accept);
    munit_assert(transport != nullptr);
    munit_assert(transport->setAddress("127.0.0.1", 15049));
    munit_assert(transport->connect());

    // The listener reads while the main loop writes, as the bridge and electrum do
    const std::string line = "concurrent\n";
    const size_t count = 200;
    std::string received;
    std::thread reader([&]() {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        uint8_t buf[256];
        while (received.size() < line.size() * count &&
               std::chrono::steady_clock::now() < deadline) {
            size_t len = sizeof(buf);
            const bsx::RecvResult rv = transport->tryRecv(buf, &len, 50);
            if (rv == bsx::RecvResult::OK) {
                received.append(reinterpret_cast<const char *>(buf), len);
            } else if (rv == bsx::RecvResult::FAILED) {
                break;
            }
        }
    });
    bool all_sent{true};
    for (size_t i = 0; i < count; i++) {
        all_sent = all_sent && bsx::SendResult::OK ==
                                   transport->send((const unsigned char *)line.data(), line.size());
    }
    reader.join();
    munit_assert(all_sent);
    munit_assert_size(received.size(), ==, line.size() * count);
    for (size_t i = 0; i < count; i++) {
        munit_assert(0 == received.compare(i * line.size(), line.size(), line));
    }
    munit_assert(transport->isActive());

    transport->close();
    server.stop();
    return MUNIT_OK;
}

static MunitResult test_tcp_close_during_send(const MunitParameter params[], void *data)
{
    mock::EchoServer server(/* echo */ false);
    munit_assert(server.start("15140"));

    auto transport = bsx::makeTransport("tcp");
    munit_assert(transport != nullptr);
    munit_assert(transport->setAddress("127.0.0.1", 15140));
    munit_assert(transport->connect());

    // Another thread can still be sending or reading when the connection is closed
    const std::string line = "send\n";
    std::atomic<bool> done{false};
    std::thread sender([&]() {
        while (!done) {
            transport->send((const unsigned char *)line.data(), line.size());
        }
    });
    std::thread reader([&]() {
        uint8_t buf[64];
        while (!done) {
            size_t len = sizeof(buf);
            transport->tryRecv(buf, &len, 10);
        }
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    transport->close();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    done = true;
    sender.join();
    reader.join();

    munit_assert_false(transport->isActive());
    munit_assert(bsx::SendResult::FAILED ==
                 transport->send((const unsigned char *)line.data(), line.size()));
    server.stop();
    return MUNIT_OK;
}

static MunitResult test_tcp_dials_a_name(const MunitParameter params[], void *data)
{
    mock::EchoServer server;
    munit_assert(server.start("15150"));

    auto transport = bsx::makeTransport("tcp");
    munit_assert(transport != nullptr);
    munit_assert(transport->setAddress("localhost", 15150));
    munit_assert(transport->connect());
    const std::string line = "ping\n";
    munit_assert(bsx::SendResult::OK ==
                 transport->send((const unsigned char *)line.data(), line.size()));
    for (int i = 0; i < 200 && server.received() != line; i++) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    const std::string received = server.received();
    munit_assert(received == line);
    transport->close();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_tls_unknown_protocol(const MunitParameter params[], void *data)
{
    munit_assert(bsx::makeTransport("tcp") != nullptr);
    munit_assert(bsx::makeTransport("ssl") != nullptr);
    munit_assert(bsx::makeTransport("wss") == nullptr);
    munit_assert(bsx::makeTransport("") == nullptr);
    return MUNIT_OK;
}

static MunitResult test_connect_sets_a_send_timeout(const MunitParameter params[], void *data)
{
    const int listener = socket(AF_INET, SOCK_STREAM, 0);
    munit_assert(listener >= 0);
    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t addr_len = sizeof(addr);
    munit_assert(0 == bind(listener, (struct sockaddr *)&addr, sizeof(addr)));
    munit_assert(0 == listen(listener, 1));
    munit_assert(0 == getsockname(listener, (struct sockaddr *)&addr, &addr_len));

    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    munit_assert(fd >= 0);
    munit_assert(0 == dc::connect_with_timeout(fd, (struct sockaddr *)&addr, sizeof(addr), 1000));
    struct timeval timeout = {};
    socklen_t timeout_len = sizeof(timeout);
    munit_assert(0 == getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, &timeout_len));
    munit_assert_long(timeout.tv_sec, ==, 30);
    ::close(fd);
    ::close(listener);
    return MUNIT_OK;
}

static MunitResult test_tcp_client_never_connected(const MunitParameter params[], void *data)
{
    int fds[2];
    munit_assert(0 == pipe(fds));
    const int saved = dup(0);
    munit_assert(saved >= 0);
    munit_assert(0 == dup2(fds[0], 0));
    bool fd0_open{false};
    {
        dc::tcp_client client;
        munit_assert(!client.is_active());
        client.close();
        munit_assert(client.set_address("127.0.0.1", 1));
        munit_assert(!client.is_active());
        client.close();
        dc::tcp_server server("127.0.0.1", 1);
        munit_assert(!server.is_active());
        server.close();
        fd0_open = -1 != fcntl(0, F_GETFD);
    }
    dup2(saved, 0);
    ::close(saved);
    ::close(fds[0]);
    ::close(fds[1]);
    munit_assert(fd0_open);
    return MUNIT_OK;
}

static MunitResult test_tls_handshake_deadline(const MunitParameter params[], void *data)
{
    const int listener = socket(AF_INET, SOCK_STREAM, 0);
    munit_assert(listener >= 0);
    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t addr_len = sizeof(addr);
    munit_assert(0 == bind(listener, (struct sockaddr *)&addr, sizeof(addr)));
    munit_assert(0 == listen(listener, 1));
    munit_assert(0 == getsockname(listener, (struct sockaddr *)&addr, &addr_len));

    // A record header announcing 16 KiB, then its body a byte at a time, each within a read timeout
    std::atomic<bool> done{false};
    std::thread trickler([&]() {
        const int fd = accept(listener, nullptr, nullptr);
        if (fd < 0) {
            return;
        }
        const unsigned char header[] = {0x16, 0x03, 0x03, 0x40, 0x00};
        bool sending = ::send(fd, header, sizeof(header), MSG_NOSIGNAL) == sizeof(header);
        for (int i = 0; sending && !done && i < 50; i++) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            const unsigned char byte{0};
            sending = ::send(fd, &byte, 1, MSG_NOSIGNAL) == 1;
        }
        ::close(fd);
    });

    auto accept_all = [](const std::string &, uint16_t, const std::vector<unsigned char> &, bool) {
        return true;
    };
    bsx::TlsOptions options;
    options.handshake_timeout_millis = 1000;
    auto transport = bsx::makeTransport("ssl", accept_all, options, {});
    munit_assert(transport->setAddress("127.0.0.1", ntohs(addr.sin_port)));
    const auto started = std::chrono::steady_clock::now();
    munit_assert(false == transport->connect());
    const auto took = std::chrono::steady_clock::now() - started;
    done = true;
    trickler.join();
    ::close(listener);
    munit_assert(took < std::chrono::seconds(5));
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"test_tls_transport", test_tls_transport, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_tls_through_proxy", test_tls_through_proxy, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"test_tls_proxy_refused", test_tls_proxy_refused, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"test_tls_disconnect", test_tls_disconnect, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_tls_verify_modes", test_tls_verify_modes, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"test_tls_ca_roots", test_tls_ca_roots, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_pem_normalise", test_pem_normalise, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_tls_session_ticket", test_tls_session_ticket, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"test_tls_concurrent_send_and_recv", test_tls_concurrent_send_and_recv, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_tcp_close_during_send", test_tcp_close_during_send, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_tcp_dials_a_name", test_tcp_dials_a_name, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"test_connect_sets_a_send_timeout", test_connect_sets_a_send_timeout, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_tcp_client_never_connected", test_tcp_client_never_connected, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_tls_unknown_protocol", test_tls_unknown_protocol, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_tls_handshake_deadline", test_tls_handshake_deadline, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_tls_tests() { return tests; }
