/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

// Proxy tests that need a daemon; each skips unless its environment names one.

#include "munit.h"

#include "mock_tls.h"
#include "network/socks5.h"
#include "network/transport.h"

#include <cstdlib>
#include <cstring>
#include <string>

namespace {

// A circuit is built during the connect, so the ten second default does not bound one.
const int TOR_TIMEOUT_MILLIS = 90000;

bool splitEndpoint(const char *value, std::string &host, uint16_t &port)
{
    if (value == nullptr || *value == '\0') {
        return false;
    }
    const std::string text(value);
    const size_t colon = text.rfind(':');
    if (colon == std::string::npos || colon + 1 >= text.size()) {
        return false;
    }
    host = text.substr(0, colon);
    port = (uint16_t)atoi(text.c_str() + colon + 1);
    return !host.empty() && port != 0;
}

bool proxyFromEnv(const char *name, bsx::ProxyOptions &proxy)
{
    if (!splitEndpoint(getenv(name), proxy.host, proxy.port)) {
        return false;
    }
    proxy.connect_timeout_millis = TOR_TIMEOUT_MILLIS;
    return true;
}

bool echoes(bsx::Transport &transport, const char *line)
{
    const size_t len = strlen(line);
    if (bsx::SendResult::OK != transport.send((const unsigned char *)line, len)) {
        return false;
    }
    uint8_t buf[64];
    size_t got = sizeof(buf);
    bsx::RecvResult rv = bsx::RecvResult::TIMEOUT;
    for (int i = 0; i < 200 && rv == bsx::RecvResult::TIMEOUT; i++) {
        got = sizeof(buf);
        rv = transport.tryRecv(buf, &got, 100);
    }
    return bsx::RecvResult::OK == rv && got == len && 0 == memcmp(buf, line, len);
}

} // namespace

// Tor refuses a private address outright, so it cannot serve this one; microsocks can.
MunitResult test_tor_socks_proxy(const MunitParameter params[], void *data)
{
    bsx::ProxyOptions via;
    if (!proxyFromEnv("BSX_SOCKS_PROXY", via)) {
        return MUNIT_SKIP;
    }

    mock::TlsServer server;
    munit_assert(server.start("15061"));

    std::vector<unsigned char> seen;
    auto accept = [&seen](const std::string &, uint16_t, const std::vector<unsigned char> &fp,
                          bool) {
        seen = fp;
        return true;
    };

    auto transport = bsx::makeTransport("ssl", accept, {}, via);
    munit_assert(transport != nullptr);
    // The literal rather than localhost: a proxy that resolves it to ::1 would
    // miss a server bound to 127.0.0.1.
    munit_assert(transport->setAddress("127.0.0.1", 15061));
    munit_assert(transport->connect());

    // The pin is the target's, so the session runs through the tunnel, not to the proxy.
    munit_assert(seen == server.fingerprint());
    munit_assert(echoes(*transport, "through\n"));

    transport->close();
    server.stop();
    return MUNIT_OK;
}

// BSX_TOR_ONION must forward to the same port number on 127.0.0.1, where this serves.
MunitResult test_tor_onion(const MunitParameter params[], void *data)
{
    bsx::ProxyOptions via;
    std::string onion;
    uint16_t port{0};
    if (!proxyFromEnv("BSX_TOR_SOCKS", via) ||
        !splitEndpoint(getenv("BSX_TOR_ONION"), onion, port)) {
        return MUNIT_SKIP;
    }
    munit_assert(onion.size() > 6 && 0 == strcmp(onion.c_str() + onion.size() - 6, ".onion"));

    mock::TlsServer server;
    munit_assert(server.start(std::to_string(port).c_str()));

    std::vector<unsigned char> seen;
    std::string seen_host;
    auto accept = [&](const std::string &host, uint16_t, const std::vector<unsigned char> &fp,
                      bool) {
        seen_host = host;
        seen = fp;
        return true;
    };

    auto transport = bsx::makeTransport("ssl", accept, {}, via);
    munit_assert(transport != nullptr);
    munit_assert(transport->setAddress(onion.c_str(), port));
    munit_assert(transport->connect());

    munit_assert(seen == server.fingerprint());
    munit_assert_string_equal(seen_host.c_str(), onion.c_str());
    munit_assert(echoes(*transport, "onion\n"));

    transport->close();
    server.stop();
    return MUNIT_OK;
}

// An unreachable target has to arrive as a reply the client reads, not as a hang.
MunitResult test_tor_refuses_private(const MunitParameter params[], void *data)
{
    bsx::ProxyOptions via;
    if (!proxyFromEnv("BSX_TOR_SOCKS", via)) {
        return MUNIT_SKIP;
    }

    auto transport = bsx::makeTransport("tcp");
    munit_assert(transport->setAddress(via.host.c_str(), via.port));
    munit_assert(transport->connect());

    std::string str_error;
    munit_assert(false == bsx::socks5Connect(*transport, "127.0.0.1", 15061, TOR_TIMEOUT_MILLIS,
                                             TOR_TIMEOUT_MILLIS, str_error));
    munit_assert(false == str_error.empty());

    transport->close();
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"tor_socks_proxy", test_tor_socks_proxy, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"tor_onion", test_tor_onion, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"tor_refuses_private", test_tor_refuses_private, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_tor_tests() { return tests; }
