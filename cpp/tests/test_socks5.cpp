/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "mock_echo.h"
#include "mock_socks.h"
#include "network/socks5.h"
#include "network/transport.h"
#include "util/log.h"

#include <mbedtls/net_sockets.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

// Each test binds its own port, so a lingering socket cannot fail the next one.
struct Fixture {
    mock::SocksServer server;
    std::unique_ptr<bsx::Transport> transport;
};

bool setup(Fixture &f, const char *port)
{
    if (!f.server.start(port)) {
        return false;
    }
    f.transport = bsx::makeTransport("tcp");
    return f.transport && f.transport->setAddress("127.0.0.1", (uint16_t)atoi(port)) &&
           f.transport->connect();
}

} // namespace

MunitResult test_socks5_connect(const MunitParameter params[], void *data)
{
    Fixture f;
    munit_assert(setup(f, "31841"));
    f.server.m_payload = "tunnelled";

    std::string str_error;
    munit_assert(bsx::socks5Connect(*f.transport, "swaps.onion", 9735, 2000, 2000, str_error));
    munit_assert(str_error.empty());

    // The first byte after the handshake is the peer's, so the bound address
    // has to have left the stream.
    uint8_t buf[32];
    size_t len = sizeof(buf);
    munit_assert(bsx::RecvResult::OK == f.transport->tryRecv(buf, &len, 2000));
    munit_assert(std::string((const char *)buf, len) == "tunnelled");

    // The host reached the proxy as a name, so nothing resolved it here.
    const std::vector<unsigned char> expect{0x05, 0x01, 0x00, 0x03, 11,  's', 'w', 'a',  'p',
                                            's',  '.',  'o',  'n',  'i', 'o', 'n', 0x26, 0x07};
    munit_assert(f.server.m_request == expect);
    f.server.stop();

    // A v3 onion: 56 base32 characters and the suffix, 62 in all, which is the
    // longest address this has to carry and well inside the 255 byte field.
    const std::string onion = "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion";
    munit_assert(62 == onion.size());
    Fixture v3;
    munit_assert(setup(v3, "31860"));
    munit_assert(bsx::socks5Connect(*v3.transport, onion, 50002, 2000, 2000, str_error));
    std::vector<unsigned char> expect_v3{0x05, 0x01, 0x00, 0x03, (unsigned char)onion.size()};
    expect_v3.insert(expect_v3.end(), onion.begin(), onion.end());
    expect_v3.insert(expect_v3.end(), {0xC3, 0x52});
    munit_assert(v3.server.m_request == expect_v3);

    v3.server.stop();
    return MUNIT_OK;
}

MunitResult test_socks5_reply_codes(const MunitParameter params[], void *data)
{
    struct Case {
        unsigned char reply;
        const char *text;
        const char *port;
    };
    const Case cases[] = {
        {0x01, "general server failure", "31842"}, {0x02, "connection not allowed", "31843"},
        {0x03, "network unreachable", "31844"},    {0x04, "host unreachable", "31845"},
        {0x05, "connection refused", "31846"},     {0x06, "ttl expired", "31847"},
        {0x07, "command not supported", "31848"},  {0x08, "address type not supported", "31849"},
        {0x09, "unknown reply", "31850"},
    };
    for (const auto &c : cases) {
        Fixture f;
        munit_assert(setup(f, c.port));
        f.server.m_reply = c.reply;

        std::string str_error;
        munit_assert(false ==
                     bsx::socks5Connect(*f.transport, "host.onion", 80, 2000, 2000, str_error));
        munit_assert_string_equal(str_error.c_str(), c.text);
        f.server.stop();
    }
    return MUNIT_OK;
}

MunitResult test_socks5_bound_address_forms(const MunitParameter params[], void *data)
{
    // Each is a different length to take off the stream.
    const struct {
        unsigned char atyp;
        const char *port;
    } forms[] = {{0x01, "31851"}, {0x03, "31852"}, {0x04, "31853"}};
    for (const auto &form : forms) {
        Fixture f;
        munit_assert(setup(f, form.port));
        f.server.m_reply_atyp = form.atyp;

        std::string str_error;
        munit_assert(bsx::socks5Connect(*f.transport, "host.onion", 80, 2000, 2000, str_error));
        f.server.stop();
    }

    Fixture bad;
    munit_assert(setup(bad, "31854"));
    bad.server.m_reply_atyp = 0x07;
    std::string str_error;
    munit_assert(false ==
                 bsx::socks5Connect(*bad.transport, "host.onion", 80, 2000, 2000, str_error));
    munit_assert_string_equal(str_error.c_str(), "Bad reply address type");
    bad.server.stop();
    return MUNIT_OK;
}

MunitResult test_socks5_refusals(const MunitParameter params[], void *data)
{
    {
        Fixture f;
        munit_assert(setup(f, "31855"));
        f.server.m_method = 0xFF;
        std::string str_error;
        munit_assert(false ==
                     bsx::socks5Connect(*f.transport, "host.onion", 80, 2000, 2000, str_error));
        munit_assert_string_equal(str_error.c_str(), "Proxy accepted no method");
        f.server.stop();
    }
    {
        Fixture f;
        munit_assert(setup(f, "31856"));
        f.server.m_method = 0x02;
        std::string str_error;
        munit_assert(false ==
                     bsx::socks5Connect(*f.transport, "host.onion", 80, 2000, 2000, str_error));
        munit_assert_string_equal(str_error.c_str(), "Proxy wants authentication");
        f.server.stop();
    }
    {
        Fixture f;
        munit_assert(setup(f, "31857"));
        f.server.m_method_version = 0x04;
        std::string str_error;
        munit_assert(false ==
                     bsx::socks5Connect(*f.transport, "host.onion", 80, 2000, 2000, str_error));
        munit_assert_string_equal(str_error.c_str(), "Not a socks5 proxy");
        f.server.stop();
    }
    {
        // A stall mid-reply must not leave a half-negotiated socket usable.
        Fixture f;
        munit_assert(setup(f, "31858"));
        f.server.m_truncate_reply = true;
        std::string str_error;
        munit_assert(false ==
                     bsx::socks5Connect(*f.transport, "host.onion", 80, 300, 300, str_error));
        munit_assert_string_equal(str_error.c_str(), "Truncated bound address");
        f.server.stop();
    }
    return MUNIT_OK;
}

MunitResult test_socks5_host_length(const MunitParameter params[], void *data)
{
    Fixture f;
    munit_assert(setup(f, "31859"));

    std::string str_error;
    munit_assert(false == bsx::socks5Connect(*f.transport, "", 80, 2000, 2000, str_error));
    munit_assert_string_equal(str_error.c_str(), "Invalid host length");

    munit_assert(false == bsx::socks5Connect(*f.transport, std::string(256, 'a'), 80, 2000, 2000,
                                             str_error));
    munit_assert_string_equal(str_error.c_str(), "Invalid host length");

    f.server.stop();
    return MUNIT_OK;
}

MunitResult test_socks5_split_timeouts(const MunitParameter params[], void *data)
{
    auto elapsed_millis = [](mock::SocksServer &proxy, bsx::Transport &transport, int greeting,
                             int connect) {
        std::string str_error;
        const auto began = std::chrono::steady_clock::now();
        munit_assert(false ==
                     bsx::socks5Connect(transport, "host.onion", 80, greeting, connect, str_error));
        const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - began)
                              .count();
        proxy.stop();
        return (long)took;
    };

    // A proxy that never speaks is an unusable proxy, and waiting the long
    // timeout on one is the whole reason these are two numbers.
    {
        Fixture f;
        munit_assert(setup(f, "31861"));
        f.server.m_stall_greeting = true;
        munit_assert(elapsed_millis(f.server, *f.transport, 300, 8000) < 4000);
    }

    // Past the greeting it is the target being waited on, so the long one runs.
    {
        Fixture f;
        munit_assert(setup(f, "31862"));
        f.server.m_stall_reply = true;
        munit_assert(elapsed_millis(f.server, *f.transport, 300, 1500) >= 1000);
    }
    return MUNIT_OK;
}

// The bridge is tcp in production, so this is the path tor exists for.
MunitResult test_tcp_through_proxy(const MunitParameter params[], void *data)
{
    mock::EchoServer target;
    munit_assert(target.start("31863"));
    mock::SocksServer proxy;
    proxy.m_relay = true;
    munit_assert(proxy.start("31864"));

    bsx::ProxyOptions via;
    via.host = "127.0.0.1";
    via.port = 31864;
    auto transport = bsx::makeTransport("tcp", nullptr, {}, via);
    munit_assert(transport != nullptr);
    munit_assert(transport->setAddress("127.0.0.1", 31863));
    munit_assert(transport->connect());
    munit_assert(transport->isActive());

    // An empty request would mean the transport had dialled past the proxy.
    munit_assert(proxy.m_request.size() > 5);
    const std::string requested((const char *)proxy.m_request.data() + 5, proxy.m_request[4]);
    munit_assert_string_equal(requested.c_str(), "127.0.0.1");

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
    target.stop();
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"socks5_connect", test_socks5_connect, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"socks5_reply_codes", test_socks5_reply_codes, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"socks5_bound_address_forms", test_socks5_bound_address_forms, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"socks5_refusals", test_socks5_refusals, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"socks5_host_length", test_socks5_host_length, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"socks5_split_timeouts", test_socks5_split_timeouts, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"tcp_through_proxy", test_tcp_through_proxy, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_socks5_tests() { return tests; }
