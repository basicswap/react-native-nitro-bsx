/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "BSXModule.h"
#include "coins/types.h"
#include "crypto/util.h"
#include "electrum.h"
#include "mock_echo.h"
#include "util/str.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <memory>
#include <thread>
#include <vector>

MunitResult test_version_params(const MunitParameter params[], void *data)
{
    bsx::BSXModule module;
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    munit_assert(0 == module.addCi(bsx::Coins::PART));

    std::string url{"tcp://127.0.0.1:50001"};
    auto ltc = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == ltc->initialise(url, module.ci(bsx::Coins::LTC).get(),
                                      module.m_random_context.randomInt(), 0));
    munit_assert(ltc->m_protocol == "tcp");
    munit_assert(ltc->m_host == "127.0.0.1");
    munit_assert(ltc->m_port == 50001);
    auto part_ci = module.ci(bsx::Coins::PART);
    auto part = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == part->initialise(url, part_ci.get(), module.m_random_context.randomInt(), 0));

    auto ltc_params = nlohmann::json::parse(ltc->versionRequestParams());
    munit_assert(ltc_params[1] == "1.4");

    munit_assert(part_ci->verifiesStake());
    auto part_params = nlohmann::json::parse(part->versionRequestParams());
    if (part_params[1] != nlohmann::json::array({"1.4", "1.4.4"})) {
        munit_errorf("PART requests protocol %s, stake proofs need 1.4.4",
                     part_params[1].dump().c_str());
    }

    part_ci->setVerifyStake(false);
    part_params = nlohmann::json::parse(part->versionRequestParams());
    munit_assert(part_params[1] == "1.4");

    return MUNIT_OK;
}

static bsx::Url parsed(const char *url)
{
    bsx::Url out;
    std::string str_error;
    munit_assert(0 == bsx::parseUrl(url, out, str_error));
    return out;
}

static void rejected(const char *url)
{
    bsx::Url out;
    std::string str_error;
    munit_assert(0 != bsx::parseUrl(url, out, str_error));
    munit_assert(!str_error.empty());
}

MunitResult test_url(const MunitParameter params[], void *data)
{
    bsx::Url u = parsed("tcp://127.0.0.1:50001");
    munit_assert_string_equal(u.protocol.c_str(), "tcp");
    munit_assert_string_equal(u.host.c_str(), "127.0.0.1");
    munit_assert(u.port == 50001);
    munit_assert_string_equal(u.path.c_str(), "/");

    // A v3 onion is 62 characters, which nothing along the way may truncate or
    // reject: the proxy is what resolves it, so it reaches the transport whole.
    u = parsed("ssl://vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion:50002");
    munit_assert_string_equal(u.host.c_str(),
                              "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion");
    munit_assert(u.port == 50002);

    // The path is what lws needs, and rfind(':') fed it to the port instead.
    u = parsed("wss://electrum.example:50004/ws");
    munit_assert_string_equal(u.host.c_str(), "electrum.example");
    munit_assert(u.port == 50004);
    munit_assert_string_equal(u.path.c_str(), "/ws");

    u = parsed("ssl://[::1]:50002");
    munit_assert_string_equal(u.host.c_str(), "::1");
    munit_assert(u.port == 50002);

    u = parsed("ssl://[2001:db8::1]:50002/x/y");
    munit_assert_string_equal(u.host.c_str(), "2001:db8::1");
    munit_assert(u.port == 50002);
    munit_assert_string_equal(u.path.c_str(), "/x/y");

    const bsx::Url upper = parsed("SSL://Host:1");
    munit_assert_string_equal(upper.protocol.c_str(), "ssl");
    munit_assert(parsed("tcp://h:65535").port == 65535);

    rejected("127.0.0.1:50001");
    rejected("://127.0.0.1:50001");
    rejected("tcp://127.0.0.1");
    rejected("tcp://:50001");
    rejected("tcp://127.0.0.1:");
    rejected("tcp://127.0.0.1:0");
    rejected("tcp://127.0.0.1:65536");
    rejected("tcp://127.0.0.1:500a1");
    // stoi took the leading digits and discarded the rest.
    rejected("tcp://127.0.0.1:50001x");
    rejected("ssl://::1:50002");
    rejected("ssl://[::1:50002");
    rejected("wss://host/ws");

    for (const auto &[url, shown] : std::vector<std::pair<std::string, std::string>>{
             {"http://host:1/a@b", "http://b"},
             {"http://host:1/a", "http://host:1/a"},
             {"http://user:pass@host:1", "http://host:1"},
             {"http://user:p@s/s@host:1/x", "http://host:1/x"},
             {"user:pass@host:1", "host:1"},
             {"http://user:pass@", "http://"},
             {"", ""},
         }) {
        munit_assert_string_equal(bsx::urlWithoutLogin(url).c_str(), shown.c_str());
    }
    return MUNIT_OK;
}

MunitResult test_send_during_reconnect(const MunitParameter params[], void *data)
{
    mock::EchoServer server;
    munit_assert(server.start("15139"));

    bsx::BSXModule module;
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    auto c_i = module.ci(bsx::Coins::LTC);
    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(0 == client->initialise("tcp://127.0.0.1:15139", c_i.get(), 1, 0));
    munit_assert(0 == client->start(module.getTime()));

    // A broadcast from the host thread, as rescueDeposit makes, while the main loop reconnects
    const std::vector<unsigned char> tx_data(64, 0x01);
    std::atomic<bool> done{false};
    std::thread sender([&]() {
        while (!done) {
            client->submitTransaction(-1, tx_data);
        }
    });
    size_t failed_resets{0};
    for (size_t i = 0; i < 20; i++) {
        if (0 != client->reset(module.getTime())) {
            failed_resets++;
        }
    }
    done = true;
    sender.join();
    munit_assert_size(failed_resets, ==, 0);

    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_scripthash_subscribe(const MunitParameter params[], void *data)
{
    mock::EchoServer server(false);
    munit_assert(server.start("15140"));

    bsx::BSXModule module;
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(
        0 == client->initialise("tcp://127.0.0.1:15140", module.ci(bsx::Coins::LTC).get(), 1, 0));

    const std::vector<unsigned char> script(22, 0x14);
    std::vector<unsigned char> hash(32);
    munit_assert(0 == bsx::sha256(hash.data(), script.data(), script.size()));
    std::reverse(hash.begin(), hash.end());
    const std::string scripthash = bsx::hex_str(hash);
    auto subscribes_sent = [&]() {
        BSX_SCOPED_LOCK lock(client->m_mtx_req);
        return std::count_if(client->m_request_map.begin(), client->m_request_map.end(),
                             [](const auto &entry) {
                                 return entry.second.m_message_type ==
                                            bsx::ElectrumMessageTypes::SUBSCRIBE_SCRIPTHASH &&
                                        entry.second.m_watched_id == 7;
                             });
    };

    munit_assert(0 == client->subscribeScripthash(7, script));
    munit_assert_int(subscribes_sent(), ==, 0);
    munit_assert(0 == client->start(module.getTime()));
    munit_assert_int(subscribes_sent(), ==, 1);
    munit_assert(0 == client->reset(module.getTime()));
    munit_assert_int(subscribes_sent(), ==, 2);

    nlohmann::json status = {{"jsonrpc", "2.0"},
                             {"method", "blockchain.scripthash.subscribe"},
                             {"params", {scripthash, "ab12"}}};
    munit_assert(0 == client->processMessage(status));
    nlohmann::json unknown = status;
    unknown["params"][0] = std::string(64, '0');
    munit_assert(2 == client->processMessage(unknown));
    nlohmann::json malformed = status;
    malformed["params"] = {scripthash};
    munit_assert(1 == client->processMessage(malformed));
    {
        BSX_SCOPED_LOCK lock(client->m_mtx_response);
        munit_assert_size(client->m_responses.size(), ==, 1);
        const auto &response = *client->m_responses.front();
        munit_assert(response.m_request.m_message_type ==
                     bsx::ElectrumMessageTypes::SUBSCRIBE_SCRIPTHASH);
        munit_assert_int(response.m_request.m_watched_id, ==, 7);
        munit_assert(response.m_jdata["result"] == "ab12");
    }

    client->stop();
    server.stop();
    return MUNIT_OK;
}

MunitResult test_deep_reply(const MunitParameter params[], void *data)
{
    bsx::BSXModule module;
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    const std::vector<unsigned char> script(22, 0x14);
    std::vector<unsigned char> hash(32);
    munit_assert(0 == bsx::sha256(hash.data(), script.data(), script.size()));
    std::reverse(hash.begin(), hash.end());
    const std::string status =
        "{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.scripthash.subscribe\","
        "\"params\":[\"" +
        bsx::hex_str(hash) + "\",";
    const size_t depth = 1 << 20;
    mock::EchoServer server(false);
    server.greet(status + std::string(depth, '[') + std::string(depth, ']') + "]}\n" + status +
                 "\"ab12\"]}\n");
    munit_assert(server.start("15155"));

    auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
    munit_assert(
        0 == client->initialise("tcp://127.0.0.1:15155", module.ci(bsx::Coins::LTC).get(), 1, 0));
    munit_assert(0 == client->subscribeScripthash(7, script));
    munit_assert(0 == client->start(module.getTime()));

    bool answered{false};
    for (size_t i = 0; i < 200 && !answered; i++) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        BSX_SCOPED_LOCK lock(client->m_mtx_response);
        answered = !client->m_responses.empty();
    }
    munit_assert(answered);
    {
        BSX_SCOPED_LOCK lock(client->m_mtx_response);
        munit_assert_size(client->m_responses.size(), ==, 1);
        munit_assert(client->m_responses.front()->m_jdata["result"] == "ab12");
    }
    {
        BSX_SCOPED_LOCK lock(client->m_mtx_req);
        munit_assert_int(client->m_bad_replies, ==, 1);
    }

    client->stop();
    server.stop();
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"url", test_url, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"version_params", test_version_params, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"send_during_reconnect", test_send_during_reconnect, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"scripthash_subscribe", test_scripthash_subscribe, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"deep_reply", test_deep_reply, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_electrum_tests() { return tests; }
