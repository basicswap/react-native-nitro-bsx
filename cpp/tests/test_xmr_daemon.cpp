/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "BSXContext.h"
#include "fake_http_server.h"
#include "util/str.h"
#include "wallet/xmr/daemon.h"
#include "wallet/xmr/epee.h"
#include "wallet/xmr/pool.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <psa/crypto.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

std::string chunked(const std::string &body)
{
    std::string out = "HTTP/1.1 200 Ok\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (size_t i = 0; i < body.size(); i += 7) {
        const std::string chunk = body.substr(i, 7);
        char size[16];
        snprintf(size, sizeof(size), "%zx", chunk.size());
        out += std::string(size) + "\r\n" + chunk + "\r\n";
    }
    return out + "0\r\n\r\n";
}

bsx::xmr::DaemonResponse waitFor(bsx::xmr::DaemonClient &client, size_t request_id)
{
    munit_assert_size(request_id, !=, 0);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    static std::map<size_t, bsx::xmr::DaemonResponse> early;
    while (std::chrono::steady_clock::now() < deadline) {
        for (auto &response : client.takeResponses()) {
            early[response.m_request_id] = response;
        }
        const auto found = early.find(request_id);
        if (found != early.end()) {
            bsx::xmr::DaemonResponse response = found->second;
            early.erase(found);
            return response;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    munit_error("no response");
    return {};
}

void assertError(bsx::xmr::DaemonClient &client, size_t request_id, const char *expected)
{
    const std::string error = waitFor(client, request_id).m_error;
    munit_assert_string_equal(error.c_str(), expected);
}

} // namespace

MunitResult test_xmr_daemon_json_rpc(const MunitParameter params[], void *data)
{
    FakeHttpServer server([](const Received &request) -> std::string {
        const nlohmann::json body = nlohmann::json::parse(request.body);
        const std::string method = body["method"];
        if (method == "get_info") {
            return reply(rpcResult({{"status", "OK"}, {"height", 1234}}));
        }
        if (method == "get_block_headers_range") {
            const uint64_t start = body["params"]["start_height"];
            const uint64_t end = body["params"]["end_height"];
            nlohmann::json headers = nlohmann::json::array();
            for (uint64_t h = start; h <= end; ++h) {
                headers.push_back({{"height", h}});
            }
            return chunked(rpcResult({{"status", "OK"}, {"headers", headers}}));
        }
        if (method == "get_fee_estimate") {
            return reply(nlohmann::json({{"jsonrpc", "2.0"},
                                         {"id", "0"},
                                         {"error", {{"code", -1}, {"message", "busy now"}}}})
                             .dump());
        }
        return reply(rpcResult({{"status", "BUSY"}}));
    });
    bsx::xmr::DaemonClient client;
    munit_assert_int(0, ==, client.initialise(server.url(), 7));
    munit_assert_int(0, ==, client.start());

    auto response = waitFor(client, client.getInfo(42));
    munit_assert_string_equal(response.m_error.c_str(), "");
    munit_assert_int(response.m_client_id, ==, 7);
    munit_assert_int64(response.m_watched_id, ==, 42);
    munit_assert_true(response.m_request == bsx::xmr::DaemonRequests::GET_INFO);
    munit_assert_int(response.m_result["height"].get<int>(), ==, 1234);

    response = waitFor(client, client.getBlockHeadersRange(0, 10, 19));
    munit_assert_string_equal(response.m_error.c_str(), "");
    munit_assert_size(response.m_result["headers"].size(), ==, 10);

    response = waitFor(client, client.getFeeEstimate(0, 10));
    munit_assert_string_equal(response.m_error.c_str(), "busy now");
    response = waitFor(client, client.getBlock(0, 5));
    munit_assert_string_equal(response.m_error.c_str(), "status BUSY");

    munit_assert_size(client.getBlockHeadersRange(0, 0, 1000), ==, 0);
    munit_assert_size(client.getBlockHeadersRange(0, 20, 19), ==, 0);
    munit_assert_size(
        client.getTransactions(
            0, std::vector<std::vector<unsigned char>>(101, std::vector<unsigned char>(32, 1)),
            true),
        ==, 0);
    munit_assert_size(client.getTransactions(0, {std::vector<unsigned char>(31, 1)}, true), ==, 0);

    const auto received = server.received();
    munit_assert_size(received.size(), ==, 4);
    const std::string host = server.hostHeader();
    for (const auto &request : received) {
        munit_assert_string_equal(request.method.c_str(), "POST");
        munit_assert_string_equal(request.path.c_str(), "/json_rpc");
        munit_assert_string_equal(request.headers.at("host").c_str(), host.c_str());
    }
    const nlohmann::json range = nlohmann::json::parse(received[1].body);
    munit_assert_int(range["params"]["start_height"].get<int>(), ==, 10);
    munit_assert_int(range["params"]["end_height"].get<int>(), ==, 19);
    munit_assert_int(server.connections(), ==, 1);
    client.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_daemon_paths(const MunitParameter params[], void *data)
{
    const std::vector<unsigned char> txid(32, 0xab);
    FakeHttpServer server([&](const Received &request) -> std::string {
        if (request.path == "/get_transactions") {
            return reply(
                nlohmann::json({{"status", "OK"}, {"txs", nlohmann::json::array()}}).dump());
        }
        if (request.path == "/send_raw_transaction") {
            return reply(
                nlohmann::json({{"status", "Failed"}, {"reason", ""}, {"double_spend", true}})
                    .dump());
        }
        if (request.path == "/is_key_image_spent") {
            return reply(nlohmann::json({{"status", "OK"}, {"spent_status", {1}}}).dump(), 200,
                         "Connection: close\r\n");
        }
        return reply("{}", 500);
    });
    bsx::xmr::DaemonClient client;
    munit_assert_int(0, ==, client.initialise(server.url(), 1));
    munit_assert_int(0, ==, client.start());

    auto response = waitFor(client, client.getTransactions(0, {txid}, true));
    munit_assert_string_equal(response.m_error.c_str(), "");
    response = waitFor(client, client.sendRawTransaction(0, {1, 2, 3}));
    munit_assert_string_equal(response.m_error.c_str(), "status Failed");
    munit_assert_true(response.m_result["double_spend"].get<bool>());
    response = waitFor(client, client.isKeyImageSpent(0, {txid}));
    munit_assert_string_equal(response.m_error.c_str(), "");
    munit_assert_int(response.m_result["spent_status"][0].get<int>(), ==, 1);
    response = waitFor(client, client.getOuts(0, {5, 9}));
    munit_assert_string_equal(response.m_error.c_str(), "http status 500");

    const auto received = server.received();
    munit_assert_size(received.size(), ==, 4);
    const nlohmann::json txs = nlohmann::json::parse(received[0].body);
    const std::string sent_txid = txs["txs_hashes"][0], expected_txid = bsx::hex_str(txid);
    munit_assert_string_equal(sent_txid.c_str(), expected_txid.c_str());
    munit_assert_true(txs["prune"].get<bool>());
    const std::string sent_tx = nlohmann::json::parse(received[1].body)["tx_as_hex"];
    munit_assert_string_equal(sent_tx.c_str(), "010203");
    const nlohmann::json outs = nlohmann::json::parse(received[3].body);
    munit_assert_int(outs["outputs"][1]["index"].get<int>(), ==, 9);
    munit_assert_int(server.connections(), ==, 2);
    client.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_daemon_failures(const MunitParameter params[], void *data)
{
    std::atomic<int> calls{0};
    FakeHttpServer server([&](const Received &request) -> std::string {
        switch (calls++) {
            case 0:
                return reply(std::string(1000, ' '));
            case 1:
                return reply("not json");
            case 2:
                return "HTTP/1.1 200 Ok\r\nConnection: keep-alive\r\n\r\n{}";
            case 3:
                return "";
            case 4:
                std::this_thread::sleep_for(std::chrono::milliseconds(600));
                return reply(rpcResult({{"status", "OK"}}));
            default:
                return reply(rpcResult({{"status", "OK"}}));
        }
    });
    bsx::xmr::DaemonClient client;
    munit_assert_int(0, ==, client.initialise(server.url(), 1));
    client.m_max_response_bytes = 100;
    client.m_request_timeout_millis = 300;
    munit_assert_int(0, ==, client.start());

    assertError(client, client.getInfo(0), "response too large");
    assertError(client, client.getInfo(0), "malformed json");
    assertError(client, client.getInfo(0), "no content length");
    assertError(client, client.getInfo(0), "connection closed");
    assertError(client, client.getInfo(0), "timed out");
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    assertError(client, client.getInfo(0), "");
    client.stop();

    bsx::xmr::DaemonClient unreachable;
    munit_assert_int(0, ==, unreachable.initialise("http://127.0.0.1:1", 2));
    munit_assert_int(0, ==, unreachable.start());
    assertError(unreachable, unreachable.getInfo(0), "connect failed");
    unreachable.stop();

    bsx::xmr::DaemonClient wrong;
    munit_assert_int(0, !=, wrong.initialise("ws://127.0.0.1:18081", 3));
    munit_assert_int(0, !=, wrong.start());
    munit_assert_size(wrong.getInfo(0), ==, 0);
    return MUNIT_OK;
}

MunitResult test_xmr_daemon_deep_json(const MunitParameter params[], void *data)
{
    FakeHttpServer server(
        [](const Received &) { return reply(std::string(101, '[') + std::string(101, ']')); });
    bsx::xmr::DaemonClient client;
    munit_assert_int(0, ==, client.initialise(server.url(), 1));
    munit_assert_int(0, ==, client.start());
    assertError(client, client.getInfo(0), "json nested deeper than 100 levels");
    client.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_daemon_distribution_blob(const MunitParameter params[], void *data)
{
    // 34 and 92 need epee's escapes, 0x80 and above are not valid json text
    const std::vector<uint64_t> counts = {34, 92, 0, 10, 300, 70000};
    std::string raw;
    for (uint64_t count : counts) {
        for (; count >= 0x80; count >>= 7) {
            raw.push_back((char)(count | 0x80));
        }
        raw.push_back((char)count);
    }
    int calls = 0;
    FakeHttpServer server([&](const Received &request) -> std::string {
        const std::string head = "{\"jsonrpc\": \"2.0\", \"id\": \"0\", \"result\": "
                                 "{\"distributions\": [{\"amount\": 0, \"base\": ";
        const std::string fields =
            ", \"binary\": true, \"compress\": true, \"compressed_data\": \"";
        const std::string tail = "\", \"start_height\": 500}], \"status\": \"OK\"}}";
        switch (calls++) {
            case 0: {
                const nlohmann::json body = nlohmann::json::parse(request.body);
                munit_assert(body["method"] == "get_output_distribution");
                const nlohmann::json &req = body["params"];
                munit_assert_uint64(req["from_height"].get<uint64_t>(), ==, 7);
                munit_assert_uint64(req["to_height"].get<uint64_t>(), ==, 9);
                munit_assert(req["cumulative"] == false);
                munit_assert(req["binary"] == true);
                munit_assert(req["compress"] == true);
                return reply(head + "1000" + fields + epeeEscape(raw) + tail);
            }
            case 1:
                return reply(head + "1000" + fields + epeeEscape(raw + "\x80") + tail);
            case 2:
                return reply(head + "18446744073709551615" + fields + epeeEscape(raw) + tail);
            case 3:
                return reply(
                    "{\"jsonrpc\": \"2.0\", \"id\": \"0\", \"result\": "
                    "{\"distributions\": [{\"amount\": 0, \"base\": 0, \"start_height\": 500, "
                    "\"distribution\": [1, 2, 3]}], \"status\": \"OK\"}}");
            default:
                return reply(head + "1000" + fields + epeeEscape(raw));
        }
    });
    bsx::xmr::DaemonClient client;
    munit_assert_int(0, ==, client.initialise(server.url(), 1));
    munit_assert_int(0, ==, client.start());

    std::vector<uint64_t> offsets;
    uint64_t start = 0;
    auto response = waitFor(client, client.getOutputDistribution(0, 7, 9));
    munit_assert_int(0, ==, bsx::xmr::parseDistribution(offsets, response.m_result, &start));
    munit_assert_uint64(start, ==, 500);
    const std::vector<uint64_t> expected = {1034, 1126, 1126, 1136, 1436, 71436};
    munit_assert(offsets == expected);

    response = waitFor(client, client.getOutputDistribution(0, 7, 9));
    munit_assert_int(0, !=, bsx::xmr::parseDistribution(offsets, response.m_result, &start));
    munit_assert_size(offsets.size(), ==, 0);
    response = waitFor(client, client.getOutputDistribution(0, 7, 9));
    munit_assert_int(0, !=, bsx::xmr::parseDistribution(offsets, response.m_result, &start));
    munit_assert_size(offsets.size(), ==, 0);
    response = waitFor(client, client.getOutputDistribution(0, 7, 9));
    munit_assert_int(0, !=, bsx::xmr::parseDistribution(offsets, response.m_result, &start));
    assertError(client, client.getOutputDistribution(0, 7, 9), "malformed distribution");
    client.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_daemon_backlog_blob(const MunitParameter params[], void *data)
{
    const uint64_t weights[2] = {0x2f5c08, 0x0c0d0a09};
    const uint64_t fees[2] = {0x00a50b220d0a09, 0x5c22ff00};
    std::string raw;
    for (int e = 0; e < 2; ++e) {
        for (const uint64_t v : {weights[e], fees[e], (uint64_t)0}) {
            for (int b = 0; b < 8; ++b) {
                raw.push_back((char)((v >> (8 * b)) & 0xff));
            }
        }
    }
    std::atomic<int> calls{0};
    FakeHttpServer server([&](const Received &request) -> std::string {
        const std::string head = "{\"jsonrpc\": \"2.0\", \"id\": \"0\", \"result\": {";
        switch (calls++) {
            case 0:
                return reply(head + "\"backlog\": \"" + epeeEscape(raw) +
                             "\", \"status\": \"OK\"}}");
            case 1:
                return reply(head + "\"status\": \"OK\"}}");
            default:
                return reply(head + "\"backlog\": \"" + epeeEscape(raw));
        }
    });
    bsx::xmr::DaemonClient client;
    munit_assert_int(0, ==, client.initialise(server.url(), 1));
    munit_assert_int(0, ==, client.start());

    auto response = waitFor(client, client.getTxpoolBacklog(0));
    munit_assert_string_equal(response.m_error.c_str(), "");
    std::vector<bsx::xmr::BacklogEntry> backlog;
    munit_assert_int(0, ==, bsx::xmr::parseTxpoolBacklog(backlog, response.m_result));
    munit_assert_size(backlog.size(), ==, 2);
    for (int e = 0; e < 2; ++e) {
        munit_assert_uint64(backlog[e].weight, ==, weights[e]);
        munit_assert_uint64(backlog[e].fee, ==, fees[e]);
    }
    response = waitFor(client, client.getTxpoolBacklog(0));
    munit_assert_string_equal(response.m_error.c_str(), "");
    munit_assert_int(0, ==, bsx::xmr::parseTxpoolBacklog(backlog, response.m_result));
    munit_assert_size(backlog.size(), ==, 0);
    assertError(client, client.getTxpoolBacklog(0), "malformed backlog");
    client.stop();
    return MUNIT_OK;
}

namespace {
std::vector<unsigned char> toEpee(const nlohmann::json &j)
{
    std::vector<unsigned char> out;
    std::string str_error;
    munit_assert_int(0, ==, bsx::xmr::epee::toBinary(out, j, str_error));
    return out;
}

nlohmann::json bin(std::vector<std::uint8_t> bytes) { return nlohmann::json::binary(bytes); }

std::string fromEpeeError(const std::vector<unsigned char> &bytes)
{
    nlohmann::json out;
    std::string str_error;
    munit_assert_int(1, ==, bsx::xmr::epee::fromBinary(out, bytes, str_error));
    return str_error;
}
} // namespace

MunitResult test_xmr_epee(const MunitParameter params[], void *data)
{
    const nlohmann::json value = {
        {"negative", -5},
        {"count", 70000u},
        {"ratio", 0.25},
        {"flag", true},
        {"blob", bin({0, 1, 2, 255})},
        {"object", {{"inner", 7u}}},
        {"objects", {{{"a", 1u}}, {{"a", 2u}}}},
        {"numbers", {1u, 2u, 3u}},
        {"nested", {{1u, 2u}, {3u}}},
    };
    nlohmann::json back;
    std::string str_error;
    munit_assert_int(0, ==, bsx::xmr::epee::fromBinary(back, toEpee(value), str_error));
    munit_assert_true(back == value);

    // portable_storage_to_bin.h's layout: the header, a varint count, then name, type and value
    const std::vector<unsigned char> request = toEpee({{"prune", true}, {"start_height", 5u}});
    const std::vector<unsigned char> expected = {
        0x01, 0x11, 0x01, 0x01, 0x01, 0x01, 0x02, 0x01, 0x01, 0x08, 0x05, 'p', 'r', 'u',
        'n',  'e',  0x0b, 0x01, 0x0c, 's',  't',  'a',  'r',  't',  '_',  'h', 'e', 'i',
        'g',  'h',  't',  0x05, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    munit_assert_true(request == expected);

    std::vector<unsigned char> bad = request;
    bad[0] = 0x02;
    const std::string signature_error = fromEpeeError(bad);
    munit_assert_string_equal(signature_error.c_str(), "not epee portable storage");
    const std::string truncated_error =
        fromEpeeError(std::vector<unsigned char>(request.begin(), request.end() - 3));
    munit_assert_string_equal(truncated_error.c_str(), "truncated");
    std::vector<unsigned char> duplicate(request.begin(), request.begin() + 9);
    for (const unsigned char b :
         std::vector<unsigned char>{0x08, 0x01, 'a', 0x0b, 0x01, 0x01, 'a', 0x0b, 0x00}) {
        duplicate.push_back(b);
    }
    const std::string duplicate_error = fromEpeeError(duplicate);
    munit_assert_string_equal(duplicate_error.c_str(), "duplicate field");

    std::vector<unsigned char> out;
    munit_assert_int(
        1, ==, bsx::xmr::epee::toBinary(out, {{"empty", nlohmann::json::array()}}, str_error));
    munit_assert_string_equal(str_error.c_str(), "an empty array has no element type");
    str_error.clear();
    munit_assert_int(1, ==, bsx::xmr::epee::toBinary(out, {{"mixed", {1u, true}}}, str_error));
    munit_assert_string_equal(str_error.c_str(), "an array mixes element types");
    return MUNIT_OK;
}

MunitResult test_xmr_daemon_blocks_bin(const MunitParameter params[], void *data)
{
    const std::vector<std::uint8_t> block = {1, 2, 3}, tx = {4, 5}, prunable(32, 0x11);
    std::atomic<int> mode{0};
    FakeHttpServer server([&](const Received &request) -> std::string {
        if (request.path != "/getblocks.bin") {
            return reply("{}", 500);
        }
        if (mode == 1) {
            return reply("{\"status\": \"OK\"}");
        }
        if (mode == 2) {
            const auto failed = toEpee({{"status", bin({'F', 'a', 'i', 'l', 'e', 'd'})}});
            return reply(std::string(failed.begin(), failed.end()));
        }
        const auto body =
            toEpee({{"status", bin({'O', 'K'})},
                    {"untrusted", false},
                    {"start_height", 5u},
                    {"current_height", 7u},
                    {"blocks",
                     {{{"pruned", true},
                       {"block", bin(block)},
                       {"txs", {{{"blob", bin(tx)}, {"prunable_hash", bin(prunable)}}}}}}},
                    {"output_indices", {{{"indices", {{{"indices", {7u, 8u}}}}}}}}});
        return reply(std::string(body.begin(), body.end()));
    });
    bsx::xmr::DaemonClient client;
    munit_assert_int(0, ==, client.initialise(server.url(), 1));
    munit_assert_int(0, ==, client.start());

    munit_assert_size(client.getBlocksBin(0, 0, 10, true), ==, 0);
    auto response = waitFor(client, client.getBlocksBin(0, 5, 5000, true));
    munit_assert_string_equal(response.m_error.c_str(), "");
    munit_assert_true(response.m_result["status"] == "OK");
    munit_assert_uint64(response.m_result["start_height"].get<uint64_t>(), ==, 5);
    const auto &entry = response.m_result["blocks"][0];
    munit_assert_true(entry["block"] == bin(block));
    munit_assert_true(entry["txs"][0]["blob"] == bin(tx));
    munit_assert_true(entry["txs"][0]["prunable_hash"] == bin(prunable));
    munit_assert_uint64(
        response.m_result["output_indices"][0]["indices"][0]["indices"][1].get<uint64_t>(), ==, 8);

    mode = 1;
    response = waitFor(client, client.getBlocksBin(0, 5, 10, false));
    munit_assert_string_equal(response.m_error.c_str(),
                              "malformed reply: not epee portable storage");
    mode = 2;
    response = waitFor(client, client.getBlocksBin(0, 5, 10, true));
    munit_assert_string_equal(response.m_error.c_str(), "status Failed");

    const auto received = server.received();
    munit_assert_size(received.size(), ==, 3);
    nlohmann::json sent;
    std::string str_error;
    munit_assert_int(0, ==,
                     bsx::xmr::epee::fromBinary(
                         sent,
                         std::span(reinterpret_cast<const unsigned char *>(received[0].body.data()),
                                   received[0].body.size()),
                         str_error));
    munit_assert_uint64(sent["start_height"].get<uint64_t>(), ==, 5);
    munit_assert_uint64(sent["max_block_count"].get<uint64_t>(), ==,
                        bsx::xmr::DaemonClient::MAX_BLOCKS);
    munit_assert_true(sent["prune"].get<bool>());
    munit_assert_int(0, ==,
                     bsx::xmr::epee::fromBinary(
                         sent,
                         std::span(reinterpret_cast<const unsigned char *>(received[1].body.data()),
                                   received[1].body.size()),
                         str_error));
    munit_assert_false(sent["prune"].get<bool>());
    client.stop();
    return MUNIT_OK;
}

static std::string httpReply(const std::string &body)
{
    return "HTTP/1.1 200 Ok\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}

static std::string md5Hex(const std::string &data)
{
    unsigned char digest[16];
    size_t hashed = 0;
    munit_assert(PSA_SUCCESS == psa_hash_compute(PSA_ALG_MD5, (const unsigned char *)data.data(),
                                                 data.size(), digest, sizeof(digest), &hashed));
    return bsx::hex_str(digest, sizeof(digest));
}

// As monerod: a nonce per connection, and a counter each request has to raise by one
MunitResult test_xmr_daemon_login(const MunitParameter params[], void *data)
{
    int connection{0}, count{0};
    std::string algorithm = "MD5-sess";
    bool drop{false};
    FakeHttpServer *server_ptr{nullptr};
    const auto param = [](const std::string &header, const std::string &name) {
        size_t at = header.find(" " + name + "=");
        munit_assert(at != std::string::npos);
        at += name.size() + 2;
        const bool quoted = header[at] == '"';
        const size_t end = header.find(quoted ? '"' : ',', at + quoted);
        return header.substr(at + quoted, std::min(end, header.size()) - at - quoted);
    };
    FakeHttpServer server([&](const Received &request) -> std::string {
        if (server_ptr->connections() != connection) {
            connection = server_ptr->connections();
            count = 0;
        }
        const std::string nonce = "nonce,=" + std::to_string(connection);
        const auto header = request.headers.find("authorization");
        if (header != request.headers.end()) {
            const std::string &auth = header->second;
            char nc[9];
            snprintf(nc, sizeof(nc), "%08x", count + 1);
            std::string a1 = md5Hex("operator:monero-rpc:right");
            if (algorithm == "MD5-sess") {
                a1 = md5Hex(a1 + ":" + nonce + ":" + param(auth, "cnonce"));
            }
            const std::string expected =
                md5Hex(a1 + ":" + nonce + ":" + nc + ":" + param(auth, "cnonce") +
                       ":auth:" + md5Hex("POST:" + request.path));
            if (param(auth, "nonce") == nonce && param(auth, "nc") == nc &&
                param(auth, "uri") == request.path && param(auth, "algorithm") == algorithm &&
                param(auth, "response") == expected) {
                ++count;
                if (drop) {
                    drop = false;
                    return "";
                }
                return httpReply("{\"id\":\"0\",\"jsonrpc\":\"2.0\",\"result\":{\"height\":7,"
                                 "\"status\":\"OK\"}}");
            }
        }
        return "HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\nWWW-authenticate: Digest "
               "qop=\"auth\",algorithm=" +
               algorithm + ",realm=\"monero-rpc\",nonce=\"" + nonce + "\",stale=false\r\n\r\nnope";
    });
    server_ptr = &server;

    for (const char *offered : {"MD5-sess", "MD5"}) {
        algorithm = offered;
        bsx::xmr::DaemonClient client;
        munit_assert_int(1, ==, client.initialise("http://operator:right@127.0.0.1:1", 1));
        munit_assert_int(1, ==, client.initialise("http://operator@127.0.0.1:1", 1));
        munit_assert_int(0, ==, client.initialise(server.url(), 1));
        munit_assert_int(1, ==, client.setLogin("a\"b", "right"));
        munit_assert_int(1, ==, client.setLogin("a:b", "right"));
        munit_assert_int(0, ==, client.setLogin("operator", "right"));
        munit_assert_int(0, ==, client.start());
        const size_t before = server.received().size();
        for (int i = 0; i < 3; ++i) {
            munit_assert_string_equal(waitFor(client, client.getInfo(1)).m_error.c_str(), "");
        }
        // Only the connection's first request is asked for the login
        munit_assert_size(server.received().size() - before, ==, 4);
        // A new connection has a new nonce
        drop = true;
        munit_assert_string_not_equal(waitFor(client, client.getInfo(1)).m_error.c_str(), "");
        munit_assert_string_equal(waitFor(client, client.getInfo(1)).m_error.c_str(), "");
        client.stop();
    }

    bsx::xmr::DaemonClient wrong;
    munit_assert_int(0, ==, wrong.initialise(server.url(), 1));
    munit_assert_int(0, ==, wrong.setLogin("operator", "wrong"));
    munit_assert_int(0, ==, wrong.start());
    const size_t before = server.received().size();
    assertError(wrong, wrong.getInfo(1), "login refused");
    munit_assert_size(server.received().size() - before, ==, 2);
    wrong.stop();

    bsx::xmr::DaemonClient without;
    munit_assert_int(0, ==, without.initialise(server.url(), 1));
    munit_assert_int(0, ==, without.start());
    assertError(without, without.getInfo(1), "login needed");
    without.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_pool_reading(const MunitParameter params[], void *data)
{
    std::string body = "{\"status\":\"OK\"}";
    std::mutex mtx;
    const auto handler = [&](const Received &request) {
        munit_assert_string_equal(request.path.c_str(), "/get_transaction_pool_hashes");
        std::lock_guard<std::mutex> lock(mtx);
        return httpReply(body);
    };
    FakeHttpServer first(handler), second(handler);
    std::vector<std::shared_ptr<bsx::xmr::DaemonClient>> daemons;
    for (const auto *server : {&first, &second}) {
        daemons.push_back(std::make_shared<bsx::xmr::DaemonClient>());
        munit_assert_int(0, ==, daemons.back()->initialise(server->url(), (int)daemons.size()));
        munit_assert_int(0, ==, daemons.back()->start());
    }
    bsx::BSXContext context;
    const bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    bsx::xmr::Pool pool(ci, daemons);
    const auto asked = [&] { return first.received().size() + second.received().size(); };
    const auto run = [&](int64_t now) {
        pool.update(now, 100, 100);
        for (int i = 0; i < 20; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
            for (const auto &daemon : daemons) {
                for (const auto &response : daemon->takeResponses()) {
                    munit_assert_true(pool.handleResponse(response, now, 100));
                }
            }
        }
    };
    const std::vector<unsigned char> view_key(32, 1);
    const std::vector<std::vector<unsigned char>> pubkeys = {std::vector<unsigned char>(32, 2)};

    // Nothing is read until somebody asks
    run(1000);
    munit_assert_size(asked(), ==, 0);
    munit_assert_uint64(pool.reads(), ==, 0);
    munit_assert_true(pool.payments(1, view_key, pubkeys, 100).empty());
    run(1001);
    munit_assert_size(asked(), ==, 1);
    munit_assert_uint64(pool.reads(), ==, 1);
    run(1002);
    munit_assert_size(asked(), ==, 1);
    pool.refresh();
    run(1003);
    munit_assert_size(asked(), ==, 2);
    munit_assert_size(second.received().size(), ==, 0);

    // A bad answer isn't a reading, and the next one is asked of the other daemon
    {
        std::lock_guard<std::mutex> lock(mtx);
        body = "{\"status\":\"OK\",\"tx_hashes\":[\"abcd\"]}";
    }
    pool.refresh();
    run(1004);
    munit_assert_uint64(pool.reads(), ==, 2);
    {
        std::lock_guard<std::mutex> lock(mtx);
        body = "{\"status\":\"OK\"}";
    }
    run(1004 + bsx::xmr::Pool::RETRY_SECONDS);
    munit_assert_size(second.received().size(), ==, 1);
    munit_assert_uint64(pool.reads(), ==, 3);

    // It stops some time after the last question, and what it knew goes
    const int64_t idle = 1001 + bsx::xmr::Pool::WANTED_SECONDS + 60;
    const size_t before = asked();
    run(idle);
    run(idle + 60);
    munit_assert_size(asked(), ==, before);
    munit_assert_uint64(pool.reads(), ==, 0);
    pool.payments(1, view_key, pubkeys, 100);
    run(idle + 61);
    munit_assert_size(asked(), ==, before + 1);
    munit_assert_uint64(pool.reads(), ==, 1);
    for (const auto &daemon : daemons) {
        daemon->stop();
    }
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"xmr_pool_reading", test_xmr_pool_reading, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_daemon_login", test_xmr_daemon_login, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_daemon_json_rpc", test_xmr_daemon_json_rpc, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_daemon_paths", test_xmr_daemon_paths, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_daemon_distribution_blob", test_xmr_daemon_distribution_blob, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_daemon_backlog_blob", test_xmr_daemon_backlog_blob, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_daemon_failures", test_xmr_daemon_failures, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_daemon_deep_json", test_xmr_daemon_deep_json, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_epee", test_xmr_epee, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_daemon_blocks_bin", test_xmr_daemon_blocks_bin, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_xmr_daemon_tests() { return tests; }
