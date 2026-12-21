/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "coins/btc/interface.h"
#include "coins/btc_base/primitives.h"
#include "fake_http_server.h"
#include "node_client.h"
#include "util/str.h"

#include <mbedtls/base64.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <set>
#include <thread>

using nlohmann::json;

namespace {

std::string hashAt(int height)
{
    char buffer[65];
    snprintf(buffer, sizeof(buffer), "%064x", height + 1);
    return buffer;
}

std::string headerAt(int height)
{
    std::vector<unsigned char> header(80, 0);
    header[76] = static_cast<unsigned char>(height);
    return bsx::hex_str(header);
}

std::string decodeBasic(const std::string &authorization)
{
    if (authorization.rfind("Basic ", 0) != 0) {
        return "";
    }
    const std::string encoded = authorization.substr(6);
    std::vector<unsigned char> out(encoded.size());
    size_t len = 0;
    if (0 != mbedtls_base64_decode(out.data(), out.size(), &len,
                                   reinterpret_cast<const unsigned char *>(encoded.data()),
                                   encoded.size())) {
        return "";
    }
    return std::string(reinterpret_cast<const char *>(out.data()), len);
}

// Neither its tip nor block 0 has a header, so the interface, which has no database, is never given one
void assertString(const json &value, const std::string &want)
{
    munit_assert(value.is_string());
    const std::string got = value.get<std::string>();
    munit_assert_string_equal(got.c_str(), want.c_str());
}

struct FakeNode {
    std::string genesis;
    // Guards what a test changes while the client asks
    std::mutex data;
    std::map<int, std::vector<std::string>> block_txs;
    std::map<int, std::string> hash_override;
    bool verbose_headers = false;
    std::set<std::string> pool;
    std::string hashOf(int height)
    {
        if (height == 0) {
            return genesis;
        }
        const auto it = hash_override.find(height);
        return it != hash_override.end() ? it->second : hashAt(height);
    }
    int heightOf(const std::string &hash)
    {
        for (int height = 1; height <= blocks; ++height) {
            if (hash == hashOf(height)) {
                return height;
            }
        }
        return -1;
    }
    std::string credentials = "__cookie__:abc";
    std::string raw_body;
    int blocks = 3;
    bool syncing = false;
    json fee = {{"feerate", 0.00012}, {"blocks", 6}};
    // Set before hold: the call held, and its first param when not empty
    std::string hold_method = "getnetworkinfo";
    std::string hold_param;
    std::atomic<bool> hold{false};
    std::atomic<bool> held{false};
    // Each refused once
    std::set<std::string> failing_headers;
    std::mutex mtx;
    std::condition_variable released;

    json one(const json &request)
    {
        const std::string method = request["method"];
        const json params = request.value("params", json::array());
        json reply = {{"id", request.value("id", json())}, {"result", nullptr}, {"error", nullptr}};
        const auto fail = [&](int code, const std::string &message) {
            reply["error"] = {{"code", code}, {"message", message}};
        };
        if (method == "getblockhash") {
            const int height = params[0];
            if (height <= blocks) {
                reply["result"] = hashOf(height);
            } else {
                fail(-8, "Block height out of range");
            }
        } else if (method == "getblock") {
            const int height = heightOf(params[0]);
            if (height < 0) {
                fail(-5, "Block not found");
            } else {
                json txs = json::array();
                for (const auto &hex : block_txs[height]) {
                    txs.push_back({{"hex", hex}});
                }
                reply["result"] = {{"hash", params[0]},
                                   {"height", height},
                                   {"previousblockhash", hashOf(height - 1)},
                                   {"tx", txs}};
            }
        } else if (method == "getmempoolentry") {
            if (pool.count(params[0].get<std::string>())) {
                reply["result"] = json::object();
            } else {
                fail(-5, "Transaction not in mempool");
            }
        } else if (method == "getblockchaininfo") {
            reply["result"] = {
                {"blocks", blocks}, {"bestblockhash", "tip"}, {"initialblockdownload", syncing}};
        } else if (method == "getblockheader") {
            const int height = heightOf(params[0]);
            if (height < 0 || failing_headers.erase(params[0].get<std::string>())) {
                fail(-5, "Block not found");
            } else if (verbose_headers && params.size() > 1 && params[1] == true) {
                reply["result"] = {{"height", height}, {"time", 1700000000 + height * 600}};
            } else {
                reply["result"] = headerAt(height);
            }
        } else if (method == "estimatesmartfee") {
            reply["result"] = fee;
        } else if (method == "getnetworkinfo") {
            reply["result"] = {{"relayfee", 0.00001}};
        } else if (method == "getrawtransaction") {
            if (params[0] == std::string(64, 'a')) {
                reply["result"] = "0200";
            } else {
                fail(-5, "No such mempool or blockchain transaction");
            }
        } else if (method == "sendrawtransaction") {
            if (params[0] == "00") {
                fail(-26, "bad-txns-inputs-missingorspent");
            } else {
                reply["result"] = std::string(64, 'b');
            }
        } else {
            fail(-32601, "Method not found");
        }
        return reply;
    }

    std::string handle(const Received &request)
    {
        if (decodeBasic(request.headers.count("authorization") ? request.headers.at("authorization")
                                                               : "") != credentials) {
            return reply("", 401);
        }
        if (!raw_body.empty()) {
            return reply(raw_body);
        }
        const json body = json::parse(request.body);
        if (hold && !body.is_array() && body["method"] == hold_method &&
            (hold_param.empty() || body["params"][0] == hold_param)) {
            held = true;
            std::unique_lock<std::mutex> lock(mtx);
            released.wait_for(lock, std::chrono::seconds(30), [this] { return !hold; });
        }
        std::lock_guard<std::mutex> lock(data);
        if (body.is_array()) {
            json replies = json::array();
            for (const auto &entry : body) {
                replies.push_back(one(entry));
            }
            return reply(replies.dump());
        }
        return reply(one(body).dump());
    }

    void release()
    {
        {
            std::lock_guard<std::mutex> lock(mtx);
            hold = false;
        }
        released.notify_all();
    }
};

struct Rig {
    std::shared_ptr<bsx::btc::Interface> ci =
        std::make_shared<bsx::btc::Interface>(nullptr, bsx::ChainParams::REGTEST);
    FakeNode node;
    std::unique_ptr<FakeHttpServer> server;
    std::unique_ptr<bsx::NodeClient> client;
    std::string cookie_path;

    explicit Rig(bool use_cookie = true, const std::string &user = "",
                 const std::string &password = "")
    {
        node.genesis = ci->chainParams()->m_genesis_hash.ToString();
        server =
            std::make_unique<FakeHttpServer>([this](const Received &r) { return node.handle(r); });
        if (use_cookie) {
            cookie_path = (std::filesystem::temp_directory_path() /
                           ("node_client_cookie_" + std::to_string(::getpid()) + "_" +
                            std::to_string(rand())))
                              .string();
            std::ofstream(cookie_path) << "__cookie__:abc\n";
        }
        client = std::make_unique<bsx::NodeClient>(std::make_shared<bsx::TimeKeeper>());
        munit_assert_int(0, ==, client->initialise(server->url(), ci.get(), 4, cookie_path));
        client->setLogin(user, bsx::SecureString(password.begin(), password.end()));
        client->m_poll_seconds = 1;
    }
    ~Rig()
    {
        node.release();
        client->stop();
        if (!cookie_path.empty()) {
            std::filesystem::remove(cookie_path);
        }
    }
    bool waitLive(int seconds = 10)
    {
        for (int i = 0; i < seconds * 20; ++i) {
            if (client->live(client->getTime())) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return false;
    }
    bool waitError(const std::string &needle, int seconds = 10)
    {
        for (int i = 0; i < seconds * 20; ++i) {
            if (client->lastError().find(needle) != std::string::npos) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return false;
    }
    int calls(const std::string &method)
    {
        int n = 0;
        for (const auto &r : server->received()) {
            const json body = json::parse(r.body, nullptr, false);
            n += body.is_object() && body.value("method", "") == method;
        }
        return n;
    }
    // Live, and done with its first pass, so a watch placed now isn't the first scan's
    bool waitScanning()
    {
        if (!waitLive()) {
            return false;
        }
        const int polled = calls("getblockchaininfo");
        for (int i = 0; i < 200; ++i) {
            if (calls("getblockchaininfo") > polled) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return false;
    }
    bool waitHeld()
    {
        for (int i = 0; i < 200 && !node.held; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return node.held;
    }
    std::map<int, int> blocksFetched()
    {
        std::map<int, int> fetched;
        const auto received = server->received();
        std::lock_guard<std::mutex> lock(node.data);
        for (const auto &r : received) {
            const json body = json::parse(r.body, nullptr, false);
            if (body.is_object() && body.value("method", "") == "getblock") {
                ++fetched[node.heightOf(body["params"][0])];
            }
        }
        return fetched;
    }
    // Pays script from a prevout of tag: its txid as history gives it, and its hex
    std::pair<std::string, std::string> payment(const std::vector<unsigned char> &script,
                                                unsigned char tag)
    {
        auto tx = ci->getTransaction();
        auto input = tx->makeInput();
        munit_assert_int(0, ==, input->setPrevout(std::vector<unsigned char>(32, tag), 0));
        tx->m_vin.push_back(std::move(input));
        auto output = tx->makeOutput();
        output->setValue(10000);
        *output->script() = script;
        tx->m_vout.push_back(std::move(output));
        std::vector<unsigned char> id(32), bytes;
        munit_assert_int(0, ==, tx->getTxid(id.data(), false));
        munit_assert(tx->to_bytes(bytes) > 0);
        return {bsx::hex_str(id), bsx::hex_str(bytes)};
    }
    // Null when no answer came
    json history(int64_t watched_id, const std::vector<unsigned char> &script)
    {
        munit_assert_int(0, ==, client->getHistory(watched_id, script));
        for (int i = 0; i < 20; ++i) {
            auto response = next();
            if (!response) {
                break;
            }
            if (response->m_request.m_watched_id == watched_id) {
                return response->m_jdata["result"];
            }
        }
        return json();
    }
    std::shared_ptr<bsx::ElectrumResponse> next(int seconds = 10)
    {
        for (int i = 0; i < seconds * 20; ++i) {
            {
                BSX_SCOPED_LOCK lock(client->m_mtx_response);
                if (!client->m_responses.empty()) {
                    auto response = client->m_responses.front();
                    client->m_responses.pop_front();
                    return response;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return nullptr;
    }
};

std::vector<unsigned char> scriptOf(unsigned char fill)
{
    std::vector<unsigned char> script{0x00, 0x14};
    script.resize(22, fill);
    return script;
}

// FakeNode's verbose headers are 600 seconds apart
int64_t blockTime(int height) { return 1700000000 + height * 600; }

json paidAt(const std::vector<std::pair<std::string, int>> &payments)
{
    json history = json::array();
    for (const auto &[txid, height] : payments) {
        history.push_back({{"tx_hash", txid}, {"height", height}});
    }
    return history;
}

} // namespace

static MunitResult test_refuses_another_chain(const MunitParameter[], void *)
{
    Rig rig;
    rig.node.genesis = std::string(62, '0') + "ab";
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitError("another chain"));
    munit_assert(!rig.client->live(rig.client->getTime()));
    munit_assert_int(1, ==, rig.client->estimateFee(6));
    return MUNIT_OK;
}

static MunitResult test_refuses_deep_json(const MunitParameter[], void *)
{
    Rig rig;
    rig.node.raw_body = std::string(101, '[') + std::string(101, ']');
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitError("The node's reply is nested deeper than 100 levels"));
    munit_assert(!rig.client->live(rig.client->getTime()));
    return MUNIT_OK;
}

static MunitResult test_cookie_login(const MunitParameter[], void *)
{
    Rig rig;
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitLive());
    munit_assert(rig.client->lastError().find("login") == std::string::npos);
    const auto received = rig.server->received();
    munit_assert(!received.empty());
    const std::string login = decodeBasic(received.back().headers.at("authorization"));
    munit_assert_string_equal(login.c_str(), "__cookie__:abc");
    return MUNIT_OK;
}

static MunitResult test_user_password_login(const MunitParameter[], void *)
{
    Rig rig(false, "alice", "secret");
    rig.node.credentials = "alice:secret";
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitLive());
    return MUNIT_OK;
}

static MunitResult test_wrong_login(const MunitParameter[], void *)
{
    Rig rig(false, "alice", "wrong");
    rig.node.credentials = "alice:secret";
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitError("refused the RPC login"));
    munit_assert(!rig.client->live(rig.client->getTime()));
    return MUNIT_OK;
}

static MunitResult test_syncing_node_is_not_live(const MunitParameter[], void *)
{
    Rig rig;
    rig.node.syncing = true;
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitError("still syncing"));
    munit_assert(!rig.client->live(rig.client->getTime()));
    munit_assert_int(1, ==, rig.client->relayFee());
    return MUNIT_OK;
}

static MunitResult test_answers_in_electrum_shapes(const MunitParameter[], void *)
{
    using bsx::ElectrumMessageTypes;
    Rig rig;
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitLive());

    munit_assert_int(0, ==, rig.client->estimateFee(6, ElectrumMessageTypes::ESTIMATE_LOW_FEE));
    auto r = rig.next();
    munit_assert_not_null(r.get());
    munit_assert_double(r->m_jdata["result"].get<double>(), ==, 0.00012);
    munit_assert(r->m_request.m_message_type == ElectrumMessageTypes::ESTIMATE_LOW_FEE);
    munit_assert_int(r->m_client_id, ==, 4);
    munit_assert_int(r->m_coin_type, ==, rig.ci->coinType());

    rig.node.fee = {{"errors", {"Insufficient data or no feerate found"}}, {"blocks", 0}};
    munit_assert_int(0, ==, rig.client->estimateFee(6));
    r = rig.next();
    munit_assert_int(r->m_jdata["result"].get<int>(), ==, -1);

    munit_assert_int(0, ==, rig.client->relayFee());
    r = rig.next();
    munit_assert_double(r->m_jdata["result"].get<double>(), ==, 0.00001);

    std::vector<unsigned char> txid(32, 0xaa);
    munit_assert_int(0, ==, rig.client->getTransaction(7, txid, ElectrumMessageTypes::DEPOSIT_TX));
    r = rig.next();
    assertString(r->m_jdata["result"], "0200");
    munit_assert_int(r->m_request.m_watched_id, ==, 7);
    munit_assert(r->m_request.m_message_type == ElectrumMessageTypes::DEPOSIT_TX);
    munit_assert(r->m_request.m_txid == txid);

    munit_assert_int(0, ==, rig.client->getTransaction(8, std::vector<unsigned char>(32, 0xcc)));
    r = rig.next();
    munit_assert(!r->m_jdata.contains("result"));
    munit_assert_int(r->m_jdata["error"]["code"].get<int>(), ==, -5);

    munit_assert_int(0, ==, rig.client->submitTransaction(11, {0x01}));
    r = rig.next();
    assertString(r->m_jdata["result"], std::string(64, 'b'));
    munit_assert_int(0, ==, rig.client->submitTransaction(12, {0x00}));
    r = rig.next();
    assertString(r->m_jdata["error"]["message"], "bad-txns-inputs-missingorspent");
    munit_assert_int(r->m_request.m_watched_id, ==, 12);

    munit_assert_int(0, ==, rig.client->getBlockHeader(9, 2));
    r = rig.next();
    assertString(r->m_jdata["result"], headerAt(2));
    munit_assert_int(r->m_request.m_height, ==, 2);

    munit_assert_int(0, ==, rig.client->getBlockHeaders(10, 1, 5));
    r = rig.next();
    munit_assert_int(r->m_jdata["result"]["count"].get<int>(), ==, 3);
    assertString(r->m_jdata["result"]["hex"], (headerAt(1) + headerAt(2) + headerAt(3)));
    munit_assert_int(r->m_jdata["result"]["max"].get<int>(), ==, 2016);
    return MUNIT_OK;
}

static MunitResult test_url_login_refused(const MunitParameter[], void *)
{
    bsx::btc::Interface ci(nullptr, bsx::ChainParams::REGTEST);
    bsx::NodeClient client(std::make_shared<bsx::TimeKeeper>());
    for (const char *url : {"http://alice:secret@127.0.0.1:18443", "http://alice@127.0.0.1:18443",
                            "http://alice:secret@[::1]:18443/wallet"}) {
        munit_assert_int(1, ==, client.initialise(url, &ci, 1, ""));
    }
    munit_assert_int(0, ==, client.initialise("http://127.0.0.1:18443/a@b", &ci, 1, ""));
    return MUNIT_OK;
}

static MunitResult test_proofs_are_refused(const MunitParameter[], void *)
{
    Rig rig;
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitLive());
    munit_assert_int(1, ==, rig.client->getMerklePath(1, std::vector<unsigned char>(32, 1), 2));
    munit_assert_int(1, ==, rig.client->getStakeProofs(1, 1, 1, 1));
    return MUNIT_OK;
}

static MunitResult test_watches_scripts_through_blocks(const MunitParameter[], void *)
{
    Rig rig;
    rig.node.verbose_headers = true;
    const auto script = [](unsigned char fill) {
        std::vector<unsigned char> s{0x00, 0x14};
        s.resize(22, fill);
        return s;
    };
    const std::vector<unsigned char> watched = script(0xaa), other = script(0xbb),
                                     late = script(0xcc);
    const auto txOf = [&](const std::vector<unsigned char> &prev, int n,
                          const std::vector<std::pair<std::vector<unsigned char>, int64_t>> &outs) {
        auto tx = rig.ci->getTransaction();
        auto input = tx->makeInput();
        munit_assert_int(0, ==, input->setPrevout(prev, n));
        tx->m_vin.push_back(std::move(input));
        for (const auto &[out_script, value] : outs) {
            auto output = tx->makeOutput();
            output->setValue(value);
            *output->script() = out_script;
            tx->m_vout.push_back(std::move(output));
        }
        return tx;
    };
    const auto txidOf = [](const bsx::Transaction &tx, bool le) {
        std::vector<unsigned char> id(32);
        munit_assert_int(0, ==, tx.getTxid(id.data(), le));
        return id;
    };
    const auto bytesOf = [](const bsx::Transaction &tx) {
        std::vector<unsigned char> bytes;
        munit_assert(tx.to_bytes(bytes) > 0);
        return bytes;
    };
    const auto next = [&](int64_t watched_id) {
        for (int i = 0; i < 20; ++i) {
            auto response = rig.next();
            munit_assert_not_null(response.get());
            if (response->m_request.m_watched_id == watched_id) {
                return response;
            }
        }
        munit_error("no reply");
        return std::shared_ptr<bsx::ElectrumResponse>();
    };
    const auto ask = [&](int64_t watched_id, bool unspent) {
        munit_assert_int(0, ==,
                         unspent ? rig.client->listUnspent(watched_id, watched)
                                 : rig.client->getHistory(watched_id, watched));
        return next(watched_id)->m_jdata["result"];
    };

    const auto funding = txOf(std::vector<unsigned char>(32, 0x11), 0,
                              {{watched, 50000}, {other, 1000}, {late, 2000}});
    const std::string funding_id = bsx::hex_str(txidOf(*funding, false));
    {
        std::lock_guard<std::mutex> lock(rig.node.data);
        rig.node.blocks = 4;
        rig.node.block_txs[3] = {bsx::hex_str(bytesOf(*funding))};
    }
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitLive());

    // Watched with no time given, from the tip, so the payment at 3 is before it
    munit_assert_int(0, ==, rig.client->getHistory(5, late));
    munit_assert(next(5)->m_jdata["result"] == json::array());

    // From block 2's time, as a wallet rescan
    rig.client->watchSince(watched, 1700000000 + 2 * 600);
    const json paid = json::array({{{"tx_hash", funding_id}, {"height", 3}}});
    munit_assert(ask(1, false) == paid);
    const json unspent =
        json::array({{{"tx_hash", funding_id}, {"tx_pos", 0}, {"height", 3}, {"value", 50000}}});
    munit_assert(ask(2, true) == unspent);
    munit_assert_int(0, ==, rig.client->subscribeScripthash(3, watched));
    const json status = next(3)->m_jdata["result"];
    munit_assert(status.is_string());

    // Spent at 5: the subscription hears of it and the output is gone
    const auto spend = txOf(txidOf(*funding, false), 0, {{other, 49000}});
    const std::string spend_id = bsx::hex_str(txidOf(*spend, false));
    {
        std::lock_guard<std::mutex> lock(rig.node.data);
        rig.node.blocks = 5;
        rig.node.block_txs[5] = {bsx::hex_str(bytesOf(*spend))};
    }
    auto notice = next(3);
    munit_assert_int(notice->m_request_id, ==, -1);
    munit_assert(notice->m_jdata["result"] != status);
    munit_assert(ask(1, false) == json::array({{{"tx_hash", funding_id}, {"height", 3}},
                                               {{"tx_hash", spend_id}, {"height", 5}}}));
    munit_assert(ask(2, true) == json::array());

    // Block 5 replaced by one without the spend, with 6 on it: rewound, the output is back
    {
        std::lock_guard<std::mutex> lock(rig.node.data);
        rig.node.hash_override[5] = std::string(64, 'e');
        rig.node.block_txs[5].clear();
        rig.node.blocks = 6;
    }
    munit_assert(next(3)->m_jdata["result"] == status);
    munit_assert(ask(1, false) == paid);
    munit_assert(ask(2, true) == unspent);

    // The module's own send shows unmined until the node's mempool loses it
    const auto own = txOf(std::vector<unsigned char>(32, 0x22), 1, {{watched, 7000}});
    const std::string own_id = bsx::hex_str(txidOf(*own, false));
    {
        std::lock_guard<std::mutex> lock(rig.node.data);
        rig.node.pool.insert(own_id);
    }
    munit_assert_int(0, ==, rig.client->submitTransaction(9, bytesOf(*own)));
    munit_assert_not_null(next(9).get());
    munit_assert(next(3)->m_jdata["result"] != status);
    munit_assert(ask(1, false) == json::array({{{"tx_hash", funding_id}, {"height", 3}},
                                               {{"tx_hash", own_id}, {"height", 0}}}));
    {
        std::lock_guard<std::mutex> lock(rig.node.data);
        rig.node.pool.erase(own_id);
    }
    munit_assert(next(3)->m_jdata["result"] == status);
    munit_assert(ask(1, false) == paid);

    // Kept and given to a new client, the scan resumes: the payment comes from it, not the node
    std::shared_ptr<const bsx::NodeScan> kept;
    for (int i = 0; i < 100 && !kept; ++i) {
        kept = rig.client->takeScan();
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    munit_assert_not_null(kept.get());
    munit_assert_int(kept->m_block_hashes.rbegin()->first, ==, 6);
    rig.client->stop();
    // Mined since it was kept, and asked for while the resumed scan is held at block 7: the
    // answer waits until the scan has it
    const auto late_payment = txOf(std::vector<unsigned char>(32, 0x33), 0, {{watched, 8000}});
    const std::string late_payment_id = bsx::hex_str(txidOf(*late_payment, false));
    {
        std::lock_guard<std::mutex> lock(rig.node.data);
        rig.node.block_txs[3].clear();
        rig.node.blocks = 8;
        rig.node.block_txs[8] = {bsx::hex_str(bytesOf(*late_payment))};
    }
    rig.node.hold_method = "getblock";
    rig.node.hold_param = hashAt(7);
    rig.node.hold = true;
    bsx::NodeClient resumed(std::make_shared<bsx::TimeKeeper>());
    munit_assert_int(0, ==,
                     resumed.initialise(rig.server->url(), rig.ci.get(), 5, rig.cookie_path));
    resumed.m_poll_seconds = 1;
    resumed.m_scan_blocks_per_pass = 1;
    resumed.restoreScan(*kept);
    munit_assert_int(0, ==, resumed.start(0));
    for (int i = 0; i < 200 && !resumed.live(resumed.getTime()); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    munit_assert(rig.waitHeld());
    munit_assert_int(0, ==, resumed.getHistory(1, watched));
    rig.node.release();
    std::shared_ptr<bsx::ElectrumResponse> answer;
    for (int i = 0; i < 200 && !answer; ++i) {
        {
            BSX_SCOPED_LOCK lock(resumed.m_mtx_response);
            if (!resumed.m_responses.empty()) {
                answer = resumed.m_responses.front();
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    munit_assert_not_null(answer.get());
    munit_assert(answer->m_jdata["result"] ==
                 json::array({{{"tx_hash", funding_id}, {"height", 3}},
                              {{"tx_hash", late_payment_id}, {"height", 8}}}));
    resumed.stop();
    return MUNIT_OK;
}

// A watch's start is 12 blocks before its time, the node's timestamp window
static MunitResult test_long_scan_reaches_the_tip(const MunitParameter[], void *)
{
    Rig rig;
    rig.node.verbose_headers = true;
    rig.client->m_scan_blocks_per_pass = 4;
    const auto watched = scriptOf(0xaa);
    const auto early = rig.payment(watched, 0x11), late = rig.payment(watched, 0x12);
    {
        std::lock_guard<std::mutex> lock(rig.node.data);
        rig.node.blocks = 30;
        rig.node.block_txs[3] = {early.second};
        rig.node.block_txs[29] = {late.second};
    }
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitScanning());

    // From block 2, below the scanned tip: 29 blocks in passes of 4, each fetched once
    rig.client->watchSince(watched, blockTime(14));
    munit_assert(rig.history(1, watched) == paidAt({{early.first, 3}, {late.first, 29}}));
    const auto fetched = rig.blocksFetched();
    munit_assert_size(fetched.size(), ==, 29);
    for (int height = 2; height <= 30; ++height) {
        munit_assert_int(fetched.count(height) ? fetched.at(height) : 0, ==, 1);
    }
    return MUNIT_OK;
}

static MunitResult test_new_watches_placed_together(const MunitParameter[], void *)
{
    Rig rig;
    rig.node.verbose_headers = true;
    const auto first = scriptOf(0xaa), second = scriptOf(0xbb);
    const auto early = rig.payment(first, 0x11), later = rig.payment(second, 0x12);
    {
        std::lock_guard<std::mutex> lock(rig.node.data);
        rig.node.blocks = 30;
        rig.node.block_txs[3] = {early.second};
        rig.node.block_txs[20] = {later.second};
        // Asked only by the second's search, for a start of 16; the first's stays below 16
        rig.node.failing_headers = {rig.node.hashOf(23)};
    }
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitScanning());

    // Held at the next poll, so both are new to one pass, where the second's start isn't found
    rig.node.hold_method = "getblockchaininfo";
    rig.node.hold = true;
    munit_assert(rig.waitHeld());
    rig.client->watchSince(first, blockTime(14));
    rig.client->watchSince(second, blockTime(28));
    rig.node.release();
    munit_assert(rig.history(1, first) == paidAt({{early.first, 3}}));
    munit_assert(rig.history(2, second) == paidAt({{later.first, 20}}));
    std::lock_guard<std::mutex> lock(rig.node.data);
    munit_assert(rig.node.failing_headers.empty());
    return MUNIT_OK;
}

static MunitResult test_watch_moved_earlier_while_placed(const MunitParameter[], void *)
{
    Rig rig;
    rig.node.verbose_headers = true;
    const auto watched = scriptOf(0xaa);
    const auto early = rig.payment(watched, 0x11);
    {
        std::lock_guard<std::mutex> lock(rig.node.data);
        rig.node.blocks = 30;
        rig.node.block_txs[5] = {early.second};
    }
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitScanning());

    // Held on a header only the search from block 28's time asks for, then moved to block 10's
    rig.node.hold_method = "getblockheader";
    rig.node.hold_param = hashAt(23);
    rig.node.hold = true;
    rig.client->watchSince(watched, blockTime(28));
    munit_assert(rig.waitHeld());
    rig.client->watchSince(watched, blockTime(10));
    rig.node.release();
    munit_assert(rig.history(1, watched) == paidAt({{early.first, 5}}));
    return MUNIT_OK;
}

// Watched from block 26's time, so from block 14, set or restored before anything is scanned
static MunitResult test_first_scan_starts_at_the_watch(const MunitParameter[], void *)
{
    for (const bool restored : {false, true}) {
        Rig rig;
        rig.node.verbose_headers = true;
        const auto watched = scriptOf(0xaa);
        const auto paid = rig.payment(watched, 0x11);
        {
            std::lock_guard<std::mutex> lock(rig.node.data);
            rig.node.blocks = 30;
            rig.node.block_txs[20] = {paid.second};
        }
        if (restored) {
            bsx::NodeScan scan;
            scan.m_watches[watched] = bsx::NodeScan::Watch{blockTime(26), 14};
            rig.client->restoreScan(scan);
        } else {
            rig.client->watchSince(watched, blockTime(26));
        }
        munit_assert_int(0, ==, rig.client->start(0));
        munit_assert(rig.waitLive());
        munit_assert(rig.history(1, watched) == paidAt({{paid.first, 20}}));
        const auto fetched = rig.blocksFetched();
        munit_assert_size(fetched.size(), ==, 17);
        for (int height = 14; height <= 30; ++height) {
            munit_assert_int(fetched.count(height) ? fetched.at(height) : 0, ==, 1);
        }
    }
    return MUNIT_OK;
}

static MunitResult test_waiting_for_response(const MunitParameter[], void *)
{
    using bsx::ElectrumMessageTypes;
    Rig rig;
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitLive());
    rig.node.hold = true;
    munit_assert_int(0, ==, rig.client->relayFee());
    munit_assert(rig.client->waitingForResponse(0, ElectrumMessageTypes::RELAY_FEE));
    munit_assert(!rig.client->waitingForResponse(0, ElectrumMessageTypes::ESTIMATE_FEE));
    rig.node.release();
    munit_assert_not_null(rig.next().get());
    munit_assert(!rig.client->waitingForResponse(0, ElectrumMessageTypes::RELAY_FEE));
    return MUNIT_OK;
}

static MunitResult test_stop_cancels_a_held_request(const MunitParameter[], void *)
{
    Rig rig;
    munit_assert_int(0, ==, rig.client->start(0));
    munit_assert(rig.waitLive());
    rig.node.hold = true;
    munit_assert_int(0, ==, rig.client->relayFee());
    for (int i = 0; i < 200 && !rig.node.held; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    munit_assert(rig.node.held);
    const auto started = std::chrono::steady_clock::now();
    rig.client->stop();
    const auto took = std::chrono::steady_clock::now() - started;
    munit_assert_int(std::chrono::duration_cast<std::chrono::milliseconds>(took).count(), <, 2000);
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"node_refuses_another_chain", test_refuses_another_chain, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_refuses_deep_json", test_refuses_deep_json, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"node_cookie_login", test_cookie_login, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_user_password_login", test_user_password_login, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_wrong_login", test_wrong_login, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_syncing_node_is_not_live", test_syncing_node_is_not_live, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_answers_in_electrum_shapes", test_answers_in_electrum_shapes, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_url_login_refused", test_url_login_refused, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"node_proofs_are_refused", test_proofs_are_refused, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"node_watches_scripts_through_blocks", test_watches_scripts_through_blocks, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_long_scan_reaches_the_tip", test_long_scan_reaches_the_tip, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_new_watches_placed_together", test_new_watches_placed_together, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_watch_moved_earlier_while_placed", test_watch_moved_earlier_while_placed, NULL,
     NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_first_scan_starts_at_the_watch", test_first_scan_starts_at_the_watch, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_waiting_for_response", test_waiting_for_response, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"node_stop_cancels_a_held_request", test_stop_cancels_a_held_request, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_node_client_tests() { return tests; }
