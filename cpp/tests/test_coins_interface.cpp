/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "glue_config.h"
#include "munit.h"

#include "BSXModule.h"
#include "arith_uint256.h"
#include "bsx/types.h"
#include "coins/btc/interface.h"
#include "coins/btc_base/script.h"
#include "coins/firo/firo.h"
#include "coins/ltc/ltc.h"
#include "coins/part/part.h"
#include "coins/types.h"
#include "crypto/merkle.h"
#include "crypto/secure_bytes.h"
#include "crypto/util.h"
#include "schema.h"
#include "util/base58.h"
#include "util/bech32.h"
#include "util/log.h"
#include "util/random.h"
#include "util/str.h"
#include "util/tinyformat.h"
#include <poll.h>

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <map>
#include <mutex>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <typeinfo>
#include <unistd.h>

#include <contrib/nlohmann/json.hpp>

using nlohmann::json;

static bsx::BSXModule module;

void delay_ms(int milliseconds)
{
    std::this_thread::sleep_for(std::chrono::milliseconds(milliseconds));
}

class MockElectrumServer {
    class MocktriumClient {
      public:
        int m_socket_id{-1};
        bool m_subscribed_headers{false};
    };

  public:
    int try_recv(int socket_id, uint8_t *buffer, size_t *buf_size, int timeout_millis)
    {
        struct pollfd fds;
        fds.fd = socket_id;
        fds.events = POLLIN;
        fds.revents = 0;
        int ready = poll(&fds, 1, timeout_millis);
        if (ready > 0 && (fds.revents & POLLIN)) {
            int flags{0};
            ssize_t rv = ::recv(socket_id, buffer, *buf_size, flags);

            if (rv <= 0) {
                if (rv < 0) {
                    LOGE("Failed to receive from socket (%d), code %zd", socket_id, rv);
                }
                // disconnect_client(socket_id);
                return rv;
            }
            *buf_size = static_cast<size_t>(rv);
            return rv;
        }
        if (ready > 0 && (fds.revents & POLLERR)) {
            return -1;
        }
        return -2;
    }

    ssize_t send(MocktriumClient &client, const uint8_t *buffer, size_t buf_size)
    {
        ssize_t rv;
        rv = ::send(client.m_socket_id, buffer, buf_size, 0);

        if (rv < -1) {
            LOGE("Failed to send to socket (%d), code %zd", client.m_socket_id, rv);
            return rv;
        } else if (rv >= 0 && (static_cast<size_t>(rv) != buf_size)) {
            LOGW("Partial send to socket (%d), %zd / %zu", client.m_socket_id, rv, buf_size);
            return rv;
        }

        return rv;
    }

    int processMessage(MocktriumClient &client, nlohmann::json &jbody)
    {
        LOGD("MocktrumX processMessage: %s", jbody.dump().c_str());

        int request_id{-1};
        std::string method;
        if (jbody.contains("id")) {
            request_id = jbody["id"].get<int>();
        }
        if (jbody.contains("method")) {
            method = jbody["method"].get<std::string>();
        }

        if (method == "server.ping") {
        } else if (method == "server.version") {
            json jresult = {{"id", request_id},
                            {"jsonrpc", "2"},
                            {"result", {m_server_name.c_str(), m_server_version.c_str()}}};

            std::string rsp_body = jresult.dump() + "\n";
            send(client, (unsigned char *)rsp_body.data(), rsp_body.size());
        } else if (method == "blockchain.estimatefee") {
            json jresult = {{"id", request_id}, {"jsonrpc", "2"}, {"result", 0.0001}};
            std::string rsp_body = jresult.dump() + "\n";
            send(client, (unsigned char *)rsp_body.data(), rsp_body.size());
        } else if (method == "blockchain.headers.subscribe") {
            client.m_subscribed_headers = true;
        } else if (method == "blockchain.block.headers") {
            if (!jbody.contains("params")) {
                throw std::runtime_error("Malformed headers request");
            }

            nlohmann::json jparams = jbody["params"];
            if (!jparams.is_array() || jparams.size() != 2) {
                throw std::runtime_error("Malformed headers request");
            }
            int start_height = jparams[0].get<int>();
            int count = jparams[1].get<int>();
            std::string blocks_hex;
            int num_blocks{0};
            {
                BSX_SCOPED_LOCK lock(m_mtx_chain);
                if ((int)m_block_chain.size() < start_height + 1) {
                    throw std::runtime_error(
                        strprintf("Unknown start_height out of range: %d", start_height));
                }
                for (int height = start_height; height < start_height + count; height++) {
                    if ((int)m_block_chain.size() < start_height + 1) {
                        LOGW("MocktrumX block height %d not known", height);
                        break;
                    }

                    auto bh = m_block_chain[height].second;
                    std::vector<unsigned char> block_data;
                    bh->to_bytes(block_data);
                    blocks_hex += bsx::hex_str(block_data);
                    auto block_hash = bh->getHash();
                    LOGW("MocktrumX sending block %d %s", height, block_hash.ToString().c_str());
                    num_blocks++;
                }
            }
            json jresult = {{"id", request_id},
                            {"jsonrpc", "2"},
                            {"result", {{"count", num_blocks}, {"hex", blocks_hex}}}};

            std::string rsp_body = jresult.dump() + "\n";
            send(client, (unsigned char *)rsp_body.data(), rsp_body.size());
        } else {
            LOGW("MocktrumX unknown method: %s", method.c_str());
        }

        return 0;
    }

    int processMessage(MocktriumClient &client, std::vector<unsigned char> &response_buffer)
    {
        json jbody;
        try {
            jbody = json::parse(response_buffer.data(),
                                response_buffer.data() + response_buffer.size());

            return processMessage(client, jbody);
        } catch (json::parse_error &ex) {
            LOGW("MocktrumX: JSON parse error: %s", ex.what());
            LOGW("response_buffer: %s", bsx::hex_str(response_buffer).c_str());
        } catch (std::exception &ex) {
            LOGW("MocktrumX: listener error: %s", ex.what());
        }
        return 0;
    }

    void run()
    {
        m_server_fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in server_addr;
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(m_port);
        server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");

        const int reuse = 1;
        if (setsockopt(m_server_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) {
            LOGE("Failed to set SO_REUSEADDR");
            close(m_server_fd);
            return;
        }
        bind(m_server_fd, (struct sockaddr *)&server_addr, sizeof(server_addr));
        listen(m_server_fd, 1);

        const int timeout_millis = 1000;
        std::vector<unsigned char> response_buffer;
        const size_t max_response_size = 10 * 1048576; // 10MiB
        while (m_running) {
            struct pollfd fds;
            fds.fd = m_server_fd;
            fds.events = POLLIN;
            fds.revents = 0;
            int ready = poll(&fds, 1, timeout_millis);
            int client_socket{-1};
            if ((ready > 0 && (fds.revents & POLLIN))) {
                struct sockaddr_in client_addr;
                socklen_t addr_len = sizeof(client_addr);
                client_socket = accept(m_server_fd, (struct sockaddr *)&client_addr, &addr_len);
                response_buffer.clear();
            } else if (ready > 0 && (fds.revents & POLLERR)) {
                continue;
            }

            auto client = std::make_shared<MocktriumClient>();
            client->m_socket_id = client_socket;
            m_map_clients[client->m_socket_id] = client;
            unsigned char buffer[4096] = {0};
            while (m_running && client_socket > 0) {
                size_t buf_size{4096};
                int rv = try_recv(client_socket, buffer, &buf_size, 1000);
                if (rv > 0) {
                    response_buffer.reserve(
                        std::max(response_buffer.size() + buf_size, max_response_size));
                    for (size_t i = 0; i < buf_size; ++i) {
                        if (buffer[i] == '\n') {
                            processMessage(*client.get(), response_buffer);
                            response_buffer.resize(0);
                            continue;
                        }
                        if (response_buffer.size() + buf_size >= max_response_size) {
                            LOGW("MocktrumX: Dropping response bytes: %zu", response_buffer.size());
                            response_buffer.resize(0);
                        }
                        response_buffer.push_back(buffer[i]);
                    }
                }
            }

            m_map_clients.erase(client_socket);
            close(client_socket);
        }
    }

    int start(int port = 5044)
    {
        LOGD("MocktrumX starting, port %d", port);
        m_port = port;
        m_running = true;
        m_thread = std::thread(&MockElectrumServer::run, this);
        return 0;
    }

    int stop()
    {
        m_running = false;
        if (m_server_fd > -1) {
            shutdown(m_server_fd, SHUT_RDWR);
            close(m_server_fd);
        }
        if (m_thread.joinable()) {
            m_thread.join();
        }
        return 0;
    }

    int addBlock(int height, std::shared_ptr<bsx::BlockHeader> new_block)
    {
        auto block_hash = new_block->getHash();
        LOGI("MocktrumX addBlock: %d, %s", height, block_hash.ToString().c_str());

        {
            BSX_SCOPED_LOCK lock(m_mtx_chain);
            if ((int)m_block_chain.size() < height + 1) {
                m_block_chain.resize(height + 1);
            }
            m_block_chain[height] = std::make_pair(height, new_block);
        }

        return 0;
    }

    int announceBlock(int height)
    {
        std::vector<unsigned char> block_data;
        std::string block_hex;
        {
            BSX_SCOPED_LOCK lock(m_mtx_chain);
            if ((int)m_block_chain.size() < height + 1) {
                LOGE("MocktrumX Unknown block height: %d", height);
                return 1;
            }
            auto bh = m_block_chain[height].second;
            bh->to_bytes(block_data);
            auto block_hash = bh->getHash();
            LOGI("MocktrumX announceBlock: %d, %s", height, block_hash.ToString().c_str());
        }
        block_hex = bsx::hex_str(block_data);

        for (auto &[client_id, pclient] : m_map_clients) {
            if (!pclient->m_subscribed_headers) {
                continue;
            }
            json jparams = json::array();
            jparams.push_back({{"height", height}, {"hex", block_hex}});
            json jresult = {
                {"jsonrpc", "2"}, {"method", "blockchain.headers.subscribe"}, {"params", jparams}};
            std::string rsp_body = jresult.dump() + "\n";
            send(*pclient, (unsigned char *)rsp_body.data(), rsp_body.size());
        }
        return 0;
    }

    int setBlockChain(std::vector<std::pair<int, std::shared_ptr<bsx::BlockHeader>>> block_chain)
    {
        LOGI("MocktrumX setBlockChain: height %zu", block_chain.size() - 1);
        {
            BSX_SCOPED_LOCK lock(m_mtx_chain);
            m_block_chain = block_chain;
        }
        return 0;
    }

    int numSubscribedClients()
    {
        int rv{0};
        for (const auto &[client_id, pclient] : m_map_clients) {
            if (!pclient->m_subscribed_headers) {
                continue;
            }
            rv++;
        }
        return rv;
    }

    int m_port;
    int m_server_fd{-1};
    std::atomic<bool> m_running{false};
    std::thread m_thread;
    BSX_MUTEX m_mtx_chain;
    std::vector<std::pair<int, std::shared_ptr<bsx::BlockHeader>>> m_block_chain;

  private:
    std::string m_server_name{"MocktrumX 0.0.1"};
    std::string m_server_version{"1.4"};
    std::map<int, std::shared_ptr<MocktriumClient>> m_map_clients;
};

static MockElectrumServer mock_electrum_server;

void *setup_test_coins_interface(const MunitParameter params[], void *user_data)
{
    mock_electrum_server.start();
    module.setDataDir("/tmp/mbsx_unittests");
    module.setDataChainType(bsx::ChainParams::REGTEST);
    module.m_bridge_enabled = false;

    writeGlueKey("/tmp/mbsx_unittests");

    munit_assert(0 == module.initialise());
    return nullptr;
}

void teardown_test_coins_interface(void *fixture)
{
    mock_electrum_server.stop();
    module.finalise();
}

// LTC PoW is checked on the scrypt hash of the header, not the sha256d block hash
bool check_header_pow(std::shared_ptr<bsx::CoinInterface> c_i,
                      std::shared_ptr<bsx::btc_base::BlockHeader> bh)
{
    uint256 pow_hash;
    auto bh_ltc = std::dynamic_pointer_cast<bsx::ltc::BlockHeader>(bh);
    if (bh_ltc) {
        munit_assert(0 == bh_ltc->getPoWHash(pow_hash));
    } else {
        pow_hash = bh->getHash();
    }
    return c_i->checkProofOfWork(pow_hash, bh->m_bits);
}

int append_block(std::vector<std::pair<int, std::shared_ptr<bsx::BlockHeader>>> &block_chain,
                 std::shared_ptr<bsx::CoinInterface> c_i, bsx::RandomContext &random_context,
                 int difficulty_multiplier = 1)
{
    munit_assert(block_chain.size() > 0);
    auto last_block = block_chain.back();
    int prev_height = last_block.first;
    auto bh_prev = last_block.second;
    auto bh = c_i->getBlockHeader();
    uint256 iprev_block_hash;
    bh_prev->getBlockHash(iprev_block_hash);
    std::vector<unsigned char> block_hash(32);
    auto bh_ltc = std::dynamic_pointer_cast<bsx::btc_base::BlockHeader>(bh);
    auto bh_prev_ltc = std::dynamic_pointer_cast<bsx::btc_base::BlockHeader>(bh_prev);

    bh_ltc->m_version = bh_prev_ltc->m_version;
    bh_ltc->m_time = bh_prev_ltc->m_time + 1;
    memcpy(bh_ltc->m_hash_prev_block, iprev_block_hash.data(), 32);
    for (size_t i = 0; i < 32; i++) {
        bh_ltc->m_hash_merkle_root[i] = random_context.randomInt(0, 255);
    }

    if (difficulty_multiplier > 1) {
        arith_uint256 bn_target;
        bn_target.SetCompact(bh_prev_ltc->m_bits);
        bn_target /= difficulty_multiplier;
        bh_ltc->m_bits = bn_target.GetCompact();
    } else {
        bh_ltc->m_bits = bh_prev_ltc->m_bits;
    }
    bh_ltc->m_nonce = 0;

    int max_tries{100000};
    while (max_tries > 0 && bh_ltc->m_nonce < std::numeric_limits<uint32_t>::max() &&
           !check_header_pow(c_i, bh_ltc)) {
        ++bh_ltc->m_nonce;
        --max_tries;
    }
    munit_assert(max_tries > 0);

    block_chain.push_back(std::make_pair(prev_height + 1, bh_ltc));
    return 0;
}

// Pinned against independently generated vectors, since a wrong layout is only visible once the host
// refuses to sign.
static void checkMakePsbt(const bsx::CoinInterface &ci, const char *expected)
{
    auto tx = ci.getTransaction();
    tx->setVersion(2);
    tx->setLocktime(0);

    std::map<int, bsx::SwapInput> prevouts;
    bsx::SwapInput si;
    si.m_outpoint = ci.getOutpoint();
    memset(si.m_outpoint->txid_data(), 0x11, 32);
    si.m_outpoint->setVout(3);
    si.m_output = ci.getOutput();
    si.m_output->setValue(500000);
    munit_assert(0 == bsx::decode_hex(*si.m_output->script(),
                                      "0014cccccccccccccccccccccccccccccccccccccccc"));
    prevouts[0] = si;

    auto txin = tx->makeInput();
    munit_assert(0 == txin->setPrevout(si.m_outpoint.get()));
    txin->setSequence(0xfffffffd);
    tx->m_vin.push_back(std::move(txin));

    const char *out_scripts[2] = {"0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                  "0020bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                                  "bbbbbbbbbbbbbbbbbbbbbbbb"};
    const int64_t out_values[2] = {1000, 200000};
    for (int i = 0; i < 2; ++i) {
        auto txout = tx->makeOutput();
        txout->setValue(out_values[i]);
        munit_assert(0 == bsx::decode_hex(*txout->script(), out_scripts[i]));
        tx->m_vout.push_back(std::move(txout));
    }

    std::vector<unsigned char> psbt;
    munit_assert(0 == ci.makePsbt(psbt, *tx, prevouts));
    const std::string psbt_hex = bsx::hex_str(psbt);
    munit_assert_string_equal(psbt_hex.c_str(), expected);

    // A prevout that does not belong to the input it is keyed under would
    // have the host sign for the wrong amount.
    prevouts[0].m_outpoint->setVout(4);
    munit_assert(0 != ci.makePsbt(psbt, *tx, prevouts));
    prevouts.clear();
    munit_assert(0 != ci.makePsbt(psbt, *tx, prevouts));
}

MunitResult test_coins_interface(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    munit_assert(0 != module.addCi(bsx::Coins::LTC));

    auto ci_none = module.ci(-1);
    munit_assert(!ci_none);

    auto ci_from = module.ci(bsx::Coins::LTC);
    munit_assert(ci_from->coinType() == bsx::Coins::LTC);

    {
        std::string str_error;
        const int64_t now = 1000000;
        munit_assert(ci_from->checkFeeRate(2000, now, str_error));
        munit_assert(ci_from->checkFeeRate(1000, now, str_error));
        munit_assert(!ci_from->checkFeeRate(999, now, str_error));
        munit_assert(!ci_from->checkFeeRate(1000 * 1000 + 1, now, str_error));
        ci_from->m_est_fee_rate = 10000;
        ci_from->m_est_fee_rate_at = now;
        munit_assert(ci_from->checkFeeRate(100000, now, str_error));
        munit_assert(!ci_from->checkFeeRate(100001, now, str_error));
        // A stale estimate no longer tightens the bound.
        munit_assert(ci_from->checkFeeRate(100001, now + 3 * 60 * 60, str_error));
        ci_from->m_est_fee_rate = -1;
    }
    {
        // A market under 1 sat/vB doesn't lower the ceiling, nor raise the floor
        std::string str_error;
        const int64_t now = 1000000;
        munit_assert(module.ci(bsx::Coins::BTC) || 0 == module.addCi(bsx::Coins::BTC));
        auto btc = module.ci(bsx::Coins::BTC);
        btc->setServerFeeRate(1, 195, now);
        munit_assert(btc->checkFeeRate(195, now, str_error));
        munit_assert(btc->checkFeeRate(3000, now, str_error));
        munit_assert(btc->checkFeeRate(10000, now, str_error));
        munit_assert(!btc->checkFeeRate(10001, now, str_error));
        munit_assert_string_equal(str_error.c_str(),
                                  "BTC fee rate 10001 above 10000, the most at the estimated 195");
        btc->setServerFeeRate(1, 1001, now);
        munit_assert(btc->checkFeeRate(10010, now, str_error));
        munit_assert(!btc->checkFeeRate(10011, now, str_error));
        btc->m_server_fee_rates.clear();
        btc->m_est_fee_rate = -1;
    }
    {
        auto response = std::make_shared<bsx::ElectrumResponse>();
        response->m_coin_type = bsx::Coins::LTC;
        response->m_jdata = {{"result", 1.0}};
        munit_assert(0 == module.processEstimateFee(response));
        munit_assert_int64(ci_from->m_est_fee_rate, ==, ci_from->maxFeeRate());
        response->m_jdata = {{"result", 0.0001}};
        munit_assert(0 == module.processEstimateFee(response));
        munit_assert_int64(ci_from->m_est_fee_rate, ==, 10000);
        response->m_client_id = 2;
        response->m_jdata = {{"result", 1.0}};
        munit_assert(0 == module.processEstimateFee(response));
        munit_assert_int64(ci_from->m_est_fee_rate, ==, 20000);
        response->m_jdata = {{"result", 0.00015}};
        munit_assert(0 == module.processEstimateFee(response));
        munit_assert_int64(ci_from->m_est_fee_rate, ==, 15000);
        response->m_jdata = {{"result", 0.00002}};
        munit_assert(0 == module.processEstimateFee(response));
        munit_assert_int64(ci_from->m_est_fee_rate, ==, 4000);
        response->m_jdata = {{"result", 1.0}};
        munit_assert(0 == module.processRelayFee(response));
        munit_assert_int64(ci_from->m_est_fee_rate, ==, 4000);

        const int64_t now = 1000000;
        ci_from->m_server_fee_rates.clear();
        ci_from->setServerFeeRate(1, 10000, now);
        ci_from->setServerFeeRate(2, 50000, now + bsx::FEE_ESTIMATE_MAX_AGE - 1);
        munit_assert_int64(ci_from->m_est_fee_rate, ==, 20000);
        ci_from->setServerFeeRate(2, 50000, now + bsx::FEE_ESTIMATE_MAX_AGE);
        munit_assert_int64(ci_from->m_est_fee_rate, ==, 50000);

        ci_from->m_server_fee_rates.clear();
        munit_assert(0 == module.processRelayFee(response));
        munit_assert_int64(ci_from->m_est_fee_rate, ==, ci_from->maxFeeRate());
        ci_from->m_est_fee_rate = -1;
    }
    {
        std::string str_error;
        auto response = std::make_shared<bsx::ElectrumResponse>();
        response->m_coin_type = bsx::Coins::LTC;
        response->m_client_id = 1;
        response->m_request.m_message_type = bsx::ElectrumMessageTypes::ESTIMATE_LOW_FEE;
        response->m_jdata = {{"result", 0.0001}};
        munit_assert(0 == module.processElectrumResponse(response));
        munit_assert_int64(ci_from->m_est_low_fee_rate, ==, 10000);
        munit_assert_int64(ci_from->m_est_fee_rate, ==, -1);
        const int64_t at = ci_from->m_est_low_fee_rate_at;
        munit_assert(ci_from->checkFeeRate(8000, at, str_error));
        munit_assert(!ci_from->checkFeeRate(7999, at, str_error));
        munit_assert(!ci_from->checkFeeRateFloor(7999, at, str_error));
        // A stale estimate gives no floor
        munit_assert(ci_from->checkFeeRateFloor(7999, at + bsx::FEE_ESTIMATE_MAX_AGE, str_error));
        response->m_jdata = {{"result", -1}};
        munit_assert(0 == module.processElectrumResponse(response));
        munit_assert_int64(ci_from->m_est_low_fee_rate, ==, 10000);
        ci_from->setServerLowFeeRate(2, 1000000, at);
        munit_assert_int64(ci_from->m_est_low_fee_rate, ==, 10000);
        munit_assert(ci_from->checkFeeRateFloor(8000, at, str_error));
        ci_from->setServerLowFeeRate(2, 100, at);
        munit_assert_int64(ci_from->m_est_low_fee_rate, ==, 100);
        ci_from->m_server_low_fee_rates.clear();
        ci_from->m_est_low_fee_rate = -1;
        ci_from->m_est_fee_rate_from_relay = false;
        ci_from->m_fee_estimates_disputed = false;
    }

    // Test formatAmount
    munit_assert(ci_from->exp() == 8);
    std::string fa;
    fa = ci_from->formatAmount(123456789);
    munit_assert_string_equal(fa.c_str(), "1.23456789");
    fa = ci_from->formatAmount(0);
    munit_assert_string_equal(fa.c_str(), "0.00000000");
    fa = ci_from->formatAmount(1);
    munit_assert_string_equal(fa.c_str(), "0.00000001");
    fa = ci_from->formatAmount(-100000000);
    munit_assert_string_equal(fa.c_str(), "-1.00000000");
    fa = ci_from->formatAmount(ci_from->Coin());
    munit_assert_string_equal(fa.c_str(), "1.00000000");
    fa = ci_from->formatAmount(ci_from->MaxMoney());
    munit_assert_string_equal(fa.c_str(), "84000000.00000000");
    // display_scale < scale truncates to the first N decimals (no rounding)
    fa = ci_from->formatAmount(123456789, 4);
    munit_assert_string_equal(fa.c_str(), "1.2345");
    // display_scale > scale pads the stored decimals out to display_scale places
    fa = ci_from->formatAmount(123456789, 12);
    munit_assert_string_equal(fa.c_str(), "1.234567890000");

    // Test amountFromString
    int64_t av{-1};
    munit_assert(0 == ci_from->amountFromString(av, "1"));
    munit_assert(av == 100000000);
    munit_assert(0 == ci_from->amountFromString(av, "0.00000001"));
    munit_assert(av == 1);
    munit_assert(0 == ci_from->amountFromString(av, "1.23456789"));
    munit_assert(av == 123456789);
    munit_assert(0 == ci_from->amountFromString(av, "0.1"));
    munit_assert(av == 10000000);
    munit_assert(0 == ci_from->amountFromString(av, "-1.5"));
    munit_assert(av == -150000000);
    munit_assert(0 == ci_from->amountFromString(av, "0"));
    munit_assert(av == 0);
    munit_assert(0 == ci_from->amountFromString(av, "84000000"));
    munit_assert(av == ci_from->MaxMoney());
    // The value formatAmount produced must parse back to what produced it.
    munit_assert(0 == ci_from->amountFromString(av, ci_from->formatAmount(123456789)));
    munit_assert(av == 123456789);

    munit_assert(0 != ci_from->amountFromString(av, ""));
    munit_assert(0 != ci_from->amountFromString(av, "-"));
    munit_assert(0 != ci_from->amountFromString(av, "1.2.3"));
    munit_assert(0 != ci_from->amountFromString(av, "1e8"));
    munit_assert(0 != ci_from->amountFromString(av, " 1"));
    munit_assert(0 != ci_from->amountFromString(av, "92233720368.54775808"));

    // More decimals than the coin has: rejected by default, rounded or floored
    // only when the caller says which it wants.
    munit_assert(0 != ci_from->amountFromString(av, "0.000000001"));
    munit_assert(0 == ci_from->amountFromString(av, "0.000000015", 1));
    munit_assert(av == 2);
    munit_assert(0 == ci_from->amountFromString(av, "0.000000015", -1));
    munit_assert(av == 1);

    checkMakePsbt(*ci_from,
                  "70736274ff01fb04020000000102040200000001030400000000010401010105010201920100"
                  "00010e201111111111111111111111111111111111111111111111111111111111111111010f"
                  "0403000000011004fdffffff01011f20a1070000000000160014cccccccccccccccccccccccc"
                  "cccccccccccccccc0103040100000000010308e8030000000000000104160014aaaaaaaaaaaa"
                  "aaaaaaaaaaaaaaaaaaaaaaaaaaaa00010308400d0300000000000104220020bbbbbbbbbbbbbb"
                  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb00");
    // The same packet without Litecoin's mweb kernel count
    const bsx::btc::Interface ci_btc(nullptr, bsx::ChainParams::REGTEST);
    checkMakePsbt(ci_btc,
                  "70736274ff01fb04020000000102040200000001030400000000010401010105010200010e20"
                  "1111111111111111111111111111111111111111111111111111111111111111010f04030000"
                  "00011004fdffffff01011f20a1070000000000160014cccccccccccccccccccccccccccccccc"
                  "cccccccc0103040100000000010308e8030000000000000104160014aaaaaaaaaaaaaaaaaaaa"
                  "aaaaaaaaaaaaaaaaaaaa00010308400d0300000000000104220020bbbbbbbbbbbbbbbbbbbbbb"
                  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb00");

    auto output = ci_from->getOutput();
    auto &output_ref = *output;
    munit_assert(typeid(output_ref) == typeid(bsx::ltc::Output));

    auto &txout = *static_pointer_cast<bsx::ltc::Output>(output);
    txout.m_script.resize(5);
    munit_assert(output->script()->size() == 5);

    uint32_t sequence;
    std::string str_error;
    munit_assert(0 == ci_from->getExpectedSequence(sequence, bsx::TxLockTypes::SEQUENCE_LOCK_TIME,
                                                   24 * 60, str_error));
    munit_assert(0 == ci_from->getExpectedSequence(sequence, bsx::TxLockTypes::SEQUENCE_LOCK_TIME,
                                                   48 * 60 * 60, str_error));
    munit_assert(sequence == 4194642);

    std::string str_test_key_0 = "002a54c05d802210d63d0a1f9fd04eb9520e65d5db4eaabd8fcb47ddd144afe7";
    std::vector<unsigned char> vk0, pk0, pk0e;
    munit_assert(0 == bsx::decode_hex(vk0, str_test_key_0));
    munit_assert(0 == ci_from->m_context->getPubkey(pk0, vk0));
    munit_assert(bsx::hex_str(pk0) ==
                 "02af84fc6f5f1ad0b8b58172a0097270fa1525d2fb6fd98473c61dc7384e83c85d");

    auto tx = ci_from->getTransaction();
    tx->setVersion(2);
    tx->setLocktime(0);
    auto tx_btc = dynamic_cast<bsx::btc_base::Transaction *>(tx.get());
    munit_assert(tx_btc != nullptr);

    std::vector<unsigned char> sig, prevout_script, txb;
    int64_t prevout_value{1};
    bsx::SignatureHashes hash_cache;

    auto txin = tx->makeInput();
    auto txinp = dynamic_cast<bsx::ltc::Input *>(txin.get());
    txinp->m_sequence = 1;
    std::vector<unsigned char> tmp_v;
    munit_assert(
        0 ==
        bsx::decode_hex(tmp_v, "0101010101010101010101010101010101010010101010101010101010101010"));
    munit_assert(tmp_v.size() == 32);
    memcpy(txinp->m_prevout.m_txid, tmp_v.data(), 32);
    txinp->m_prevout.m_n = 0;
    tx->m_vin.push_back(std::move(txin));
    {
        auto txout = tx->makeOutput();
        tx->m_vout.push_back(std::move(txout));
    }

    munit_assert(0 < tx->to_bytes(txb, false, false));

    munit_assert(0 == bsx::decode_hex(prevout_script, "a15143aa086e05e3b5a73046"));

    munit_assert(
        0 == ci_from->getTxSignature(sig, hash_cache, vk0, txb, 0, prevout_script, prevout_value));
    munit_assert(
        0 == ci_from->verifyTxSignature(txb, sig, pk0.data(), 0, prevout_script, prevout_value));

    // verifyTxSignature takes the hash_type from the last byte of the signature,
    // which a peer controls.  It must be bound into the digest, or a signature
    // committing to all outputs could be replayed as one that commits to none.
    munit_assert(sig.back() == bsx::btc_base::SIGHASH_ALL);
    const std::vector<unsigned char> mutated_hash_types = {
        bsx::btc_base::SIGHASH_NONE, bsx::btc_base::SIGHASH_SINGLE,
        bsx::btc_base::SIGHASH_ALL | bsx::btc_base::SIGHASH_ANYONECANPAY,
        bsx::btc_base::SIGHASH_NONE | bsx::btc_base::SIGHASH_ANYONECANPAY, 0x00};
    for (unsigned char mutated_hash_type : mutated_hash_types) {
        std::vector<unsigned char> mutated_sig = sig;
        mutated_sig.back() = mutated_hash_type;
        munit_assert(0 != ci_from->verifyTxSignature(txb, mutated_sig, pk0.data(), 0,
                                                     prevout_script, prevout_value));
    }
    // Truncating the hash_type byte off entirely must not verify either
    {
        std::vector<unsigned char> truncated_sig(sig.begin(), sig.end() - 1);
        munit_assert(0 != ci_from->verifyTxSignature(txb, truncated_sig, pk0.data(), 0,
                                                     prevout_script, prevout_value));
    }

    // Signed over rather than mutated: the digest agrees, so only the check does.
    for (int alt_hash_type : {0x04, static_cast<int>(bsx::btc_base::SIGHASH_NONE)}) {
        unsigned char alt_sig_hash[32];
        bsx::SignatureHashes alt_hash_cache;
        munit_assert(0 == ci_from->getSignatureHash(alt_sig_hash, prevout_script, tx.get(), 0,
                                                    alt_hash_type, prevout_value, alt_hash_cache));
        std::vector<unsigned char> alt_sig;
        munit_assert(0 == ci_from->m_context->signECDSA(alt_sig, alt_sig_hash, vk0.data()));
        alt_sig.push_back(static_cast<unsigned char>(alt_hash_type));
        munit_assert(0 != ci_from->verifyTxSignature(txb, alt_sig, pk0.data(), 0, prevout_script,
                                                     prevout_value));
    }

    // Chain-fetched txs are witness-serialised; getTxid and getTxOutput must
    // parse past the witness marker/flag.
    {
        auto wtx = ci_from->getTransaction();
        wtx->setVersion(2);
        wtx->setLocktime(0);
        auto wtxin = wtx->makeInput();
        auto wtxinp = dynamic_cast<bsx::ltc::Input *>(wtxin.get());
        wtxinp->m_sequence = 1;
        memcpy(wtxinp->m_prevout.m_txid, tmp_v.data(), 32);
        wtxinp->m_prevout.m_n = 0;
        munit_assert(0 == wtxin->setWitnessData({{0x30, 0x44, 0x02, 0x20}, pk0}));
        wtx->m_vin.push_back(std::move(wtxin));

        std::vector<unsigned char> wscript;
        munit_assert(0 == bsx::decode_hex(wscript, "0014d489bb5f14011e7798fbdb70e2427d572f5939a4"));
        auto wtxout = wtx->makeOutput();
        wtxout->setValue(123456);
        *wtxout->script() = wscript;
        wtx->m_vout.push_back(std::move(wtxout));

        std::vector<unsigned char> wtx_data;
        munit_assert(0 < wtx->to_bytes(wtx_data, false, /* with_witness */ true));

        std::vector<unsigned char> expected_txid(32);
        munit_assert(0 == wtx->getTxid(expected_txid.data()));

        std::vector<unsigned char> got_txid, got_script;
        int64_t got_value{0};
        munit_assert(0 == ci_from->getTxid(got_txid, wtx_data));
        munit_assert(got_txid == expected_txid);
        munit_assert(0 == ci_from->getTxOutput(got_script, got_value, wtx_data, 0));
        munit_assert(got_script == wscript);
        munit_assert(got_value == 123456);
        munit_assert(0 != ci_from->getTxOutput(got_script, got_value, wtx_data, 1));
    }

    // Test sumkeys
    std::vector<unsigned char> k1, k2, K1, K2, KS, KSs;
    bsx::secure_bytes ks;
    munit_assert(0 == bsx::decode_hex(
                          k1, "e6b8e7c2ca3a88fe4f28591aa0f91fec340179346559e4ec430c2531aecc19aa"));
    munit_assert(0 == bsx::decode_hex(
                          k2, "b725b6359bd2b510d9d5a7bba7bdee17abbf113253f6338ea50a8f0cf45fd0d0"));
    munit_assert(0 == ci_from->sumKeys(ks, k1, k2));
    munit_assert(bsx::hex_str(ks.data(), ks.size()) ==
                 "9dde9df8660d3e0f28fe00d648b70e052511ad800a07783f284455b1d2f5a939");
    munit_assert(0 == ci_from->getPubkey(K1, k1));
    munit_assert(0 == ci_from->getPubkey(K2, k2));
    munit_assert(0 == ci_from->sumPubkeys(KS, K1, K2));
    munit_assert(bsx::hex_str(KS) ==
                 "028c30392e35620af0787b363a03cf9a695336759664436e1f609481c869541a5c");
    munit_assert(0 == ci_from->getPubkey(KSs, ks));
    munit_assert(KS == KSs);

    // Test getScriptForAddress
    std::vector<unsigned char> script_pubkey;
    munit_assert(0 == ci_from->getScriptForAddress(script_pubkey,
                                                   "rltc1q6jymkhc5qy080x8mmdcwysna2uh4jwdyutx5pa"));
    munit_assert(bsx::hex_str(script_pubkey) == "0014d489bb5f14011e7798fbdb70e2427d572f5939a4");

    munit_assert(0 == ci_from->getScriptForAddress(
                          script_pubkey,
                          "rltc1qkd9uq92x8ugmu7dnp9lzgrzq9hqw7hpzln6mx9m5shha0x4vl3wqvzhtle"));
    munit_assert(bsx::hex_str(script_pubkey) ==
                 "0020b34bc015463f11be79b3097e240c402dc0ef5c22fcf5b3177485efd79aacfc5c");

    // Test chain
    bsx::RandomContext random_context;
    munit_assert(0 == random_context.initialise());

    {
        auto electrum_client = std::make_shared<bsx::ElectrumClient>(module.m_time);

        std::string server_url{"tcp://127.0.0.1:5044"};
        munit_assert(0 == electrum_client->initialise(server_url, ci_from.get(),
                                                      module.m_random_context.randomInt(), 0));
        // electrum_client->m_main_loop_cv = &module.m_cv;
        ci_from->addElectrumServer(std::move(electrum_client));
    }

    auto bh = ci_from->getBlockHeader();
    auto bh_ltc = std::dynamic_pointer_cast<bsx::btc_base::BlockHeader>(bh);
    bh_ltc->m_version = 1;
    bh_ltc->m_time = 1778696840;
    for (size_t i = 0; i < 32; i++) {
        bh_ltc->m_hash_prev_block[i] = random_context.randomInt(0, 255);
    }
    for (size_t i = 0; i < 32; i++) {
        bh_ltc->m_hash_merkle_root[i] = random_context.randomInt(0, 255);
    }
    bh_ltc->m_bits = 0x207fffff;
    bh_ltc->m_nonce = 0;
    int max_tries{100000};
    while (max_tries > 0 && bh_ltc->m_nonce < std::numeric_limits<uint32_t>::max() &&
           !check_header_pow(ci_from, bh_ltc)) {
        ++bh_ltc->m_nonce;
        --max_tries;
    }
    munit_assert(max_tries > 0);
    std::vector<std::pair<int, std::shared_ptr<bsx::BlockHeader>>> block_chain_1;
    block_chain_1.push_back(std::make_pair(10, bh_ltc));

    uint256 chain_work;
    munit_assert(0 == chain_work.FromStr(
                          "00000000000000000000000000000000000000000000000000000000000003ee"));
    munit_assert(nullptr != ci_from->newChainAnchorDBLock(10, chain_work, bh_ltc));

    for (size_t i = 0; i < 30; i++) {
        delay_ms(500);
        if (mock_electrum_server.numSubscribedClients() > 0) {
            break;
        }
    }
    munit_assert(mock_electrum_server.numSubscribedClients() == 1);

    munit_assert(0 == append_block(block_chain_1, ci_from, random_context));
    munit_assert(0 == mock_electrum_server.addBlock(block_chain_1.back().first,
                                                    block_chain_1.back().second));
    munit_assert(0 == mock_electrum_server.announceBlock(block_chain_1.back().first));

    for (size_t i = 0; i < 30; i++) {
        delay_ms(500);
        if (ci_from->getChainHeight() > 10) {
            break;
        }
    }
    munit_assert(ci_from->getChainHeight() == 11);

    munit_assert(0 == append_block(block_chain_1, ci_from, random_context));
    munit_assert(0 == mock_electrum_server.addBlock(block_chain_1.back().first,
                                                    block_chain_1.back().second));
    munit_assert(0 == append_block(block_chain_1, ci_from, random_context));
    munit_assert(0 == mock_electrum_server.addBlock(block_chain_1.back().first,
                                                    block_chain_1.back().second));
    munit_assert(0 == mock_electrum_server.announceBlock(block_chain_1.back().first));

    for (size_t i = 0; i < 30; i++) {
        delay_ms(500);
        if (ci_from->getChainHeight() > 12) {
            break;
        }
    }
    munit_assert(ci_from->getChainHeight() == 13);

    std::vector<std::pair<int, std::shared_ptr<bsx::BlockHeader>>> block_chain_2;
    block_chain_2.resize(10);
    block_chain_2.push_back(block_chain_1[0]);
    block_chain_2.push_back(block_chain_1[1]); // Fork chain from block 12
    for (size_t i = 0; i < 4; ++i) {
        munit_assert(0 == append_block(block_chain_2, ci_from, random_context));
    }
    munit_assert(0 == mock_electrum_server.setBlockChain(block_chain_2));
    munit_assert(0 == mock_electrum_server.announceBlock(block_chain_2.back().first));

    for (size_t i = 0; i < 30; i++) {
        delay_ms(500);
        if (ci_from->getChainHeight() > 14) {
            break;
        }
    }
    munit_assert(ci_from->getChainHeight() == 15);

    // Regtest never retargets, so a shorter chain claiming more work is refused
    for (size_t i = 0; i < 4; ++i) {
        block_chain_2.pop_back();
    }
    munit_assert(0 == append_block(block_chain_2, ci_from, random_context));
    munit_assert(0 == append_block(block_chain_2, ci_from, random_context, 4));
    munit_assert(0 == mock_electrum_server.setBlockChain(block_chain_2));
    munit_assert(0 == mock_electrum_server.announceBlock(block_chain_2.back().first));
    for (size_t i = 0; i < 6; i++) {
        delay_ms(500);
        if (ci_from->getChainHeight() == 13) {
            break;
        }
    }
    munit_assert(ci_from->getChainHeight() == 15);

    return MUNIT_OK;
}

MunitResult test_dest_script_follows_the_chain(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    munit_assert(0 == module.addCi(bsx::Coins::PART));
    auto ci_ltc = module.ci(bsx::Coins::LTC);
    auto ci_part = module.ci(bsx::Coins::PART);
    munit_assert(ci_ltc && ci_part);

    const std::vector<unsigned char> pkh(20, 0x42);
    std::vector<unsigned char> ltc_script, part_script, converted;
    munit_assert(0 == ci_ltc->getScriptForPubkeyHash(ltc_script, pkh));
    munit_assert(0 == ci_part->getScriptForPubkeyHash(part_script, pkh));
    munit_assert(ltc_script != part_script);

    munit_assert(0 == ci_ltc->convertScriptForThisChain(converted, part_script));
    munit_assert(converted == ltc_script);
    munit_assert(0 == ci_part->convertScriptForThisChain(converted, ltc_script));
    munit_assert(converted == part_script);

    munit_assert(0 == ci_ltc->convertScriptForThisChain(converted, ltc_script));
    munit_assert(converted == ltc_script);
    munit_assert(0 == ci_part->convertScriptForThisChain(converted, part_script));
    munit_assert(converted == part_script);

    std::vector<unsigned char> p2wsh(34, 0x00);
    p2wsh[1] = 32;
    munit_assert(0 == ci_part->convertScriptForThisChain(converted, p2wsh));
    munit_assert(converted == p2wsh);

    // A follower's lock tx b refund pays its change: a chain from key hash converted, an
    // address it gave as it is, though P2PKH on LTC looks like PART's key hash script
    bsx::BSXContext context;
    std::vector<unsigned char> k1(32, 0x11), k2(32, 0x22), kbs(32), Kbs, lock_pkh(20);
    munit_assert(0 == context.sumKeys(kbs.data(), k1.data(), k2.data()));
    munit_assert(0 == context.getPubkey(Kbs, kbs));
    munit_assert(0 == bsx::get_pubkeyid(lock_pkh.data(), Kbs.data()));
    bsx::SwapTx lock_b;
    lock_b.m_txid.assign(32, 0xab);
    lock_b.m_txout_n = 1;
    lock_b.m_txout_value = 100000000;
    munit_assert(0 == ci_ltc->getScriptForPubkeyHash(lock_b.m_txout_script, lock_pkh));
    bsx::SwapInfo swap_info;
    swap_info.m_swap_id.assign(28, 0x01);
    swap_info.m_fee_rate_to = 1000;
    swap_info.m_change_script = part_script;
    const std::vector<std::span<const unsigned char>> vkeys = {k1, k2};
    for (const bool as_given : {false, true}) {
        swap_info.m_change_as_given = as_given;
        bsx::SwapTx refund;
        std::string str_error;
        munit_assert(0 ==
                     ci_ltc->createBLockSpendTx(refund, swap_info, lock_b, vkeys, str_error, true));
        auto tx = ci_ltc->getTransaction();
        const auto &raw = refund.m_tx_data;
        munit_assert_int(tx->from_bytes(raw.data(), raw.size()), ==, (int)raw.size());
        munit_assert(*tx->m_vout[0]->script() == (as_given ? part_script : ltc_script));
    }

    return MUNIT_OK;
}

static const char *ownership_proof_tx_hex =
    "02000000025151515151515151515151515151515151515151515151515151515151515151010000"
    "0000feffffff52525252525252525252525252525252525252525252525252525252525252520200"
    "000000feffffff020000000000000000226a20777777777777777777777777777777777777777777"
    "777777777777777777777700c2eb0b000000001600148320611ff032223c1f4bb1fbbd2291fd2b3f"
    "43d9ff64cd1d";

MunitResult test_ownership_proof_tx(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    auto ci = module.ci(bsx::Coins::LTC);
    munit_assert(ci != nullptr);

    const int64_t values[2] = {150000000, 50000000};
    std::vector<std::vector<unsigned char>> keys, pubkeys;
    std::vector<bsx::SwapInput> inputs;
    for (int i = 0; i < 2; i++) {
        std::vector<unsigned char> key(32, 0x31 + i), pubkey, pkh;
        munit_assert(0 == ci->m_context->getPubkey(pubkey, key));
        munit_assert(0 == ci->getPubkeyHash(pkh, pubkey));
        bsx::SwapInput si;
        si.m_outpoint = ci->getOutpoint();
        memset(si.m_outpoint->txid_data(), 0x51 + i, 32);
        si.m_outpoint->setVout(i + 1);
        si.m_output = ci->getOutput();
        si.m_output->setValue(values[i]);
        munit_assert(0 == ci->getScriptForPubkeyHash(*si.m_output->script(), pkh));
        keys.push_back(key);
        pubkeys.push_back(pubkey);
        inputs.push_back(si);
    }
    unsigned char commitment[32];
    memset(commitment, 0x77, 32);

    std::vector<unsigned char> txb;
    munit_assert(0 == ci->createOwnershipProofTx(txb, inputs, commitment));
    const std::string txb_hex = bsx::hex_str(txb.data(), txb.size());
    munit_assert_string_equal(txb_hex.c_str(), ownership_proof_tx_hex);
    auto tx = ci->getTransaction();
    munit_assert((int)txb.size() == tx->from_bytes(txb.data(), txb.size()));
    munit_assert_int(tx->version(), ==, 2);
    munit_assert_uint32(tx->locktime(), ==, bsx::CoinInterface::OWNERSHIP_PROOF_LOCKTIME);
    munit_assert_size(tx->m_vin.size(), ==, 2);
    for (size_t i = 0; i < 2; i++) {
        munit_assert(tx->m_vin[i]->matchPrevout(inputs[i].m_outpoint.get()));
        munit_assert_uint32(tx->m_vin[i]->sequence(), ==, 0xfffffffe);
    }
    std::vector<unsigned char> commitment_script = {0x6a, 0x20};
    commitment_script.insert(commitment_script.end(), commitment, commitment + 32);
    munit_assert_size(tx->m_vout.size(), ==, 2);
    munit_assert_int64(tx->m_vout[0]->value(), ==, 0);
    munit_assert(*tx->m_vout[0]->script() == commitment_script);
    munit_assert_int64(tx->m_vout[1]->value(), ==, values[0] + values[1]);
    munit_assert(*tx->m_vout[1]->script() == *inputs[0].m_output->script());

    std::map<int, bsx::SwapInput> prevouts = {{0, inputs[0]}, {1, inputs[1]}};
    std::vector<unsigned char> signed_txb(txb);
    munit_assert_int(2, ==, ci->signTx(signed_txb, prevouts, {keys.begin(), keys.end()}));
    auto signed_tx = ci->getTransaction();
    munit_assert((int)signed_txb.size() ==
                 signed_tx->from_bytes(signed_txb.data(), signed_txb.size()));
    unsigned char txid[32], signed_txid[32];
    munit_assert(0 == tx->getTxid(txid));
    munit_assert(0 == signed_tx->getTxid(signed_txid));
    munit_assert_memory_equal(32, txid, signed_txid);
    for (size_t i = 0; i < 2; i++) {
        std::vector<std::vector<unsigned char>> witness;
        munit_assert(0 == signed_tx->m_vin[i]->getWitnessData(witness));
        munit_assert_size(witness.size(), ==, 2);
        munit_assert(witness[1] == pubkeys[i]);
        std::vector<unsigned char> pkh, script_code = {0x76, 0xa9, 0x14};
        munit_assert(0 == ci->getPubkeyHash(pkh, pubkeys[i]));
        script_code.insert(script_code.end(), pkh.begin(), pkh.end());
        script_code.push_back(0x88);
        script_code.push_back(0xac);
        munit_assert(0 == ci->verifyTxSignature(txb, witness[0], pubkeys[i].data(), i, script_code,
                                                values[i]));
    }

    return MUNIT_OK;
}

// Encoded by the glue's interfaces over pkh 01..14 and script hash 01..20
static std::vector<unsigned char> dustScript(unsigned char first, unsigned char push, size_t len)
{
    std::vector<unsigned char> script(len, 0);
    script[0] = first;
    script[1] = push;
    return script;
}

MunitResult test_merkle_inner_node_tx(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    auto ci = module.ci(bsx::Coins::LTC);
    munit_assert(ci != nullptr);

    auto tx = ci->getTransaction();
    tx->m_vin.push_back(tx->makeInput());
    auto txout = tx->makeOutput();
    txout->setValue(1000);
    *txout->script() = {0x51, 0x51, 0x51, 0x51};
    tx->m_vout.push_back(std::move(txout));
    std::vector<unsigned char> txb;
    munit_assert(0 < tx->to_bytes(txb, false, false));
    munit_assert_size(txb.size(), ==, 64);

    munit_assert(ci->isValidTx(txb.data(), txb.size()));
    munit_assert(!ci->isValidTx(txb.data(), txb.size() - 1));
    std::vector<unsigned char> padded(txb);
    padded.push_back(0);
    munit_assert(!ci->isValidTx(padded.data(), padded.size()));
    const std::vector<unsigned char> zeros(64, 0x00), ones(64, 0xff);
    munit_assert(!ci->isValidTx(zeros.data(), zeros.size()));
    munit_assert(!ci->isValidTx(ones.data(), ones.size()));
    std::vector<unsigned char> no_inputs = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01};
    no_inputs.resize(no_inputs.size() + 8, 0x01);
    no_inputs.push_back(43);
    no_inputs.resize(no_inputs.size() + 43 + 4, 0x51);
    munit_assert(64 == ci->getTransaction()->from_bytes(no_inputs.data(), no_inputs.size()));
    munit_assert(!ci->isValidTx(no_inputs.data(), no_inputs.size()));

    uint256 leaf, sibling, root;
    memcpy(leaf.data(), txb.data(), 32);
    memcpy(sibling.data(), txb.data() + 32, 32);
    const auto is_tx = [&ci](const unsigned char *data, size_t data_len) {
        return ci->isValidTx(data, data_len);
    };
    munit_assert(0 != bsx::hash_merkle_root(root, {sibling}, leaf, 0, is_tx));
    munit_assert(0 == bsx::hash_merkle_root(root, {sibling}, leaf, 0,
                                            [](const unsigned char *, size_t) { return false; }));

    return MUNIT_OK;
}

MunitResult test_part_merkle_inner_node_tx(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::PART));
    auto ci = module.ci(bsx::Coins::PART);
    munit_assert(ci != nullptr);

    auto tx = ci->getTransaction();
    tx->m_vin.push_back(tx->makeInput());
    auto txout = tx->makeOutput();
    txout->setValue(1000);
    *txout->script() = {0x51, 0x51, 0x51, 0x51};
    tx->m_vout.push_back(std::move(txout));
    std::vector<unsigned char> txb;
    munit_assert(0 < tx->to_bytes(txb, false, true));
    munit_assert_size(txb.size(), ==, 64);
    munit_assert(ci->isValidTx(txb.data(), txb.size()));

    uint256 leaf, sibling, root;
    memcpy(leaf.data(), txb.data(), 32);
    memcpy(sibling.data(), txb.data() + 32, 32);
    const auto is_tx = [&ci](const unsigned char *data, size_t data_len) {
        return ci->isValidTx(data, data_len);
    };
    munit_assert(0 != bsx::hash_merkle_root(root, {sibling}, leaf, 0, is_tx));
    munit_assert(0 == bsx::hash_merkle_root(root, {sibling}, leaf, 0,
                                            [](const unsigned char *, size_t) { return false; }));

    return MUNIT_OK;
}

MunitResult test_dust_thresholds(const MunitParameter params[], void *data)
{
    bsx::btc::Interface btc(nullptr, bsx::ChainParams::MAINNET);
    bsx::ltc::Interface ltc(nullptr, bsx::ChainParams::MAINNET);
    bsx::part::Interface part(nullptr, bsx::ChainParams::MAINNET);
    bsx::firo::Interface firo(nullptr, bsx::ChainParams::MAINNET);
    munit_assert_int64(btc.dustThreshold(), ==, 1000);
    munit_assert_int64(ltc.dustThreshold(), ==, 2940);
    munit_assert_int64(part.dustThreshold(), ==, 1000);
    munit_assert_int64(firo.dustThreshold(), ==, 1000);
    return MUNIT_OK;
}

MunitResult test_key_proof(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::btc::Interface btc(&context, bsx::ChainParams::REGTEST);
    const char *msg = "proof kbsf owned for swap";
    const std::vector<unsigned char> offer_id(28, 0x11), bid_id(28, 0x22);
    const bsx::secure_bytes k(32, 0x07), other(32, 0x08);
    std::vector<unsigned char> pk, pk_other, proof, proven;
    munit_assert(0 == context.getPubkey(pk, k));
    munit_assert(0 == context.getPubkey(pk_other, other));

    munit_assert(0 == btc.signKeyProof(proof, k, msg, offer_id));
    munit_assert_size(proof.size(), ==, 97);
    munit_assert(std::equal(pk.begin(), pk.end(), proof.begin()));
    munit_assert(0 == btc.verifyKeyProof(proven, proof, msg, offer_id));
    munit_assert(proven == pk);

    munit_assert(0 != btc.verifyKeyProof(proven, proof, msg, bid_id));
    munit_assert(0 != btc.verifyKeyProof(proven, proof, "proof kbsl owned for swap", offer_id));
    std::vector<unsigned char> claimed = proof;
    std::copy(pk_other.begin(), pk_other.end(), claimed.begin());
    munit_assert(0 != btc.verifyKeyProof(proven, claimed, msg, offer_id));
    const std::vector<unsigned char> truncated(proof.begin(), proof.end() - 1);
    munit_assert(0 != btc.verifyKeyProof(proven, truncated, msg, offer_id));
    return MUNIT_OK;
}

MunitResult test_part_witness_bytes(const MunitParameter params[], void *data)
{
    bsx::ltc::Interface ltc(nullptr, bsx::ChainParams::MAINNET);
    bsx::part::Interface part(nullptr, bsx::ChainParams::MAINNET);
    std::vector<std::vector<unsigned char>> witness;
    part.getScriptLockTxDummyWitness(witness, std::vector<unsigned char>(71, 0));
    munit_assert_size(part.getWitnessStackSerialisedLength(witness), ==, 220);
    const bsx::btc_base::Interface &part_base = part;
    munit_assert_size(part_base.getWitnessStackSerialisedLength(witness), ==, 220);
    munit_assert_size(ltc.getWitnessStackSerialisedLength(witness), ==, 222);
    std::vector<std::vector<std::vector<unsigned char>>> witnesses{witness, witness};
    munit_assert_size(part.getWitnessStackSerialisedLength(witnesses), ==, 440);
    munit_assert_size(ltc.getWitnessStackSerialisedLength(witnesses), ==, 442);

    // basicswap sized the mainnet lock refund tx of 2026-10-05 at 204
    auto tx = part.getTransaction();
    tx->m_vin.push_back(tx->makeInput());
    auto txout = tx->makeOutput();
    *txout->script() = dustScript(0x00, 32, 34);
    txout->setValue(6299246709);
    tx->m_vout.push_back(std::move(txout));
    munit_assert_size(part.getTxVSize(tx.get(), 0, part.getWitnessStackSerialisedLength(witness)),
                      ==, 204);
    return MUNIT_OK;
}

MunitResult test_address_for_script(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> pkh, h32;
    for (unsigned char i = 1; i <= 32; i++) {
        h32.push_back(i);
        if (i <= 20) {
            pkh.push_back(i);
        }
    }
    std::vector<unsigned char> p2wsh = {0x00, 0x20};
    p2wsh.insert(p2wsh.end(), h32.begin(), h32.end());
    std::vector<unsigned char> p2pkh = {0x76, 0xa9, 0x14};
    p2pkh.insert(p2pkh.end(), pkh.begin(), pkh.end());
    p2pkh.insert(p2pkh.end(), {0x88, 0xac});
    std::vector<unsigned char> p2sh = {0xa9, 0x14};
    p2sh.insert(p2sh.end(), pkh.begin(), pkh.end());
    p2sh.push_back(0x87);
    struct Case {
        int coin;
        const std::vector<unsigned char> *script; // nullptr: the coin's pubkey hash script
        const char *address;
    };
    const Case cases[] = {
        {bsx::Coins::BTC, nullptr, "bcrt1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5phstwt"},
        {bsx::Coins::BTC, &p2wsh,
         "bcrt1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusq7snjn6"},
        {bsx::Coins::LTC, nullptr, "rltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5l62ze4"},
        {bsx::Coins::PART, nullptr, "pUyWGnbNAkb1Db8k9o9AAaGCMu477trzVi"},
        {bsx::Coins::FIRO, nullptr, "TA4Y62o6YC2Zsck9rZVGTvqW1AQ7X9zTnj"},
        {bsx::Coins::BTC, &p2pkh, "mfcHP2WMCVLsVZA8yrovmhMgxNFW9r98xw"},
        {bsx::Coins::BTC, &p2sh, "2MsLZ5FqqYpjM1Q1W4X81zMVZTF9gdbhVwd"},
        {bsx::Coins::LTC, &p2pkh, "mfcHP2WMCVLsVZA8yrovmhMgxNFW9r98xw"},
        {bsx::Coins::LTC, &p2sh, "QLhKCGi5ZvnS9amYgdA353vzbdbWYBoxD8"},
        {bsx::Coins::PART, &p2sh, "r6KvDDnX1USWVKh6FUUS75MLsv5t1Gfy1c"},
        {bsx::Coins::FIRO, &p2sh, "2EdFhMJUemaPaHbVwcy8HG6bQ8AWhqkABF6"},
    };
    for (const auto &c : cases) {
        if (!module.ci(c.coin) && 0 != module.addCi(c.coin)) {
            continue;
        }
        auto ci = module.ci(c.coin);
        std::vector<unsigned char> script, back;
        if (c.script) {
            script = *c.script;
        } else {
            munit_assert(0 == ci->getScriptForPubkeyHash(script, pkh));
        }
        std::string address;
        munit_assert(0 == ci->getAddressForScript(address, script));
        munit_assert_string_equal(address.c_str(), c.address);
        munit_assert(0 == ci->getScriptForAddress(back, address));
        munit_assert(back == script);
        munit_assert(ci->addressRefusal(address).empty());

        const std::vector<unsigned char> op_return = {0x6a, 0x01, 0x00};
        munit_assert(0 != ci->getAddressForScript(address, op_return));
    }

    auto btc = module.ci(bsx::Coins::BTC);
    munit_assert(btc != nullptr);
    std::string taproot;
    munit_assert(0 == btc->encodeSegwitAddress(taproot, 1, h32));
    munit_assert(btc->addressRefusal(taproot) == "witness_version");
    munit_assert(btc->addressRefusal(cases[3].address) == "invalid");
    if (auto ltc = module.ci(bsx::Coins::LTC)) {
        std::vector<unsigned char> back;
        munit_assert(0 == ltc->getScriptForAddress(back, "2MsLZ5FqqYpjM1Q1W4X81zMVZTF9gdbhVwd"));
        munit_assert(back == p2sh);
    }
    munit_assert(btc->addressRefusal(cases[2].address) == "invalid");
    munit_assert(btc->addressRefusal("not an address") == "invalid");
    if (auto part = module.ci(bsx::Coins::PART)) {
        munit_assert(part->addressRefusal(cases[0].address) == "invalid");
    }
    return MUNIT_OK;
}

MunitResult test_part_stealth_send(const MunitParameter params[], void *data)
{
    if (!module.ci(bsx::Coins::PART) && 0 != module.addCi(bsx::Coins::PART)) {
        return MUNIT_SKIP;
    }
    auto part = std::dynamic_pointer_cast<bsx::part::Interface>(module.ci(bsx::Coins::PART));
    munit_assert(part != nullptr);

    bsx::secure_bytes scan_secret(32), spend_secret(32);
    std::vector<unsigned char> scan_pubkey, spend_pubkey;
    munit_assert(0 == bsx::get_strong_random_bytes(scan_secret.data(), 32));
    munit_assert(0 == bsx::get_strong_random_bytes(spend_secret.data(), 32));
    munit_assert(0 == module.getPubkey(scan_pubkey, scan_secret));
    munit_assert(0 == module.getPubkey(spend_pubkey, spend_secret));

    // Core's CStealthAddress::ToRaw layout
    const auto raw = [&](unsigned char spend_keys, unsigned char prefix_bits,
                         const std::vector<unsigned char> &bitfield) {
        std::vector<unsigned char> r{0x00};
        r.insert(r.end(), scan_pubkey.begin(), scan_pubkey.end());
        r.push_back(spend_keys);
        for (unsigned char i = 0; i < spend_keys; ++i) {
            r.insert(r.end(), spend_pubkey.begin(), spend_pubkey.end());
        }
        r.push_back(0x00);
        r.push_back(prefix_bits);
        r.insert(r.end(), bitfield.begin(), bitfield.end());
        return r;
    };
    const auto base58 = [](unsigned char version, std::vector<unsigned char> r) {
        r.insert(r.begin(), version);
        return EncodeBase58Check(r);
    };
    const auto bech32 = [](const std::vector<unsigned char> &r) {
        std::vector<uint8_t> values;
        bech32::ConvertBits<8, 5, true>([&](unsigned char c) { values.push_back(c); }, r.begin(),
                                        r.end());
        return bech32::Encode(bech32::Encoding::BECH32, "tps", values);
    };

    struct Case {
        std::string address;
        unsigned char prefix_bits;
        uint32_t bitfield;
    };
    const std::vector<Case> sends = {
        {base58(0x15, raw(1, 0, {})), 0, 0},
        {bech32(raw(1, 10, {0xab, 0x03})), 10, 0x03ab},
        {base58(0x15, raw(1, 32, {0x01, 0x02, 0x03, 0x04})), 32, 0x04030201},
    };
    for (const auto &c : sends) {
        munit_assert(part->sendAddressRefusal(c.address).empty());
        munit_assert(part->addressRefusal(c.address) == "invalid");

        auto tx = part->getTransaction();
        munit_assert(0 == part->addPaymentOutputs(*tx, c.address, 12345));
        munit_assert_size(tx->m_vout.size(), ==, 2);
        munit_assert_int64(tx->m_vout[0]->value(), ==, 12345);
        auto *stealth = dynamic_cast<bsx::part::OutputData *>(tx->m_vout[1].get());
        munit_assert(stealth != nullptr);
        const auto &d = stealth->m_data;
        munit_assert_size(d.size(), ==, c.prefix_bits > 0 ? 39 : 34);
        // Core's DO_STEALTH and DO_STEALTH_PREFIX, primitives/transaction.h
        munit_assert_int(d[0], ==, 3);

        // The receiver's key, as Core's StealthSecretSpend: f + H(dP)
        unsigned char shared[32], receive_secret[32];
        munit_assert(0 == module.ecdh(shared, &d[1], scan_secret.data()));
        munit_assert(0 == module.sumKeys(receive_secret, spend_secret.data(), shared));
        std::vector<unsigned char> receive_pubkey, pkh, script;
        munit_assert(0 == module.getPubkey(receive_pubkey,
                                           std::span<const unsigned char>(receive_secret, 32)));
        munit_assert(0 == part->getPubkeyHash(pkh, receive_pubkey));
        munit_assert(0 == part->getScriptForPubkeyHash(script, pkh));
        munit_assert(*tx->m_vout[0]->script() == script);

        if (c.prefix_bits > 0) {
            munit_assert_int(d[34], ==, 4);
            const uint32_t prefix = (uint32_t)d[35] | (uint32_t)d[36] << 8 | (uint32_t)d[37] << 16 |
                                    (uint32_t)d[38] << 24;
            const uint32_t mask =
                c.prefix_bits == 32 ? 0xFFFFFFFF : ((uint32_t{1} << c.prefix_bits) - 1);
            munit_assert_uint32(prefix & mask, ==, c.bitfield & mask);
        }
    }

    std::vector<unsigned char> bad_scan = raw(1, 0, {});
    bad_scan[1] = 0x05;
    std::vector<unsigned char> miscounted = raw(1, 0, {});
    miscounted[34] = 2;
    for (const auto &refused : {
             base58(0x14, raw(1, 0, {})),
             base58(0x15, raw(2, 0, {})),
             base58(0x15, miscounted),
             base58(0x15, raw(1, 33, {0, 0, 0, 0, 0})),
             base58(0x15, raw(1, 8, {})),
             base58(0x15, raw(1, 0, {0x00})),
             base58(0x15, bad_scan),
         }) {
        munit_assert(part->sendAddressRefusal(refused) == "invalid");
        auto tx = part->getTransaction();
        munit_assert(0 != part->addPaymentOutputs(*tx, refused, 12345));
    }

    std::vector<unsigned char> pkh(20, 0x11), script;
    std::string plain;
    munit_assert(0 == part->getScriptForPubkeyHash(script, pkh));
    munit_assert(0 == part->getAddressForScript(plain, script));
    munit_assert(part->sendAddressRefusal(plain).empty());
    auto tx = part->getTransaction();
    munit_assert(0 == part->addPaymentOutputs(*tx, plain, 12345));
    munit_assert_size(tx->m_vout.size(), ==, 1);
    munit_assert(*tx->m_vout[0]->script() == script);
    return MUNIT_OK;
}

// Verified by the glue's test_handlers.py, which checks the module's signatures too
static const std::map<int, std::pair<const char *, const char *>> ownership_proof_coin_hex = {
    {bsx::Coins::PART,
     {"a000ff64cd1d02515151515151515151515151515151515151515151515151515151515151515101"
      "00000000feffffff5252525252525252525252525252525252525252525252525252525252525252"
      "0200000000feffffff02010000000000000000226a20777777777777777777777777777777777777"
      "77777777777777777777777777770100c2eb0b000000001976a9148320611ff032223c1f4bb1fbbd"
      "2291fd2b3f43d988ac0000",
      "a000ff64cd1d02515151515151515151515151515151515151515151515151515151515151515101"
      "00000000feffffff5252525252525252525252525252525252525252525252525252525252525252"
      "0200000000feffffff02010000000000000000226a20777777777777777777777777777777777777"
      "77777777777777777777777777770100c2eb0b000000001976a9148320611ff032223c1f4bb1fbbd"
      "2291fd2b3f43d988ac0247304402202c4a3bd84c93d82ef859aff2a3cba84fc8cdf5ec509d11583a"
      "a277b3ae33c43802206fd21920db6bced5bd4e916a1f79d6612cdf80445640386ad0e5cc6e0c798e"
      "a00121036930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb8202473044"
      "02203a092deb19e73eac72c58b197d47ef6c75ff84eead89ed4b3a27e2dfc87887840220768d8e88"
      "a4bb0506eda00cc9a87a9a38bbe5767bac531cc2d415f8061c5be75a01210290999dbbf43034bffb"
      "1dd53eac1eb4c33a4ea1c4f48ba585cfde3830840f0555"}},
    {bsx::Coins::FIRO,
     {"02000000025151515151515151515151515151515151515151515151515151515151515151010000"
      "0000feffffff52525252525252525252525252525252525252525252525252525252525252520200"
      "000000feffffff020000000000000000226a20777777777777777777777777777777777777777777"
      "777777777777777777777700c2eb0b000000001976a9148320611ff032223c1f4bb1fbbd2291fd2b"
      "3f43d988acff64cd1d",
      "02000000025151515151515151515151515151515151515151515151515151515151515151010000"
      "006a47304402206564a8c8a82360badcc2c665be2c105f49771be6c739de59bff8e1ac66a01e7802"
      "2051bd1f243f0141b2c3c27b5f30462096dbedebfc0645a0fbc4ebc9f366de08430121036930f46d"
      "d0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82feffffff5252525252525252"
      "525252525252525252525252525252525252525252525252020000006a47304402200617fd1ce982"
      "388be6073429b1ad0f99bf9ad15ae41cbdf60f01bde182840a4b02206e31b7641b27098358476ea8"
      "43156e5d081cd0dc0d1b4a5bee5f6da25a027e2101210290999dbbf43034bffb1dd53eac1eb4c33a"
      "4ea1c4f48ba585cfde3830840f0555feffffff020000000000000000226a20777777777777777777"
      "777777777777777777777777777777777777777777777700c2eb0b000000001976a9148320611ff0"
      "32223c1f4bb1fbbd2291fd2b3f43d988acff64cd1d"}},
};

MunitResult test_ownership_proof_coins(const MunitParameter params[], void *data)
{
    for (const auto &[coin, hexes] : ownership_proof_coin_hex) {
        if (!module.ci(coin) && 0 != module.addCi(coin)) {
            continue;
        }
        auto ci = module.ci(coin);
        const int64_t values[2] = {150000000, 50000000};
        std::vector<std::vector<unsigned char>> keys, pubkeys;
        std::vector<bsx::SwapInput> inputs;
        for (int i = 0; i < 2; i++) {
            std::vector<unsigned char> key(32, 0x31 + i), pubkey, pkh;
            munit_assert(0 == ci->m_context->getPubkey(pubkey, key));
            munit_assert(0 == ci->getPubkeyHash(pkh, pubkey));
            bsx::SwapInput si;
            si.m_outpoint = ci->getOutpoint();
            memset(si.m_outpoint->txid_data(), 0x51 + i, 32);
            si.m_outpoint->setVout(i + 1);
            si.m_output = ci->getOutput();
            si.m_output->setValue(values[i]);
            munit_assert(0 == ci->getScriptForPubkeyHash(*si.m_output->script(), pkh));
            keys.push_back(key);
            pubkeys.push_back(pubkey);
            inputs.push_back(si);
        }
        unsigned char commitment[32];
        memset(commitment, 0x77, 32);

        std::vector<unsigned char> txb;
        munit_assert(0 == ci->createOwnershipProofTx(txb, inputs, commitment));
        auto tx = ci->getTransaction();
        munit_assert((int)txb.size() == tx->from_bytes(txb.data(), txb.size()));
        munit_assert_int(tx->version(), ==, ci->txVersion());

        std::map<int, bsx::SwapInput> prevouts = {{0, inputs[0]}, {1, inputs[1]}};
        std::vector<unsigned char> signed_txb(txb);
        munit_assert_int(2, ==, ci->signTx(signed_txb, prevouts, {keys.begin(), keys.end()}));
        auto signed_tx = ci->getTransaction();
        munit_assert((int)signed_txb.size() ==
                     signed_tx->from_bytes(signed_txb.data(), signed_txb.size()));
        const size_t witness_items = coin == bsx::Coins::FIRO ? 0 : 2;
        for (size_t i = 0; i < 2; i++) {
            std::vector<std::vector<unsigned char>> witness;
            munit_assert(0 == signed_tx->m_vin[i]->getWitnessData(witness));
            munit_assert_size(witness.size(), ==, witness_items);
        }

        const std::string unsigned_hex = bsx::hex_str(txb.data(), txb.size());
        const std::string signed_hex = bsx::hex_str(signed_txb.data(), signed_txb.size());
        if (unsigned_hex != hexes.first || signed_hex != hexes.second) {
            fprintf(stderr, "%s unsigned %s\n%s signed %s\n", bsx::Coins::to_str(coin),
                    unsigned_hex.c_str(), bsx::Coins::to_str(coin), signed_hex.c_str());
        }
        munit_assert_string_equal(unsigned_hex.c_str(), hexes.first);
        munit_assert_string_equal(signed_hex.c_str(), hexes.second);
    }
    return MUNIT_OK;
}

struct RetargetVector {
    uint32_t bits;
    uint32_t last_bits;
    int64_t last_time;
    int64_t time_h_2016;
    int64_t time_h_2017;
};

MunitResult test_retarget_mainnet_boundaries(const MunitParameter params[], void *data)
{
    bsx::btc::Interface btc(nullptr, bsx::ChainParams::MAINNET);
    bsx::ltc::Interface ltc(nullptr, bsx::ChainParams::MAINNET);

    const RetargetVector btc_vectors[] = {
        {0x17021ec5, 0x1702355e, 1789801627, 1788640367, 1788640132}, // 967680
        {0x1702355e, 0x17023cc1, 1788640132, 1787446127, 1787443445}, // 965664
        {0x171398ce, 0x170e1ef9, 1625293501, 1623614836, 1623614781}, // 689472
    };
    for (const auto &v : btc_vectors) {
        munit_assert_uint32(btc.calculateNextWorkRequired(v.last_bits, v.last_time, v.time_h_2016),
                            ==, v.bits);
        munit_assert_uint32(btc.calculateNextWorkRequired(v.last_bits, v.last_time, v.time_h_2017),
                            !=, v.bits);
    }
    const RetargetVector ltc_vectors[] = {
        {0x192d4e1f, 0x19309741, 1789900773, 1789619018, 1789618821}, // 3181248
        {0x19309741, 0x192eb8ac, 1789618821, 1789304420, 1789304321}, // 3179232
        {0x19288312, 0x1929d71b, 1760197315, 1759904555, 1759904515}, // 2983680
    };
    for (const auto &v : ltc_vectors) {
        munit_assert_uint32(ltc.calculateNextWorkRequired(v.last_bits, v.last_time, v.time_h_2017),
                            ==, v.bits);
        munit_assert_uint32(ltc.calculateNextWorkRequired(v.last_bits, v.last_time, v.time_h_2016),
                            !=, v.bits);
    }
    return MUNIT_OK;
}

static std::unique_ptr<bsx::ChainParams> smallIntervalParams(bool allow_min_difficulty)
{
    auto chain_params = std::make_unique<bsx::ChainParams>(bsx::ChainParams::TESTNET);
    chain_params->m_pow_limit =
        uint256S("00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    chain_params->m_pow_target_spacing = 600;
    chain_params->m_pow_target_timespan = 4 * 600;
    chain_params->m_pow_allow_min_difficulty_blocks = allow_min_difficulty;
    return chain_params;
}

static const uint32_t SMALL_LIMIT_BITS = 0x2000ffff;

struct HeaderChain {
    std::vector<bsx::BlockIndex> blocks;

    HeaderChain(bsx::CoinInterface &c_i, int start_height, const std::vector<uint32_t> &bits,
                const std::vector<int64_t> &times)
        : blocks(bits.size())
    {
        for (size_t i = 0; i < bits.size(); i++) {
            auto header = c_i.getBlockHeader();
            auto bh = std::dynamic_pointer_cast<bsx::btc_base::BlockHeader>(header);
            bh->m_bits = bits[i];
            bh->m_time = times[i];
            blocks[i].m_header = header;
            blocks[i].m_height = start_height + int(i);
            blocks[i].m_prev = i > 0 ? &blocks[i - 1] : nullptr;
        }
    }
    const bsx::BlockIndex &tip() const { return blocks.back(); }
};

MunitResult test_retarget_first_block(const MunitParameter params[], void *data)
{
    bsx::btc::Interface btc(nullptr, bsx::ChainParams::TESTNET, smallIntervalParams(false));
    bsx::ltc::Interface ltc(nullptr, bsx::ChainParams::TESTNET, smallIntervalParams(false));

    const std::vector<uint32_t> bits(8, 0x1f00ffff);
    const std::vector<int64_t> times = {1000, 1500, 2200, 2600, 3900, 4100, 4800, 5000};
    HeaderChain chain(btc, 0, bits, times);
    HeaderChain ltc_chain(ltc, 0, bits, times);

    uint32_t required{0};
    munit_assert(0 == btc.nextWorkRequired(required, chain.blocks[5], 5200));
    munit_assert_uint32(required, ==, 0x1f00ffff);

    munit_assert(0 == btc.nextWorkRequired(required, chain.blocks[3], 3000));
    munit_assert_uint32(required, ==, btc.calculateNextWorkRequired(0x1f00ffff, 2600, 1000));
    munit_assert(0 == ltc.nextWorkRequired(required, ltc_chain.blocks[3], 3000));
    munit_assert_uint32(required, ==, ltc.calculateNextWorkRequired(0x1f00ffff, 2600, 1000));

    munit_assert(0 == btc.nextWorkRequired(required, chain.blocks[7], 5200));
    munit_assert_uint32(required, ==, btc.calculateNextWorkRequired(0x1f00ffff, 5000, 3900));
    munit_assert(0 == ltc.nextWorkRequired(required, ltc_chain.blocks[7], 5200));
    munit_assert_uint32(required, ==, ltc.calculateNextWorkRequired(0x1f00ffff, 5000, 2600));
    munit_assert_uint32(btc.calculateNextWorkRequired(0x1f00ffff, 5000, 3900), !=,
                        ltc.calculateNextWorkRequired(0x1f00ffff, 5000, 2600));

    HeaderChain unrooted(btc, 4, {0x1f00ffff, 0x1f00ffff, 0x1f00ffff, 0x1f00ffff},
                         {3900, 4100, 4800, 5000});
    munit_assert(0 == btc.nextWorkRequired(required, unrooted.tip(), 5200));
    HeaderChain ltc_unrooted(ltc, 4, {0x1f00ffff, 0x1f00ffff, 0x1f00ffff, 0x1f00ffff},
                             {3900, 4100, 4800, 5000});
    munit_assert(1 == ltc.nextWorkRequired(required, ltc_unrooted.tip(), 5200));
    HeaderChain short_chain(btc, 5, {0x1f00ffff, 0x1f00ffff, 0x1f00ffff}, {4100, 4800, 5000});
    munit_assert(1 == btc.nextWorkRequired(required, short_chain.tip(), 5200));
    return MUNIT_OK;
}

MunitResult test_retarget_min_difficulty(const MunitParameter params[], void *data)
{
    bsx::btc::Interface btc(nullptr, bsx::ChainParams::TESTNET, smallIntervalParams(true));

    HeaderChain chain(btc, 4, {0x1f00ffff, SMALL_LIMIT_BITS, SMALL_LIMIT_BITS}, {3000, 4500, 4600});
    uint32_t required{0};
    munit_assert(0 == btc.nextWorkRequired(required, chain.tip(), 4600 + 1201));
    munit_assert_uint32(required, ==, SMALL_LIMIT_BITS);
    munit_assert(0 == btc.nextWorkRequired(required, chain.tip(), 4600 + 1200));
    munit_assert_uint32(required, ==, 0x1f00ffff);

    HeaderChain unrooted(btc, 5, {SMALL_LIMIT_BITS, SMALL_LIMIT_BITS}, {4500, 4600});
    munit_assert(1 == btc.nextWorkRequired(required, unrooted.tip(), 4700));

    bsx::btc::Interface mainnet_like(nullptr, bsx::ChainParams::TESTNET,
                                     smallIntervalParams(false));
    HeaderChain strict(mainnet_like, 4, {0x1f00ffff, 0x1f00ffff}, {3000, 3100});
    munit_assert(0 == mainnet_like.nextWorkRequired(required, strict.tip(), 99999));
    munit_assert_uint32(required, ==, 0x1f00ffff);
    return MUNIT_OK;
}

class ContextCheckInterface : public bsx::btc::Interface {
  public:
    using bsx::btc::Interface::Interface;
    bool check(const bsx::BlockIndex &prev,
               std::shared_ptr<bsx::BlockHeader> header) NO_THREAD_SAFETY_ANALYSIS
    {
        return checkBlockHeaderContext(prev, header);
    }
};

MunitResult test_header_context(const MunitParameter params[], void *data)
{
    ContextCheckInterface btc(nullptr, bsx::ChainParams::TESTNET, smallIntervalParams(false));

    const std::vector<int64_t> times = {100, 300, 200, 400,  500,  600,
                                        700, 800, 900, 1000, 1100, 1200};
    HeaderChain chain(btc, 5, std::vector<uint32_t>(times.size(), 0x1f00ffff), times);

    auto header = btc.getBlockHeader();
    auto bh = std::dynamic_pointer_cast<bsx::btc_base::BlockHeader>(header);
    bh->m_bits = 0x1f00ffff;
    bh->m_time = 700;
    munit_assert_false(btc.check(chain.tip(), header));
    bh->m_time = 701;
    munit_assert_true(btc.check(chain.tip(), header));
    bh->m_bits = 0x1f00fffe;
    munit_assert_false(btc.check(chain.tip(), header));

    HeaderChain partial_window(btc, 5, std::vector<uint32_t>(10, 0x1f00ffff),
                               {100, 900, 800, 700, 600, 500, 400, 300, 200, 150});
    bh->m_bits = 0x1f00ffff;
    bh->m_time = 160;
    munit_assert_true(btc.check(partial_window.tip(), header));

    HeaderChain boundary(btc, 6, {0x1f00ffff, 0x1f00ffff}, {100, 200});
    bh->m_bits = 0x1f00ffff;
    bh->m_time = 300;
    munit_assert_false(btc.check(boundary.tip(), header));
    return MUNIT_OK;
}

static std::shared_ptr<bsx::BlockHeader> minedHeader(std::shared_ptr<bsx::CoinInterface> c_i,
                                                     const uint256 &prev_hash, uint32_t bits,
                                                     int64_t time)
{
    auto header = c_i->getBlockHeader();
    auto bh = std::dynamic_pointer_cast<bsx::btc_base::BlockHeader>(header);
    bh->m_version = 1;
    memcpy(bh->m_hash_prev_block, prev_hash.data(), 32);
    memset(bh->m_hash_merkle_root, 0, 32);
    bh->m_bits = bits;
    bh->m_time = time;
    bh->m_nonce = 0;
    while (!check_header_pow(c_i, bh)) {
        bh->m_nonce++;
    }
    return header;
}

static bsx::BlockIndex *
anchorWith(std::shared_ptr<bsx::CoinInterface> c_i, int height,
           std::shared_ptr<bsx::BlockHeader> header,
           std::shared_ptr<bsx::BlockHeader> parent) NO_THREAD_SAFETY_ANALYSIS
{
    return c_i->newChainAnchor(height, uint256(), header, parent);
}

static bsx::BlockIndex *
addHeader(std::shared_ptr<bsx::CoinInterface> c_i, int height,
          std::shared_ptr<bsx::BlockHeader> header) NO_THREAD_SAFETY_ANALYSIS
{
    return c_i->newBlockHeader(height, header);
}

static std::unique_ptr<bsx::ChainParams> retargetingTestParams()
{
    auto chain_params = smallIntervalParams(false);
    chain_params->m_pow_limit =
        uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    return chain_params;
}

static const uint32_t TEST_BITS = 0x207fffff;

static void crossBoundaryAfterAnchor(std::shared_ptr<bsx::btc_base::Interface> c_i)
{
    auto parent = minedHeader(c_i, uint256(), TEST_BITS, 1000);
    auto anchor_header = minedHeader(c_i, parent->getHash(), TEST_BITS, 1600);
    munit_assert(nullptr != anchorWith(c_i, 4, anchor_header, parent));

    uint256 prev_hash = anchor_header->getHash();
    int64_t time = 1600;
    for (int height = 5; height <= 9; height++) {
        time += 600;
        uint32_t required{0};
        munit_assert(
            0 == c_i->nextWorkRequired(required, *c_i->getBlockIndexAtHeight(height - 1), time));
        auto header = minedHeader(c_i, prev_hash, required, time);
        munit_assert(nullptr != addHeader(c_i, height, header));
        prev_hash = header->getHash();
    }
    munit_assert_int(c_i->getChainHeight(), ==, 9);
}

MunitResult test_headers_cross_a_boundary_after_the_anchor(const MunitParameter params[],
                                                           void *data)
{
    crossBoundaryAfterAnchor(std::make_shared<bsx::btc::Interface>(
        nullptr, bsx::ChainParams::TESTNET, retargetingTestParams()));
    crossBoundaryAfterAnchor(std::make_shared<bsx::ltc::Interface>(
        nullptr, bsx::ChainParams::TESTNET, retargetingTestParams()));
    return MUNIT_OK;
}

MunitResult test_anchor_starts_a_period(const MunitParameter params[], void *data)
{
    auto fresh = []() {
        return std::make_shared<bsx::ltc::Interface>(nullptr, bsx::ChainParams::TESTNET,
                                                     retargetingTestParams());
    };
    auto c_i = fresh();
    auto parent = minedHeader(c_i, uint256(), TEST_BITS, 1000);
    auto anchor_header = minedHeader(c_i, parent->getHash(), TEST_BITS, 1600);
    auto stranger = minedHeader(c_i, uint256(), TEST_BITS, 1001);

    munit_assert(nullptr == anchorWith(fresh(), 5, anchor_header, parent));
    munit_assert(nullptr == anchorWith(fresh(), 4, anchor_header, nullptr));
    munit_assert(nullptr == anchorWith(fresh(), 4, anchor_header, stranger));
    munit_assert(nullptr != anchorWith(fresh(), 4, anchor_header, parent));
    return MUNIT_OK;
}

// A module that pins the anchor to a shipped checkpoint
static std::shared_ptr<bsx::btc::Interface>
checkpointPinnedInterface(uint32_t checkpoint_bits,
                          const uint256 &pinned_hash) NO_THREAD_SAFETY_ANALYSIS;

static std::shared_ptr<bsx::btc::Interface> checkpointPinnedInterface(uint32_t checkpoint_bits,
                                                                      const uint256 &pinned_hash)
{
    auto params = retargetingTestParams();
    params->m_assume_valid_height = 8;
    params->m_assume_valid_hash = pinned_hash;
    params->m_assume_valid_bits = checkpoint_bits;
    return std::make_shared<bsx::btc::Interface>(nullptr, bsx::ChainParams::TESTNET,
                                                 std::move(params));
}

MunitResult test_anchor_pinned_to_checkpoint(const MunitParameter params[],
                                             void *data) NO_THREAD_SAFETY_ANALYSIS;

MunitResult test_anchor_pinned_to_checkpoint(const MunitParameter params[], void *data)
{
    // retargetingTestParams(): interval 4, no min-difficulty blocks
    auto miner = std::make_shared<bsx::btc::Interface>(nullptr, bsx::ChainParams::TESTNET,
                                                       retargetingTestParams());
    auto parent7 = minedHeader(miner, uint256(), TEST_BITS, 1000);
    auto anchor8 = minedHeader(miner, parent7->getHash(), TEST_BITS, 1600);
    const uint256 pinned_hash = anchor8->getHash();
    const uint256 max_work =
        uint256S("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

    // Below the pinned height is refused, however valid it is otherwise
    {
        auto c_i = checkpointPinnedInterface(TEST_BITS, pinned_hash);
        auto parent3 = minedHeader(miner, uint256(), TEST_BITS, 900);
        auto header4 = minedHeader(miner, parent3->getHash(), TEST_BITS, 1200);
        munit_assert(nullptr == c_i->newChainAnchor(4, max_work, header4, parent3));
    }
    // A different block at the pinned height is refused
    {
        auto c_i = checkpointPinnedInterface(TEST_BITS, pinned_hash);
        auto stranger_parent = minedHeader(miner, uint256(), TEST_BITS, 1001);
        auto stranger8 = minedHeader(miner, stranger_parent->getHash(), TEST_BITS, 1601);
        munit_assert(stranger8->getHash() != pinned_hash);
        munit_assert(nullptr == c_i->newChainAnchor(8, max_work, stranger8, stranger_parent));
    }
    // The pinned block itself is accepted
    {
        auto c_i = checkpointPinnedInterface(TEST_BITS, pinned_hash);
        munit_assert(nullptr != c_i->newChainAnchor(8, max_work, anchor8, parent7));
    }
    // Above the pin at the checkpoint's difficulty is accepted
    {
        auto c_i = checkpointPinnedInterface(TEST_BITS, pinned_hash);
        auto parent11 = minedHeader(miner, uint256(), TEST_BITS, 2000);
        auto header12 = minedHeader(miner, parent11->getHash(), TEST_BITS, 2600);
        munit_assert(nullptr != c_i->newChainAnchor(12, max_work, header12, parent11));
    }
    // Above the pin but an anchor far easier than the checkpoint is refused:
    // 0x200fffff is ~8x the work of 0x207fffff, and the gap allows one retarget
    // (max 4x easing), so the anchor's work is below the floor
    {
        auto c_i = checkpointPinnedInterface(0x200fffff, pinned_hash);
        auto parent11 = minedHeader(miner, uint256(), TEST_BITS, 2000);
        auto header12 = minedHeader(miner, parent11->getHash(), TEST_BITS, 2600);
        munit_assert(nullptr == c_i->newChainAnchor(12, max_work, header12, parent11));
    }
    // Far above the pin the easing stops at 16x: 0x1f7fffff is 16x the work of 0x2007ffff
    for (const int height : {48, 520}) {
        auto parent = minedHeader(miner, uint256(), TEST_BITS, 2000);
        auto easy = minedHeader(miner, parent->getHash(), TEST_BITS, 2600);
        auto eased = minedHeader(miner, parent->getHash(), 0x2007ffff, 2600);
        munit_assert(nullptr == checkpointPinnedInterface(0x1f7fffff, pinned_hash)
                                    ->newChainAnchor(height, max_work, easy, parent));
        munit_assert(nullptr != checkpointPinnedInterface(0x1f7fffff, pinned_hash)
                                    ->newChainAnchor(height, max_work, eased, parent));
    }
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"test_retarget_mainnet_boundaries", test_retarget_mainnet_boundaries, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_retarget_first_block", test_retarget_first_block, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_retarget_min_difficulty", test_retarget_min_difficulty, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_header_context", test_header_context, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_anchor_starts_a_period", test_anchor_starts_a_period, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_anchor_pinned_to_checkpoint", test_anchor_pinned_to_checkpoint, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_headers_cross_a_boundary_after_the_anchor",
     test_headers_cross_a_boundary_after_the_anchor, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_coins_interface", test_coins_interface, setup_test_coins_interface,
     teardown_test_coins_interface, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_dest_script_follows_the_chain", test_dest_script_follows_the_chain,
     setup_test_coins_interface, teardown_test_coins_interface, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_ownership_proof_tx", test_ownership_proof_tx, setup_test_coins_interface,
     teardown_test_coins_interface, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_ownership_proof_coins", test_ownership_proof_coins, setup_test_coins_interface,
     teardown_test_coins_interface, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_address_for_script", test_address_for_script, setup_test_coins_interface,
     teardown_test_coins_interface, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_part_stealth_send", test_part_stealth_send, setup_test_coins_interface,
     teardown_test_coins_interface, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_dust_thresholds", test_dust_thresholds, setup_test_coins_interface,
     teardown_test_coins_interface, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_merkle_inner_node_tx", test_merkle_inner_node_tx, setup_test_coins_interface,
     teardown_test_coins_interface, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_part_merkle_inner_node_tx", test_part_merkle_inner_node_tx,
     setup_test_coins_interface, teardown_test_coins_interface, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_part_witness_bytes", test_part_witness_bytes, setup_test_coins_interface,
     teardown_test_coins_interface, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_key_proof", test_key_proof, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_coins_interface_tests() { return tests; }
