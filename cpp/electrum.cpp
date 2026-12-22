/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "electrum.h"
#include "crypto/util.h"
#include "util/json.h"
#include "util/log.h"
#include "util/str.h"
#include "util/tinyformat.h"
#include <cinttypes>

#include <algorithm>
#include <contrib/nlohmann/json.hpp>
#include <cstddef>
#include <exception>

using nlohmann::json;

namespace bsx {
ElectrumClient::~ElectrumClient() { stop(); }

int ElectrumClient::initialise(const std::string &url, CoinInterface *ci, int random_seed, int id)
{
    LOGD("ElectrumClient::initialise %s %s", ci->coinTicker(), urlWithoutLogin(url).c_str());

    m_ci = ci;
    m_random_context.initialise(random_seed);
    m_client_id = id;

    Url parsed;
    std::string str_error;
    if (0 != parseUrl(url, parsed, str_error)) {
        LOGE("ElectrumClient::initialise %s %s: %s", ci->coinTicker(), urlWithoutLogin(url).c_str(),
             str_error.c_str());
        return 1;
    }
    m_protocol = parsed.protocol;
    m_url = url;
    m_host = parsed.host;
    m_port = parsed.port;
    m_path = parsed.path;

    return 0;
}

bool ElectrumClient::connected()
{
    BSX_SCOPED_LOCK lock(m_mtx_transport);
    return m_transport && m_transport->isActive();
}

std::string ElectrumClient::lastError() const
{
    BSX_SCOPED_LOCK lock(m_mtx_req);
    return m_last_error;
}

std::string ElectrumClient::remoteVersion() const
{
    BSX_SCOPED_LOCK lock(m_mtx_version);
    return m_remote_version;
}

SendResult ElectrumClient::sendBytes(const std::string &body)
{
    const auto transport = currentTransport();
    if (!transport) {
        return SendResult::FAILED;
    }
    return transport->send((const unsigned char *)body.data(), body.size());
}

std::shared_ptr<Transport> ElectrumClient::currentTransport() const
{
    BSX_SCOPED_LOCK lock(m_mtx_transport);
    return m_transport;
}

int ElectrumClient::start(int64_t now)
{
    LOGD("ElectrumClient: %s %s:%d - Starting", m_ci->coinTicker(), m_host.c_str(), m_port);
    m_remote_name = "";
    {
        BSX_SCOPED_LOCK lock(m_mtx_version);
        m_remote_version.clear();
    }
    m_last_updated = now + m_random_context.randomInt(0, m_update_seconds);
    setTimeLastMsgSent(0);
    m_time_last_recv = now;
    m_ci->setServerTipHeight(m_client_id, 0);
    m_running = true;
    auto transport = makeTransport(m_protocol, m_cert_verifier, m_tls_options, m_proxy);
    if (!transport) {
        LOGE("ElectrumClient: %s - protocol not supported: %s", m_ci->coinTicker(),
             m_protocol.c_str());
        BSX_SCOPED_LOCK lock(m_mtx_req);
        m_last_error = "protocol not supported";
        return 1;
    }
    transport->setAddress(m_host.c_str(), m_port);
    const bool opened = transport->connect();
    {
        BSX_SCOPED_LOCK lock(m_mtx_transport);
        m_transport = std::move(transport);
    }
    if (!opened) {
        LOGE("ElectrumClient: %s %s - connect failed", m_ci->coinTicker(), m_host.c_str());
        BSX_SCOPED_LOCK lock(m_mtx_req);
        m_last_error = "connect failed";
        return 1;
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_req);
        m_last_error.clear();
    }
    m_listener_thread = CoopThread(&ElectrumClient::tcpListener, this);
    getServerVersion();
    subscribeHeaders();
    std::vector<std::pair<std::string, ScripthashSubscription>> subscriptions;
    {
        BSX_SCOPED_LOCK lock(m_mtx_req);
        subscriptions.assign(m_scripthash_subscriptions.begin(), m_scripthash_subscriptions.end());
    }
    for (const auto &[scripthash, subscription] : subscriptions) {
        sendScripthashSubscribe(scripthash, subscription);
    }
    return 0;
}

void ElectrumClient::requestStop()
{
    if (m_running.exchange(false)) {
        LOGD("ElectrumClient::stop %s %s", m_ci->coinTicker(), m_host.c_str());
    }
}

int ElectrumClient::stop()
{
    requestStop();
    if (const auto transport = currentTransport()) {
        transport->interrupt();
    }
    if (m_listener_thread.joinable()) {
        m_listener_thread.join();
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_transport);
        if (m_transport && m_transport->isActive()) {
            m_transport->close();
        }
    }
    return 0;
}

int ElectrumClient::reset(int64_t now)
{
    stop();
    return start(now);
}

int ElectrumClient::clearPending()
{
    LOGD("ElectrumClient::clearPending %s %s", m_ci->coinTicker(), m_host.c_str());
    {
        BSX_SCOPED_LOCK lock(m_mtx_req);
        m_request_map.clear();
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_response);
        m_responses.clear();
    }
    m_last_updated = 0; // Run the next update tick immediately
    return 0;
}

void ElectrumClient::tcpListener()
{
    LOGD("ElectrumClient: %s %s - Listener", m_ci->coinTicker(), m_host.c_str());

    const size_t BUF_SIZE = 4096;
    uint8_t buffer[BUF_SIZE];
    std::vector<unsigned char> response_buffer;
    bool dropping_line{false};
    const size_t max_response_size = 10 * 1048576; // 10MiB
    const auto transport = currentTransport();

    while (m_running) {
        size_t buf_size = BUF_SIZE;
        RecvResult res = transport->tryRecv(buffer, &buf_size, 1000 /* timeout */);
        if (res == RecvResult::OK) {
            try {
                response_buffer.reserve(
                    std::min(response_buffer.size() + buf_size, max_response_size));
                for (size_t i = 0; i < buf_size; ++i) {
                    if (buffer[i] == '\n') {
                        if (dropping_line) {
                            dropping_line = false;
                            continue;
                        }
                        json jbody;
                        try {
                            std::string str_error;
                            const int rv_parse =
                                parse_json(jbody,
                                           std::string_view((const char *)response_buffer.data(),
                                                            response_buffer.size()),
                                           str_error);
                            if (rv_parse == 0) {
                                processMessage(jbody);
                            } else {
                                LOGW("Electrum %s %s: JSON parse error: %s", m_ci->coinTicker(),
                                     m_host.c_str(), str_error.c_str());
                                if (rv_parse == 2) {
                                    BSX_SCOPED_LOCK lock(m_mtx_req);
                                    noteBadReply();
                                } else {
                                    response_buffer.resize(
                                        std::min<size_t>(response_buffer.size(), 256));
                                    LOGW("response_buffer: %s",
                                         bsx::hex_str(response_buffer).c_str());
                                }
                            }
                        } catch (std::exception &ex) {
                            LOGW("Electrum %s %s: listener error: %s", m_ci->coinTicker(),
                                 m_host.c_str(), ex.what());
                        }
                        response_buffer.resize(0);
                        // num_responses++;
                        continue;
                    }
                    if (dropping_line) {
                        continue;
                    }
                    if (response_buffer.size() >= max_response_size) {
                        LOGW("Electrum %s %s: Dropping response bytes: %zu", m_ci->coinTicker(),
                             m_host.c_str(), response_buffer.size());
                        response_buffer.resize(0);
                        dropping_line = true;
                        continue;
                    }
                    response_buffer.push_back(buffer[i]);
                }

            } catch (const std::bad_alloc &) {
                LOGE("Electrum %s %s: out of memory reading a reply, reconnecting",
                     m_ci->coinTicker(), m_host.c_str());
                transport->close();
                break;
            }
        } else if (res == RecvResult::FAILED) {
            if (!m_running) {
                break; // stop() shut the socket down to wake the read
            }
            // A transport closes itself on a failed read, so this is the connection
            // gone rather than a bad read: end the listener and let update() notice
            // it is disconnected and start a new one.
            LOGW("Electrum %s %s: connection lost", m_ci->coinTicker(), m_host.c_str());
            noteDropped();
            break;
        }
    }
}

void ElectrumClient::wsListener()
{
    // TODO
    return;
}

void ElectrumClient::update(int64_t now)
{
    if (now - m_last_updated < m_update_seconds) {
        return;
    }
    m_last_updated = now;

    if (!connected()) {
        if (now < m_next_connect_at) {
            return;
        }
        m_next_connect_at = now + m_reconnect_delay;
        m_reconnect_delay = std::min(m_reconnect_delay * 2, m_reconnect_delay_max);
        LOGI("ElectrumClient: %s %s - Connecting", m_ci->coinTicker(), m_host.c_str());
        if (0 != reset(now)) {
            LOGW("ec %s %s: connect failed", m_ci->coinTicker(), m_host.c_str());
        }
        return;
    }
    m_reconnect_delay = m_reconnect_delay_min;

    if (now - getTimeLastMsgSent() > m_ping_interval) {
        LOGD("ec: %s %s - Pinging", m_ci->coinTicker(), m_host.c_str());
        size_t request_id = m_request_id++;
        std::string req_body = strprintf("{\"jsonrpc\":\"2.0\",\"method\":\"server.ping\",\"id\":%d"
                                         "}\n",
                                         request_id);
        SendResult res = sendBytes(req_body);
        if (res != SendResult::OK) {
            LOGW("ec %s %s: server.ping send failed", m_ci->coinTicker(), m_host.c_str());
            return;
        }
        m_time_last_pinged = now;
        sentMessage(ElectrumMessageTypes::PING, request_id);
    }

    if (now - m_time_last_fee_estimate > m_fee_estimate_interval) {
        m_time_last_fee_estimate = now;
        estimateFee(2);
        estimateFee(LOW_FEE_CONF_TARGET, ElectrumMessageTypes::ESTIMATE_LOW_FEE);
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_req);
        for (auto it = m_request_map.cbegin(); it != m_request_map.cend();) {
            if (now - it->second.m_time > m_request_timeout) {
                LOGW("ec %s %s: Dropping request %zu, timed out.", m_ci->coinTicker(),
                     m_host.c_str(), it->first);
                m_time_last_timeout = now;
                m_request_map.erase(it++);
                continue;
            }
            ++it;
        }
    }

    if (!live(now)) {
        LOGW("ec %s %s: Nothing received in %" PRId64 " seconds, reconnecting", m_ci->coinTicker(),
             m_host.c_str(), now - m_time_last_recv.load());
        if (0 != reset(now)) {
            LOGW("ec %s %s: connect failed", m_ci->coinTicker(), m_host.c_str());
        }
    }
}

bool ElectrumClient::live(int64_t now)
{
    return connected() && now - m_time_last_recv <= m_ping_interval + m_request_timeout;
}

std::string ElectrumClient::versionRequestParams() const
{
    if (m_ci->verifiesStake()) {
        return json::array({m_client_name, json::array({m_client_version, m_stake_proofs_version})})
            .dump();
    }
    return json::array({m_client_name, m_client_version}).dump();
}

int ElectrumClient::getServerVersion()
{
    LOGD("ec getServerVersion m_request_id %zu", m_request_id.load());
    if (!connected()) {
        LOGW("ElectrumClient is disconnected");
        return 1;
    }
    size_t request_id = m_request_id++;
    std::string req_body = strprintf("{\"jsonrpc\":\"2.0\",\"method\":\"server.version\",\"id\":%d,"
                                     "\"params\":%s}\n",
                                     request_id, versionRequestParams().c_str());

    SendResult res = sendBytes(req_body);
    if (res != SendResult::OK) {
        LOGW("ec %s %s: server.version send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }
    return sentMessage(ElectrumMessageTypes::VERSION, request_id);
}

int ElectrumClient::subscribeHeaders()
{
    LOGD("ec subscribeHeaders m_request_id %zu", m_request_id.load());
    if (!connected()) {
        LOGW("ElectrumClient is disconnected");
        return 1;
    }
    // The reply carries the current tip, so it is registered to be read like any
    // other response.  Every later block then arrives as a notification, which
    // carries no request id.
    size_t request_id = m_request_id++;
    std::string req_body =
        strprintf("{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.headers.subscribe\",\"id\":%d}\n",
                  request_id);

    SendResult res = sendBytes(req_body);
    if (res != SendResult::OK) {
        LOGW("ec %s %s: headers.subscribe send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }
    return sentMessage(ElectrumMessageTypes::SUBSCRIBE_HEADERS, request_id);
}

int ElectrumClient::estimateFee(int conf_target, ElectrumMessageTypes msg_type)
{
    LOGD("ec estimateFee m_request_id %zu", m_request_id.load());
    if (!connected()) {
        LOGW("ElectrumClient is disconnected");
        return 1;
    }
    size_t request_id = m_request_id++;
    std::string req_body =
        strprintf("{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.estimatefee\",\"params\":[%d],"
                  "\"id\":%d}\n",
                  conf_target, request_id);

    SendResult res = sendBytes(req_body);
    if (res != SendResult::OK) {
        LOGW("ec %s %s: estimatefee send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }
    return sentMessage(msg_type, request_id);
}

int ElectrumClient::relayFee()
{
    if (!connected()) {
        LOGW("ElectrumClient is disconnected");
        return 1;
    }
    size_t request_id = m_request_id++;
    std::string req_body = strprintf(
        "{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.relayfee\",\"params\":[],\"id\":%d}\n",
        request_id);

    SendResult res = sendBytes(req_body);
    if (res != SendResult::OK) {
        LOGW("ec %s %s: relayfee send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }
    return sentMessage(ElectrumMessageTypes::RELAY_FEE, request_id);
}

int ElectrumClient::listUnspent(int64_t watched_id, const std::vector<unsigned char> &script_pk,
                                ElectrumMessageTypes message_type)
{
    LOGD("ec listUnspent script_pubkey %s m_request_id %zu", hex_str(script_pk).c_str(),
         m_request_id.load());
    if (!connected()) {
        LOGW("ElectrumClient is disconnected");
        return 1;
    }

    std::vector<unsigned char> script_hash(32);
    sha256(script_hash.data(), script_pk.data(), script_pk.size());
    std::reverse(script_hash.begin(), script_hash.end());
    std::string params = "[\"" + hex_str(script_hash) + "\"]";
    size_t request_id = m_request_id++;
    std::string req_body = strprintf("{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.scripthash."
                                     "listunspent\",\"params\":%s,\"id\":%d}\n",
                                     params, request_id);

    SendResult res = sendBytes(req_body);
    if (res != SendResult::OK) {
        LOGW("ec %s %s: listunspent send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }

    return sentMessage(message_type, request_id, watched_id);
}

static std::string scripthashOf(const std::vector<unsigned char> &script_pk)
{
    std::vector<unsigned char> script_hash(32);
    sha256(script_hash.data(), script_pk.data(), script_pk.size());
    std::reverse(script_hash.begin(), script_hash.end());
    return hex_str(script_hash);
}

int ElectrumClient::subscribeScripthash(int64_t watched_id,
                                        const std::vector<unsigned char> &script_pk,
                                        ElectrumMessageTypes message_type)
{
    const std::string scripthash = scripthashOf(script_pk);
    const ScripthashSubscription subscription{watched_id, message_type};
    {
        BSX_SCOPED_LOCK lock(m_mtx_req);
        m_scripthash_subscriptions[scripthash] = subscription;
    }
    if (!connected()) {
        return 0;
    }
    return sendScripthashSubscribe(scripthash, subscription);
}

int ElectrumClient::forgetScripthash(const std::vector<unsigned char> &script_pk)
{
    BSX_SCOPED_LOCK lock(m_mtx_req);
    return m_scripthash_subscriptions.erase(scripthashOf(script_pk)) ? 0 : 2;
}

int ElectrumClient::unsubscribeScripthash(const std::vector<unsigned char> &script_pk)
{
    const std::string scripthash = scripthashOf(script_pk);
    {
        BSX_SCOPED_LOCK lock(m_mtx_req);
        m_scripthash_subscriptions.erase(scripthash);
    }
    if (!connected()) {
        return 0;
    }
    size_t request_id = m_request_id++;
    std::string req_body = strprintf("{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.scripthash."
                                     "unsubscribe\",\"params\":[\"%s\"],\"id\":%d}\n",
                                     scripthash, request_id);
    if (sendBytes(req_body) != SendResult::OK) {
        LOGW("ec %s %s: scripthash.unsubscribe send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }
    return sentMessage(ElectrumMessageTypes::UNSUBSCRIBE_SCRIPTHASH, request_id);
}

int ElectrumClient::sendScripthashSubscribe(const std::string &scripthash,
                                            const ScripthashSubscription &subscription)
{
    size_t request_id = m_request_id++;
    std::string req_body = strprintf("{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.scripthash."
                                     "subscribe\",\"params\":[\"%s\"],\"id\":%d}\n",
                                     scripthash, request_id);
    if (sendBytes(req_body) != SendResult::OK) {
        LOGW("ec %s %s: scripthash.subscribe send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }
    return sentMessage(subscription.m_message_type, request_id, subscription.m_watched_id);
}

int ElectrumClient::getHistory(int64_t watched_id, const std::vector<unsigned char> &script_pk,
                               ElectrumMessageTypes message_type)
{
    LOGD("ec getHistory script_pubkey %s m_request_id %zu", hex_str(script_pk).c_str(),
         m_request_id.load());
    if (!connected()) {
        LOGW("ElectrumClient is disconnected");
        return 1;
    }

    std::vector<unsigned char> script_hash(32);
    sha256(script_hash.data(), script_pk.data(), script_pk.size());
    std::reverse(script_hash.begin(), script_hash.end());
    std::string params = "[\"" + hex_str(script_hash) + "\"]";
    size_t request_id = m_request_id++;
    std::string req_body = strprintf("{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.scripthash."
                                     "get_history\",\"params\":%s,\"id\":%d}\n",
                                     params, request_id);

    SendResult res = sendBytes(req_body);
    if (res != SendResult::OK) {
        LOGW("ec %s %s: get_history send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }

    return sentMessage(message_type, request_id, watched_id);
}

int ElectrumClient::getTransaction(int64_t watched_id, const std::vector<unsigned char> &txid,
                                   ElectrumMessageTypes message_type)
{

    // Non-verbose replies arrive as a bare hex string instead of an object.
    std::string params =
        strprintf("[\"%s\",%s]", hex_str(txid).c_str(), m_have_verbose_tx ? "true" : "false");
    size_t request_id = m_request_id++;
    std::string req_body = strprintf(
        "{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.transaction.get\",\"params\":%s,\"id\":%d}\n",
        params, request_id);

    SendResult res = sendBytes(req_body);
    if (res != SendResult::OK) {
        LOGW("ec %s %s: transaction.get send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }

    return sentMessage(message_type, request_id, watched_id, -1, txid);
}

int ElectrumClient::getBlockHeader(int64_t watched_id, int block_height,
                                   ElectrumMessageTypes message_type)
{
    LOGD("ElectrumClient: %s %zu - getBlockHeader %d", m_ci->coinTicker(), m_request_id.load(),
         block_height);

    size_t request_id = m_request_id++;
    std::string req_body = strprintf(
        "{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.block.header\",\"params\":[%d],\"id\":%d}\n",
        block_height, request_id);

    SendResult res = sendBytes(req_body);
    if (res != SendResult::OK) {
        LOGW("ec %s %s: block.header send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }

    return sentMessage(message_type, request_id, watched_id, block_height);
}

int ElectrumClient::getBlockHeaders(int64_t watched_id, int start_height, int count,
                                    ElectrumMessageTypes message_type)
{
    LOGD("ElectrumClient: %s %zu - getBlockHeaders %d, %d", m_ci->coinTicker(), m_request_id.load(),
         start_height, count);
    size_t request_id = m_request_id++;
    std::string req_body = strprintf(
        "{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.block.headers\",\"params\":[%d, %d],\"id\":%d}\n",
        start_height, count, request_id);

    SendResult res = sendBytes(req_body);
    if (res != SendResult::OK) {
        LOGW("ec %s %s: block.header send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }

    return sentMessage(message_type, request_id, watched_id);
}

int ElectrumClient::getStakeProofs(int64_t watched_id, int start_height, int count, int cp_height,
                                   ElectrumMessageTypes message_type)
{
    LOGD("ElectrumClient: %s %zu - getStakeProofs %d, %d, %d", m_ci->coinTicker(),
         m_request_id.load(), start_height, count, cp_height);
    size_t request_id = m_request_id++;
    std::string req_body = strprintf(
        "{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.block.stake_proofs\",\"params\":[%d, "
        "%d, %d],\"id\":%d}\n",
        start_height, count, cp_height, request_id);

    SendResult res = sendBytes(req_body);
    if (res != SendResult::OK) {
        LOGW("ec %s %s: block.stake_proofs send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }

    return sentMessage(message_type, request_id, watched_id, start_height);
}

int ElectrumClient::getMerklePath(int64_t watched_id, const std::vector<unsigned char> &txid,
                                  int block_height, ElectrumMessageTypes message_type)
{
    LOGD("ElectrumClient: %s - getMerklePath %s %d request_id %zu", m_ci->coinTicker(),
         hex_str(txid).c_str(), block_height, m_request_id.load());

    if (block_height < 0) {
        LOGW("ec %s %s: getMerklePath failed, block height required", m_ci->coinTicker(),
             m_host.c_str());
        return 1;
    }

    size_t request_id = m_request_id++;
    std::string req_body = strprintf("{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.transaction.get_"
                                     "merkle\",\"params\":[\"%s\",%d],\"id\":%d}\n",
                                     hex_str(txid).c_str(), block_height, request_id);

    SendResult res = sendBytes(req_body);
    if (res != SendResult::OK) {
        LOGW("ec %s %s: transaction.get_merkle send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }

    return sentMessage(message_type, request_id, watched_id, block_height, txid);
}

int ElectrumClient::submitTransaction(int64_t action_id, const std::vector<unsigned char> &tx_data)
{
    LOGD("ElectrumClient: %s %zu - submitTransaction", m_ci->coinTicker(), m_request_id.load());

    std::string params = "[\"" + hex_str(tx_data) + "\"]";
    size_t request_id = m_request_id++;
    std::string req_body = strprintf("{\"jsonrpc\":\"2.0\",\"method\":\"blockchain.transaction."
                                     "broadcast\",\"params\":%s,\"id\":%d}\n",
                                     params, request_id);

    SendResult res = sendBytes(req_body);
    if (res != SendResult::OK) {
        LOGW("ec %s %s: transaction.broadcast send failed", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }

    std::vector<unsigned char> txid, tx_bytes(tx_data);
    if (0 != m_ci->getTxid(txid, tx_bytes)) {
        txid.clear();
    }
    return sentMessage(ElectrumMessageTypes::BROADCAST_TRANSACTION, request_id, action_id, -1,
                       txid);
}

int ElectrumClient::processScripthashNotification(nlohmann::json &jbody)
{
    if (!jbody.contains("params") || !jbody["params"].is_array() || jbody["params"].size() != 2 ||
        !jbody["params"][0].is_string()) {
        LOGE("ElectrumClient: %s %s - Malformed scripthash notification", m_ci->coinTicker(),
             m_host.c_str());
        return 1;
    }
    auto electrum_response = std::make_shared<ElectrumResponse>();
    {
        BSX_SCOPED_LOCK lock(m_mtx_req);
        auto it = m_scripthash_subscriptions.find(jbody["params"][0].get<std::string>());
        if (it == m_scripthash_subscriptions.end()) {
            LOGW("ElectrumClient: %s %s - status for a scripthash not subscribed",
                 m_ci->coinTicker(), m_host.c_str());
            return 2;
        }
        electrum_response->m_request.m_message_type = it->second.m_message_type;
        electrum_response->m_request.m_watched_id = it->second.m_watched_id;
    }
    electrum_response->m_client_id = m_client_id;
    electrum_response->m_coin_type = m_ci->coinType();
    electrum_response->m_time = getTime();
    electrum_response->m_request_id = -1;
    electrum_response->m_request.m_time = electrum_response->m_time;
    electrum_response->m_jdata = {{"result", jbody["params"][1]}};
    {
        BSX_SCOPED_LOCK lock(m_mtx_response);
        m_responses.push_back(electrum_response);
    }
    if (m_notify_main_loop) {
        m_notify_main_loop();
    }
    return 0;
}

int ElectrumClient::processNewHeaderMessage(nlohmann::json &jbody)
{
    LOGD("ElectrumClient: %s %s - processNewHeaderMessage", m_ci->coinTicker(), m_host.c_str());
    if (!jbody.contains("params") || !jbody["params"].is_array() || jbody["params"].empty()) {
        LOGE("ElectrumClient: %s %s - Malformed header notification", m_ci->coinTicker(),
             m_host.c_str());
        return 1;
    }
    const auto &jheader = jbody["params"][0];
    if (!jheader.contains("height") || !jheader.contains("hex")) {
        LOGE("ElectrumClient: %s %s - Malformed block header", m_ci->coinTicker(), m_host.c_str());
        return 1;
    }
    int height = jheader["height"];
    std::string block_hex = jheader["hex"];
    std::vector<unsigned char> block_data;

    auto block_header = m_ci->getBlockHeader();
    if (0 != decode_hex(block_data, block_hex) ||
        0 >= block_header->from_bytes(block_data.data(), block_data.size())) {
        LOGE("ElectrumClient: %s %s - Failed to decode block header", m_ci->coinTicker(),
             m_host.c_str());
        return 1;
    }

    m_ci->setServerTipHeight(m_client_id, height);
    m_ci->newBlockHeaderDBLock(height, block_header);
    return 0;
}

int ElectrumClient::processVersionMessage(nlohmann::json &jbody)
{
    LOGD("ElectrumClient: %s %s - processVersionMessage", m_ci->coinTicker(), m_host.c_str());
    if (jbody.contains("error")) {
        const json &jerror = jbody["error"];
        m_last_error =
            jerror.is_object() && jerror.contains("message") && jerror["message"].is_string()
                ? jerror["message"].get<std::string>()
                : jerror.dump();
        LOGE("ElectrumClient: %s %s - server.version refused: %s", m_ci->coinTicker(),
             m_host.c_str(), m_last_error.c_str());
        return 1;
    }
    if (!jbody.contains("result")) {
        LOGE("ElectrumClient: %s %s - Malformed version message", m_ci->coinTicker(),
             m_host.c_str());
        return 1;
    }
    json jresult = jbody["result"];

    if (!jresult.is_array() || jresult.size() < 2) {
        LOGE("ElectrumClient: %s %s - Malformed version message", m_ci->coinTicker(),
             m_host.c_str());
        return 1;
    }
    m_remote_name = jresult[0].get<std::string>();
    const std::string version = jresult[1].get<std::string>();
    {
        BSX_SCOPED_LOCK lock(m_mtx_version);
        m_remote_version = version;
    }

    LOGD("ElectrumClient: %s %s - Server version: %s, %s", m_ci->coinTicker(), m_host.c_str(),
         m_remote_name.c_str(), version.c_str());
    if (m_ci->verifiesStake() && version != m_stake_proofs_version) {
        LOGE("ElectrumClient: %s %s - protocol %s has no stake proofs, %s will not confirm",
             m_ci->coinTicker(), m_host.c_str(), version.c_str(), m_ci->coinTicker());
    }

    return 0;
}

void ElectrumClient::noteBadReply()
{
    if (++m_bad_replies < m_max_bad_replies) {
        return;
    }
    m_bad_replies = 0;
    m_failing_until = getTime() + m_failing_seconds;
    m_last_error = "bad replies";
    LOGW("Electrum %s %s: %d bad replies in a row, avoiding it for %" PRId64 " seconds",
         m_ci->coinTicker(), m_host.c_str(), m_max_bad_replies, m_failing_seconds);
}

void ElectrumClient::noteDropped()
{
    BSX_SCOPED_LOCK lock(m_mtx_req);
    for (const auto &entry : m_request_map) {
        const auto type = entry.second.m_message_type;
        if (type == ElectrumMessageTypes::GET_HISTORY ||
            type == ElectrumMessageTypes::GET_TRANSACTION ||
            type == ElectrumMessageTypes::GET_MERKLE_PATH) {
            noteBadReply();
            return;
        }
    }
}

int ElectrumClient::processMessage(nlohmann::json &jbody)
{
    LOGD("ElectrumClient: %s %s - processMessage", m_ci->coinTicker(), m_host.c_str());
    m_time_last_recv = getTime();

    int request_id{-1};
    std::string method;
    if (jbody.contains("id")) {
        request_id = jbody["id"].get<int>();
    }
    if (jbody.contains("method")) {
        method = jbody["method"].get<std::string>();
    }
    if (method == "blockchain.headers.subscribe") {
        return processNewHeaderMessage(jbody);
    }
    if (method == "blockchain.scripthash.subscribe") {
        return processScripthashNotification(jbody);
    }
    if (request_id == -1) {
        LOGW("ElectrumClient: %s %s - processMessage no message id found", m_ci->coinTicker(),
             m_host.c_str());
        return 1;
    }

    std::shared_ptr<ElectrumResponse> electrum_response;
    {
        BSX_SCOPED_LOCK lock(m_mtx_req);
        auto it = m_request_map.find(request_id);
        if (it == m_request_map.end()) {
            LOGW("ElectrumClient: %s %s - processMessage message id %d not expected",
                 m_ci->coinTicker(), m_host.c_str(), request_id);
            return 2;
        }
        if (jbody.contains("error")) {
            LOGD("ElectrumClient: %s %s - request %d type %d error: %s", m_ci->coinTicker(),
                 m_host.c_str(), request_id, (int)it->second.m_message_type,
                 jbody["error"]
                     .dump(-1, ' ', false, json::error_handler_t::replace)
                     .substr(0, 300)
                     .c_str());
        }
        if (it->second.m_message_type == ElectrumMessageTypes::GET_HISTORY) {
            if (jbody.contains("result") && jbody["result"].is_array()) {
                m_bad_replies = 0;
            } else {
                noteBadReply();
            }
        }
        if (it->second.m_message_type == ElectrumMessageTypes::VERSION) {
            m_request_map.erase(it);
            return processVersionMessage(jbody);
        }
        if (it->second.m_message_type == ElectrumMessageTypes::PING ||
            it->second.m_message_type == ElectrumMessageTypes::UNSUBSCRIBE_SCRIPTHASH) {
            m_request_map.erase(it);
            return 0;
        }
        electrum_response = std::make_shared<ElectrumResponse>();
        electrum_response->m_client_id = m_client_id;
        electrum_response->m_coin_type = m_ci->coinType();
        electrum_response->m_time = getTime();
        electrum_response->m_request_id = it->first;
        electrum_response->m_request = it->second;
        electrum_response->m_jdata = std::move(jbody);
        m_request_map.erase(it);
    }
    {
        BSX_SCOPED_LOCK lock(m_mtx_response);
        m_responses.push_back(electrum_response);
    }
    if (m_notify_main_loop) {
        m_notify_main_loop();
    }

    return 0;
}

bool ElectrumClient::waitingForResponse(int64_t watched_id, ElectrumMessageTypes message_type) const
{
    LOGD("ElectrumClient: %s %s - waitingForResponse %" PRId64 ", %d", m_ci->coinTicker(),
         m_host.c_str(), watched_id, (int)message_type);
    {
        BSX_SCOPED_LOCK lock(m_mtx_req);
        for (const auto &entry : m_request_map) {
            const ElectrumMessage &msg = entry.second;
            if (msg.m_message_type == message_type && msg.m_watched_id == watched_id) {
                return true;
            }
        }
    }
    // A reply leaves the request map when it parses, before the module has processed it
    BSX_SCOPED_LOCK lock(m_mtx_response);
    for (const auto &response : m_responses) {
        const ElectrumMessage &msg = response->m_request;
        if (msg.m_message_type == message_type && msg.m_watched_id == watched_id) {
            return true;
        }
    }
    return false;
}

int ElectrumClient::sentMessage(ElectrumMessageTypes msg_type, size_t message_id,
                                int64_t watched_id, int height,
                                const std::vector<unsigned char> &txid)
{
    BSX_SCOPED_LOCK lock(m_mtx_req);
    ElectrumMessage em;
    m_time_last_msg_sent = getTime();
    em.m_time = m_time_last_msg_sent;
    em.m_message_type = msg_type;
    em.m_watched_id = watched_id;
    em.m_height = height;
    em.m_txid = txid;
    m_request_map[message_id] = em;
    return 0;
}

int ElectrumClient::sentMessage(ElectrumMessageTypes msg_type, size_t message_id)
{
    return sentMessage(msg_type, message_id, 0);
}

int64_t ElectrumClient::getTimeLastMsgSent() const
{
    BSX_SCOPED_LOCK lock(m_mtx_req);
    return m_time_last_msg_sent;
}

void ElectrumClient::setTimeLastMsgSent(int64_t time_sent)
{
    BSX_SCOPED_LOCK lock(m_mtx_req);
    m_time_last_msg_sent = time_sent;
}

} // namespace bsx
