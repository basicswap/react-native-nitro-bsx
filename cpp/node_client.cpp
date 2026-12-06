/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "node_client.h"
#include "coins/chainparams.h"
#include "coins/interface.h"
#include "coins/primitives.h"
#include "crypto/util.h"
#include "network/http_client.h"
#include "network/url.h"
#include "support/cleanse.h"
#include "uint256.h"
#include "util/json.h"
#include "util/log.h"
#include "util/str.h"
#include "util/tinyformat.h"

#include <mbedtls/base64.h>

#include <algorithm>
#include <climits>
#include <fstream>
#include <iterator>
#include <tuple>
#include <utility>

using nlohmann::json;

namespace bsx {

namespace {

constexpr int HEADERS_MAX = 2016;
// Block hashes kept to see a reorg by, deeper than any swap waits
constexpr int REORG_DEPTH = 300;
// As a wallet's rescan: a block's time can run this far behind its place in the chain
constexpr int64_t TIMESTAMP_WINDOW = 2 * 60 * 60;

std::string basicAuthorization(const char *credentials, size_t credentials_len)
{
    std::vector<unsigned char> out(4 * ((credentials_len + 2) / 3) + 1);
    size_t len = 0;
    if (0 != mbedtls_base64_encode(out.data(), out.size(), &len,
                                   reinterpret_cast<const unsigned char *>(credentials),
                                   credentials_len)) {
        return std::string();
    }
    std::string header = "Authorization: Basic " +
                         std::string(reinterpret_cast<const char *>(out.data()), len) + "\r\n";
    memory_cleanse(out.data(), out.size());
    return header;
}

json errorReply(int code, const std::string &message)
{
    return json{{"error", {{"code", code}, {"message", message}}}};
}

} // namespace

NodeClient::NodeClient(std::shared_ptr<TimeKeeper> time_keeper) : ChainClient(time_keeper)
{
    m_have_verbose_tx = false;
}

NodeClient::~NodeClient()
{
    stop();
    memory_cleanse(m_authorization.data(), m_authorization.size());
}

int NodeClient::initialise(const std::string &url, CoinInterface *ci, int id,
                           const std::string &cookie_file)
{
    // Refused unlogged: a login in the URL would be a password in the log
    const size_t authority = url.find("://");
    if (authority != std::string::npos && url.find('@', authority) < url.find('/', authority + 3)) {
        LOGE("NodeClient::initialise: a node URL takes no login; give the rpc user and password,"
             " or its cookie file");
        return 1;
    }
    Url parsed;
    std::string str_error;
    if (0 != parseUrl(url, parsed, str_error)) {
        LOGE("NodeClient::initialise %s: %s", url.c_str(), str_error.c_str());
        return 1;
    }
    if (parsed.protocol != "http") {
        LOGE("NodeClient::initialise %s: only http:// is supported", url.c_str());
        return 1;
    }
    m_protocol = "tcp";
    m_url = url;
    m_host = parsed.host;
    m_port = parsed.port;
    m_ci = ci;
    m_client_id = id;
    m_cookie_file = cookie_file;
    return 0;
}

void NodeClient::setLogin(const std::string &user, const SecureString &password)
{
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_user = user;
        m_password = password;
        m_login_changed = true;
    }
    m_ready = false;
    m_cv.notify_all();
}

int NodeClient::start(int64_t)
{
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        if (m_running || !m_ci) {
            return 1;
        }
        m_running = true;
    }
    m_next_poll = 0;
    m_worker = CoopThread(&NodeClient::worker, this);
    return 0;
}

void NodeClient::requestStop()
{
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_running = false;
        m_requests.clear();
        m_pending.clear();
        ++m_generation;
    }
    m_cv.notify_all();
}

int NodeClient::stop()
{
    requestStop();
    if (m_worker.joinable()) {
        m_worker.join();
    }
    if (m_transport) {
        m_transport->close();
        m_transport.reset();
    }
    m_ready = false;
    return 0;
}

int NodeClient::clearPending()
{
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_requests.clear();
        m_pending.clear();
        ++m_generation;
    }
    BSX_SCOPED_LOCK lock(m_mtx_response);
    m_responses.clear();
    return 0;
}

bool NodeClient::running() const
{
    std::lock_guard<std::mutex> lock(m_mtx);
    return m_running;
}

std::string NodeClient::lastError() const
{
    std::lock_guard<std::mutex> lock(m_mtx);
    return m_last_error;
}

void NodeClient::setError(const std::string &error)
{
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        if (m_last_error == error) {
            return;
        }
        m_last_error = error;
    }
    if (!error.empty()) {
        LOGW("NodeClient %s %s: %s", m_ci->coinTicker(), m_url.c_str(), error.c_str());
    }
}

bool NodeClient::live(int64_t now)
{
    return m_ready && now - m_last_answer.load() <= 3 * m_poll_seconds;
}

int NodeClient::queue(Request request)
{
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        if (!m_running || !m_ready) {
            return 1;
        }
        request.m_id = m_next_id++;
        request.m_generation = m_generation;
        request.m_message.m_time = getTime();
        m_pending.insert(
            {request.m_message.m_watched_id, static_cast<int>(request.m_message.m_message_type)});
        m_requests.push_back(std::move(request));
    }
    m_cv.notify_one();
    return 0;
}

bool NodeClient::waitingForResponse(int64_t watched_id, ElectrumMessageTypes message_type) const
{
    std::lock_guard<std::mutex> lock(m_mtx);
    return m_pending.count({watched_id, static_cast<int>(message_type)}) > 0;
}

int NodeClient::estimateFee(int conf_target, ElectrumMessageTypes msg_type)
{
    Request request;
    request.m_call = Calls::FEE;
    request.m_number = conf_target;
    request.m_message.m_message_type = msg_type;
    request.m_message.m_watched_id = 0;
    return queue(std::move(request));
}

int NodeClient::relayFee()
{
    Request request;
    request.m_call = Calls::RELAY_FEE;
    request.m_message.m_message_type = ElectrumMessageTypes::RELAY_FEE;
    request.m_message.m_watched_id = 0;
    return queue(std::move(request));
}

int NodeClient::queueScript(Calls call, int64_t watched_id,
                            const std::vector<unsigned char> &script_pk,
                            ElectrumMessageTypes message_type)
{
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_watches.try_emplace(script_pk);
    }
    Request request;
    request.m_call = call;
    request.m_data = script_pk;
    request.m_message.m_message_type = message_type;
    request.m_message.m_watched_id = watched_id;
    return queue(std::move(request));
}

int NodeClient::listUnspent(int64_t watched_id, const std::vector<unsigned char> &script_pk,
                            ElectrumMessageTypes message_type)
{
    return queueScript(Calls::UNSPENT, watched_id, script_pk, message_type);
}

int NodeClient::getHistory(int64_t watched_id, const std::vector<unsigned char> &script_pk,
                           ElectrumMessageTypes message_type)
{
    return queueScript(Calls::HISTORY, watched_id, script_pk, message_type);
}

int NodeClient::subscribeScripthash(int64_t watched_id, const std::vector<unsigned char> &script_pk,
                                    ElectrumMessageTypes message_type)
{
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_subscriptions[script_pk] = Subscription{watched_id, message_type, "", false};
    }
    return queueScript(Calls::STATUS, watched_id, script_pk, message_type);
}

int NodeClient::forgetScripthash(const std::vector<unsigned char> &script_pk)
{
    std::lock_guard<std::mutex> lock(m_mtx);
    return m_subscriptions.erase(script_pk) ? 0 : 2;
}

int NodeClient::unsubscribeScripthash(const std::vector<unsigned char> &script_pk)
{
    std::lock_guard<std::mutex> lock(m_mtx);
    m_subscriptions.erase(script_pk);
    return 0;
}

void NodeClient::watchSince(const std::vector<unsigned char> &script_pk, int64_t since)
{
    if (since <= 0) {
        return;
    }
    std::lock_guard<std::mutex> lock(m_mtx);
    ScriptWatch &watch = m_watches[script_pk];
    if (watch.m_since == 0 || since < watch.m_since) {
        // Placed again from the earlier time, so scanned again from there
        watch.m_since = since;
        watch.m_from = -1;
        watch.m_done = false;
    }
}

bool NodeClient::scanned(const std::vector<unsigned char> &script_pk) const
{
    std::lock_guard<std::mutex> lock(m_mtx);
    const auto it = m_watches.find(script_pk);
    return it != m_watches.end() && it->second.m_done;
}

int NodeClient::heightAtTime(int64_t time, int tip)
{
    int low = 1, high = std::max(1, tip);
    while (low < high) {
        const int middle = low + (high - low) / 2;
        json hash, header, error;
        if (!call("getblockhash", json::array({middle}), hash, error) || !error.is_null() ||
            !hash.is_string() ||
            !call("getblockheader", json::array({hash, true}), header, error) || !error.is_null() ||
            !header.is_object() || !header.contains("time")) {
            return -1;
        }
        if (header["time"].get<int64_t>() >= time - TIMESTAMP_WINDOW) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    return low;
}

void NodeClient::indexTx(const std::vector<unsigned char> &tx_data, int height)
{
    std::set<std::vector<unsigned char>> watched;
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        for (const auto &[script, watch] : m_watches) {
            watched.insert(script);
        }
    }
    auto tx = m_ci->getTransaction();
    std::vector<unsigned char> txid_bytes(32);
    if ((int)tx_data.size() != tx->from_bytes(tx_data.data(), tx_data.size()) ||
        0 != tx->getTxid(txid_bytes.data())) {
        LOGW("NodeClient %s %s: a tx at height %d doesn't parse", m_ci->coinTicker(), m_url.c_str(),
             height);
        return;
    }
    const std::string txid = hex_str(txid_bytes);
    for (size_t n = 0; n < tx->m_vout.size(); ++n) {
        const auto *script = tx->m_vout[n]->script();
        if (!script || !watched.count(*script)) {
            continue;
        }
        m_scan_changed = true;
        Funded &funded = m_outputs[{txid, (int)n}];
        funded.m_script = *script;
        funded.m_value = tx->m_vout[n]->value();
        funded.m_height = height;
        m_history[*script][txid] = height;
    }
    for (const auto &input : tx->m_vin) {
        std::vector<unsigned char> prev(input->txid(), input->txid() + 32);
        reverse_in_place(prev.data(), prev.size());
        const auto it = m_outputs.find({hex_str(prev), input->vout()});
        if (it == m_outputs.end()) {
            continue;
        }
        it->second.m_spent_by = txid;
        it->second.m_spent_height = height;
        m_history[it->second.m_script][txid] = height;
        m_scan_changed = true;
    }
    if (height > 0) {
        m_unmined.erase(txid);
    }
}

void NodeClient::rewind(int height)
{
    for (auto it = m_outputs.begin(); it != m_outputs.end();) {
        if (it->second.m_spent_height >= height) {
            it->second.m_spent_by.clear();
            it->second.m_spent_height = -1;
        }
        it = it->second.m_height >= height ? m_outputs.erase(it) : std::next(it);
    }
    for (auto &[script, txs] : m_history) {
        std::erase_if(txs, [&](const auto &entry) { return entry.second >= height; });
    }
    m_block_hashes.erase(m_block_hashes.lower_bound(height), m_block_hashes.end());
    m_scanned_height = std::min(m_scanned_height, height - 1);
    m_scan_changed = true;
    std::lock_guard<std::mutex> lock(m_mtx);
    for (auto &[script, watch] : m_watches) {
        watch.m_done = false;
    }
}

void NodeClient::scanBlocks()
{
    const int tip = m_tip_height;
    std::map<std::vector<unsigned char>, ScriptWatch> watches;
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        watches = m_watches;
    }
    if (watches.empty()) {
        m_scanned_height = tip;
        return;
    }
    std::vector<std::tuple<std::vector<unsigned char>, int64_t, int>> placed;
    for (const auto &[script, watch] : watches) {
        if (watch.m_from >= 0) {
            continue;
        }
        const int from = watch.m_since > 0 ? heightAtTime(watch.m_since, tip) : std::max(1, tip);
        if (from < 0) {
            // All or none: one placed without its rewind would miss the blocks already scanned
            return;
        }
        placed.emplace_back(script, watch.m_since, from);
    }
    int start = m_scanned_height + 1;
    if (!placed.empty()) {
        std::lock_guard<std::mutex> lock(m_mtx);
        for (const auto &[script, since, from] : placed) {
            const auto it = m_watches.find(script);
            // Moved earlier by watchSince meanwhile: placed from its new time next pass
            if (it != m_watches.end() && it->second.m_from < 0 && it->second.m_since == since) {
                it->second.m_from = from;
                start = std::min(start, from);
                m_scan_changed = true;
            }
        }
    }
    if (start <= m_scanned_height) {
        rewind(start);
    }
    if (m_scanned_height < 0) {
        int lowest = -1;
        {
            std::lock_guard<std::mutex> lock(m_mtx);
            for (const auto &[script, watch] : m_watches) {
                if (watch.m_from >= 0 && (lowest < 0 || watch.m_from < lowest)) {
                    lowest = watch.m_from;
                }
            }
        }
        if (lowest < 0) {
            return;
        }
        m_scanned_height = lowest - 1;
    }
    json error;
    for (int height = m_scanned_height + 1, n = 0;
         height <= tip && n < m_scan_blocks_per_pass && running(); ++height, ++n) {
        json hash, block;
        if (!call("getblockhash", json::array({height}), hash, error) || !error.is_null() ||
            !hash.is_string() || !call("getblock", json::array({hash, 2}), block, error)) {
            return;
        }
        if (!error.is_null()) {
            const std::string message = error.value("message", "");
            json info;
            if (message.find("pruned") == std::string::npos ||
                !call("getblockchaininfo", json::array(), info, error) || !error.is_null() ||
                !info.contains("pruneheight")) {
                setError("The node did not give block " + std::to_string(height) + ": " + message);
                return;
            }
            // As basicswap: on from the prune height, the watches before it missing what it held
            const int prune_height = info["pruneheight"].get<int>();
            LOGE("NodeClient %s %s: block %d is pruned, scanning on from %d", m_ci->coinTicker(),
                 m_url.c_str(), height, prune_height);
            m_scanned_height = std::max(m_scanned_height, prune_height - 1);
            height = m_scanned_height;
            continue;
        }
        const auto below = m_block_hashes.find(height - 1);
        if (below != m_block_hashes.end() &&
            below->second != block.value("previousblockhash", "")) {
            LOGI("NodeClient %s %s: block %d doesn't follow the one scanned below it",
                 m_ci->coinTicker(), m_url.c_str(), height);
            rewind(height - 1);
            height = m_scanned_height;
            continue;
        }
        if (!block.contains("tx") || !block["tx"].is_array()) {
            setError("The node's getblock gave no transactions");
            return;
        }
        for (const auto &tx : block["tx"]) {
            std::vector<unsigned char> data;
            if (!tx.is_object() || !tx.contains("hex") || !tx["hex"].is_string() ||
                0 != decode_hex(data, tx["hex"].get<std::string>())) {
                setError("The node's getblock gave a transaction without its hex");
                return;
            }
            indexTx(data, height);
        }
        m_block_hashes[height] = hash.get<std::string>();
        m_block_hashes.erase(m_block_hashes.begin(),
                             m_block_hashes.lower_bound(height - REORG_DEPTH));
        m_scanned_height = height;
        m_scan_changed = true;
    }
    if (m_scanned_height < tip) {
        // On straight after the queued requests
        m_next_poll = getTime();
        return;
    }
    std::lock_guard<std::mutex> lock(m_mtx);
    for (auto &[script, watch] : m_watches) {
        if (watch.m_from >= 0) {
            watch.m_done = true;
        }
    }
}

void NodeClient::dropUnmined()
{
    if (m_scanned_height < m_tip_height) {
        return;
    }
    for (auto it = m_unmined.begin(); it != m_unmined.end();) {
        json entry, error;
        if (!call("getmempoolentry", json::array({*it}), entry, error)) {
            return;
        }
        if (error.is_null()) {
            ++it;
            continue;
        }
        const std::string txid = *it;
        LOGI("NodeClient %s %s: tx %s left the node's mempool unmined", m_ci->coinTicker(),
             m_url.c_str(), txid.c_str());
        for (auto out = m_outputs.begin(); out != m_outputs.end();) {
            if (out->second.m_spent_by == txid && out->second.m_spent_height == 0) {
                out->second.m_spent_by.clear();
                out->second.m_spent_height = -1;
            }
            out = out->first.first == txid && out->second.m_height == 0 ? m_outputs.erase(out)
                                                                        : std::next(out);
        }
        for (auto &[script, txs] : m_history) {
            const auto found = txs.find(txid);
            if (found != txs.end() && found->second == 0) {
                txs.erase(found);
            }
        }
        it = m_unmined.erase(it);
        m_scan_changed = true;
    }
}

void NodeClient::restoreScan(const NodeScan &scan)
{
    m_block_hashes = scan.m_block_hashes;
    m_scanned_height = m_block_hashes.empty() ? -1 : m_block_hashes.rbegin()->first;
    m_outputs.clear();
    m_history.clear();
    m_unmined.clear();
    for (const auto &output : scan.m_outputs) {
        m_outputs[{output.m_txid, output.m_n}] =
            Funded{output.m_script, output.m_value, output.m_height, output.m_spent_by,
                   output.m_spent_height};
        m_history[output.m_script][output.m_txid] = output.m_height;
        if (output.m_height == 0) {
            m_unmined.insert(output.m_txid);
        }
        if (!output.m_spent_by.empty()) {
            m_history[output.m_script][output.m_spent_by] = output.m_spent_height;
            if (output.m_spent_height == 0) {
                m_unmined.insert(output.m_spent_by);
            }
        }
    }
    std::lock_guard<std::mutex> lock(m_mtx);
    for (const auto &[script, watch] : scan.m_watches) {
        ScriptWatch &restored = m_watches[script];
        restored.m_since = watch.m_since;
        restored.m_from = watch.m_from;
        // Done once the scan reaches the node's tip, which has moved on since the scan was kept
        restored.m_done = false;
    }
}

void NodeClient::publishScan()
{
    if (!m_scan_changed) {
        return;
    }
    m_scan_changed = false;
    auto scan = std::make_shared<NodeScan>();
    scan->m_block_hashes = m_block_hashes;
    for (const auto &[outpoint, funded] : m_outputs) {
        scan->m_outputs.push_back(NodeScan::Output{outpoint.first, outpoint.second, funded.m_script,
                                                   funded.m_value, funded.m_height,
                                                   funded.m_spent_by, funded.m_spent_height});
    }
    std::lock_guard<std::mutex> lock(m_mtx);
    for (const auto &[script, watch] : m_watches) {
        if (watch.m_from >= 0) {
            scan->m_watches[script] = NodeScan::Watch{watch.m_since, watch.m_from};
        }
    }
    m_published_scan = std::move(scan);
}

std::shared_ptr<const NodeScan> NodeClient::takeScan()
{
    std::lock_guard<std::mutex> lock(m_mtx);
    return std::exchange(m_published_scan, nullptr);
}

int NodeClient::foundHeight(const std::string &txid) const
{
    for (const auto &[script, txs] : m_history) {
        const auto it = txs.find(txid);
        if (it != txs.end() && it->second > 0) {
            return it->second;
        }
    }
    return -1;
}

json NodeClient::historyOf(const std::vector<unsigned char> &script_pk) const
{
    std::vector<std::pair<int, std::string>> entries;
    const auto it = m_history.find(script_pk);
    if (it != m_history.end()) {
        for (const auto &[txid, height] : it->second) {
            entries.push_back({height, txid});
        }
    }
    // Electrum's order: by height, unmined last
    std::sort(entries.begin(), entries.end(), [](const auto &a, const auto &b) {
        const int ha = a.first > 0 ? a.first : INT_MAX, hb = b.first > 0 ? b.first : INT_MAX;
        return ha != hb ? ha < hb : a.second < b.second;
    });
    json history = json::array();
    for (const auto &[height, txid] : entries) {
        history.push_back({{"tx_hash", txid}, {"height", height}});
    }
    return history;
}

json NodeClient::unspentOf(const std::vector<unsigned char> &script_pk) const
{
    json unspent = json::array();
    for (const auto &[outpoint, funded] : m_outputs) {
        if (funded.m_script == script_pk && funded.m_spent_by.empty()) {
            unspent.push_back({{"tx_hash", outpoint.first},
                               {"tx_pos", outpoint.second},
                               {"height", funded.m_height},
                               {"value", funded.m_value}});
        }
    }
    return unspent;
}

json NodeClient::statusOf(const std::vector<unsigned char> &script_pk) const
{
    // As an Electrum server's: the hash of each tx_hash:height: in history order, or null
    const json history = historyOf(script_pk);
    if (history.empty()) {
        return json();
    }
    std::string joined;
    for (const auto &entry : history) {
        joined += entry["tx_hash"].get<std::string>() + ":" +
                  std::to_string(entry["height"].get<int>()) + ":";
    }
    std::vector<unsigned char> digest(32);
    sha256(digest.data(), reinterpret_cast<const unsigned char *>(joined.data()), joined.size());
    return hex_str(digest);
}

void NodeClient::notifyStatuses()
{
    std::vector<std::pair<std::vector<unsigned char>, Subscription>> told;
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        for (const auto &[script, subscription] : m_subscriptions) {
            const auto watch = m_watches.find(script);
            if (subscription.m_told && watch != m_watches.end() && watch->second.m_done) {
                told.push_back({script, subscription});
            }
        }
    }
    for (const auto &[script, subscription] : told) {
        const json status = statusOf(script);
        const std::string now = status.is_string() ? status.get<std::string>() : "";
        if (now == subscription.m_status) {
            continue;
        }
        {
            std::lock_guard<std::mutex> lock(m_mtx);
            const auto it = m_subscriptions.find(script);
            if (it == m_subscriptions.end()) {
                continue;
            }
            it->second.m_status = now;
        }
        Request notice;
        notice.m_id = static_cast<size_t>(-1);
        notice.m_message.m_message_type = subscription.m_message_type;
        notice.m_message.m_watched_id = subscription.m_watched_id;
        notice.m_message.m_time = getTime();
        respond(notice, json{{"result", status}});
    }
}

int NodeClient::getTransaction(int64_t watched_id, const std::vector<unsigned char> &txid,
                               ElectrumMessageTypes message_type)
{
    Request request;
    request.m_call = Calls::TRANSACTION;
    request.m_data = txid;
    request.m_message.m_message_type = message_type;
    request.m_message.m_watched_id = watched_id;
    request.m_message.m_txid = txid;
    return queue(std::move(request));
}

int NodeClient::getBlockHeader(int64_t watched_id, int block_height,
                               ElectrumMessageTypes message_type)
{
    Request request;
    request.m_call = Calls::HEADER;
    request.m_number = block_height;
    request.m_message.m_message_type = message_type;
    request.m_message.m_watched_id = watched_id;
    request.m_message.m_height = block_height;
    return queue(std::move(request));
}

int NodeClient::getBlockHeaders(int64_t watched_id, int start_height, int count,
                                ElectrumMessageTypes message_type)
{
    if (count <= 0) {
        return 1;
    }
    Request request;
    request.m_call = Calls::HEADERS;
    request.m_number = start_height;
    request.m_count = std::min(count, HEADERS_MAX);
    request.m_message.m_message_type = message_type;
    request.m_message.m_watched_id = watched_id;
    request.m_message.m_height = start_height;
    return queue(std::move(request));
}

int NodeClient::getStakeProofs(int64_t, int, int, int, ElectrumMessageTypes) { return 1; }

int NodeClient::getMerklePath(int64_t, const std::vector<unsigned char> &, int,
                              ElectrumMessageTypes)
{
    return 1;
}

int NodeClient::submitTransaction(int64_t action_id, const std::vector<unsigned char> &tx_data)
{
    Request request;
    request.m_call = Calls::BROADCAST;
    request.m_data = tx_data;
    request.m_message.m_message_type = ElectrumMessageTypes::BROADCAST_TRANSACTION;
    request.m_message.m_watched_id = action_id;
    std::vector<unsigned char> tx_bytes(tx_data);
    if (0 != m_ci->getTxid(request.m_message.m_txid, tx_bytes)) {
        request.m_message.m_txid.clear();
    }
    return queue(std::move(request));
}

bool NodeClient::post(const json &body, json &reply)
{
    if (!m_transport || !m_transport->isActive()) {
        m_transport = makeTransport(m_protocol, nullptr, {}, m_proxy);
        if (!m_transport || !m_transport->setAddress(m_host.c_str(), m_port) ||
            !m_transport->connect()) {
            m_transport.reset();
            setError("Could not connect to the node");
            return false;
        }
    }
    HttpResponse http;
    std::string str_error;
    const std::string host = m_host + ":" + std::to_string(m_port);
    if (0 != httpRequest(
                 http, *m_transport, "POST", host, "/", body.dump(),
                 static_cast<int>(m_request_timeout * 1000), 64 * 1024 * 1024, str_error,
                 [this] { return !running(); }, m_authorization)) {
        m_transport->close();
        m_transport.reset();
        setError("The node did not answer: " + str_error);
        return false;
    }
    if (!http.keep_alive) {
        m_transport->close();
        m_transport.reset();
    }
    if (http.status == 401 || http.status == 403) {
        setError("The node refused the RPC login");
        return false;
    }
    const int rv_parse = parse_json(reply, http.body, str_error);
    if (rv_parse != 0) {
        setError(rv_parse == 2
                     ? "The node's reply is " + str_error
                     : "The node's reply is not JSON (HTTP " + std::to_string(http.status) + ")");
        return false;
    }
    return true;
}

bool NodeClient::call(const std::string &method, const json &params, json &result, json &error)
{
    json reply;
    if (!post(json{{"jsonrpc", "1.0"}, {"id", 0}, {"method", method}, {"params", params}}, reply) ||
        !reply.is_object()) {
        return false;
    }
    error = reply.value("error", json());
    result = reply.value("result", json());
    return true;
}

bool NodeClient::connectToNode()
{
    if (!m_cookie_file.empty()) {
        std::ifstream file(m_cookie_file);
        std::string cookie((std::istreambuf_iterator<char>(file)),
                           std::istreambuf_iterator<char>());
        while (!cookie.empty() && (cookie.back() == '\n' || cookie.back() == '\r')) {
            cookie.pop_back();
        }
        if (cookie.empty()) {
            setError("Could not read the cookie file " + m_cookie_file);
            return false;
        }
        m_authorization = basicAuthorization(cookie.data(), cookie.size());
        memory_cleanse(cookie.data(), cookie.size());
    } else {
        std::lock_guard<std::mutex> lock(m_mtx);
        SecureString login(m_user.begin(), m_user.end());
        login += ':';
        login += m_password;
        m_authorization = basicAuthorization(login.data(), login.size());
    }
    json result, error;
    if (!call("getblockhash", json::array({0}), result, error)) {
        return false;
    }
    const ChainParams *params = m_ci->chainParams();
    if (!error.is_null() || !result.is_string() || !params) {
        setError("The node did not give its genesis block");
        return false;
    }
    if (result.get<std::string>() != params->m_genesis_hash.ToString()) {
        setError("The node is on another chain: its genesis block is " + result.get<std::string>());
        return false;
    }
    m_tip_hash.clear();
    return true;
}

void NodeClient::pollTip()
{
    json info, error;
    if (!call("getblockchaininfo", json::array(), info, error)) {
        m_ready = false;
        return;
    }
    if (!error.is_null() || !info.is_object() || !info.contains("blocks") ||
        !info.contains("bestblockhash")) {
        setError("The node's getblockchaininfo reply is malformed");
        m_ready = false;
        return;
    }
    if (info.value("initialblockdownload", false)) {
        setError("The node is still syncing");
        m_ready = false;
        return;
    }
    m_last_answer = getTime();
    setError("");
    m_ready = true;
    const int height = info["blocks"].get<int>();
    m_tip_height = height;
    if (m_ci->anchorHeight() < 0 && !anchorAt(m_ci->anchorHeightForTip(height))) {
        return;
    }
    const std::string best = info["bestblockhash"].get<std::string>();
    if (best == m_tip_hash) {
        return;
    }
    auto header = headerFor(best);
    if (!header) {
        setError("The node did not give its tip header");
        return;
    }
    m_tip_hash = best;
    m_ci->setServerTipHeight(m_client_id, height);
    m_ci->newBlockHeaderDBLock(height, header);
}

std::shared_ptr<BlockHeader> NodeClient::headerFor(const std::string &hash)
{
    json header_hex, error;
    if (!call("getblockheader", json::array({hash, false}), header_hex, error) ||
        !error.is_null() || !header_hex.is_string()) {
        return nullptr;
    }
    std::vector<unsigned char> data;
    auto header = m_ci->getBlockHeader();
    if (0 != decode_hex(data, header_hex.get<std::string>()) ||
        0 >= header->from_bytes(data.data(), data.size())) {
        return nullptr;
    }
    return header;
}

bool NodeClient::anchorAt(int height)
{
    json hash, verbose, error;
    if (!call("getblockhash", json::array({height}), hash, error) || !error.is_null() ||
        !hash.is_string() || !call("getblockheader", json::array({hash, true}), verbose, error) ||
        !error.is_null() || !verbose.is_object()) {
        setError(strprintf("The node did not give block %d for the chain anchor", height));
        return false;
    }
    auto header = headerFor(hash.get<std::string>());
    auto parent = height > 0 ? headerFor(verbose.value("previousblockhash", "")) : nullptr;
    if (!header || (height > 0 && !parent)) {
        setError(strprintf("The node did not give block %d for the chain anchor", height));
        return false;
    }
    if (!m_ci->newChainAnchorDBLock(height, uint256S(verbose.value("chainwork", "").c_str()),
                                    header, parent)) {
        setError(strprintf("Block %d from the node was refused as the chain anchor", height));
        return false;
    }
    LOGI("%s chain anchor %d %s from the node", m_ci->coinTicker(), height,
         hash.get<std::string>().c_str());
    return true;
}

bool NodeClient::answer(const Request &request, json &reply)
{
    json result, error;
    switch (request.m_call) {
        case Calls::FEE: {
            if (!call("estimatesmartfee", json::array({request.m_number}), result, error)) {
                return false;
            }
            if (!error.is_null()) {
                reply = json{{"error", error}};
            } else {
                // Electrum's estimatefee answers -1 when there is no estimate
                reply = json{{"result", result.is_object() && result.contains("feerate")
                                            ? result["feerate"]
                                            : json(-1)}};
            }
            return true;
        }
        case Calls::RELAY_FEE: {
            if (!call("getnetworkinfo", json::array(), result, error)) {
                return false;
            }
            reply = !error.is_null() ? json{{"error", error}}
                    : result.is_object() && result.contains("relayfee")
                        ? json{{"result", result["relayfee"]}}
                        : errorReply(-1, "getnetworkinfo has no relayfee");
            return true;
        }
        case Calls::TRANSACTION:
        case Calls::BROADCAST: {
            const bool broadcast = request.m_call == Calls::BROADCAST;
            json params = broadcast ? json::array({hex_str(request.m_data)})
                                    : json::array({hex_str(request.m_data), false});
            // Named by its block, so a node without -txindex can still serve it
            const int found = broadcast ? -1 : foundHeight(hex_str(request.m_data));
            if (found > 0) {
                const auto block = m_block_hashes.find(found);
                json hash, hash_error;
                if (block != m_block_hashes.end()) {
                    params.push_back(block->second);
                } else if (call("getblockhash", json::array({found}), hash, hash_error) &&
                           hash_error.is_null() && hash.is_string()) {
                    params.push_back(hash);
                }
            }
            if (!call(broadcast ? "sendrawtransaction" : "getrawtransaction", params, result,
                      error)) {
                return false;
            }
            if (broadcast && error.is_null() && result.is_string()) {
                // Others' txs show once mined, as in basicswap; the module's own from its send
                m_unmined.insert(hex_str(request.m_message.m_txid));
                indexTx(request.m_data, 0);
            }
            reply = !error.is_null() ? json{{"error", error}} : json{{"result", result}};
            return true;
        }
        case Calls::HISTORY:
            reply = json{{"result", historyOf(request.m_data)}};
            return true;
        case Calls::UNSPENT:
            reply = json{{"result", unspentOf(request.m_data)}};
            return true;
        case Calls::STATUS: {
            const json status = statusOf(request.m_data);
            {
                std::lock_guard<std::mutex> lock(m_mtx);
                const auto it = m_subscriptions.find(request.m_data);
                if (it != m_subscriptions.end()) {
                    it->second.m_status = status.is_string() ? status.get<std::string>() : "";
                    it->second.m_told = true;
                }
            }
            reply = json{{"result", status}};
            return true;
        }
        case Calls::HEADER: {
            if (!call("getblockhash", json::array({request.m_number}), result, error)) {
                return false;
            }
            if (!error.is_null()) {
                reply = json{{"error", error}};
                return true;
            }
            const json hash = result;
            if (!call("getblockheader", json::array({hash, false}), result, error)) {
                return false;
            }
            reply = !error.is_null() ? json{{"error", error}} : json{{"result", result}};
            return true;
        }
        case Calls::HEADERS: {
            json hashes_call = json::array();
            for (int i = 0; i < request.m_count; ++i) {
                hashes_call.push_back(json{{"jsonrpc", "1.0"},
                                           {"id", i},
                                           {"method", "getblockhash"},
                                           {"params", json::array({request.m_number + i})}});
            }
            json hashes;
            if (!post(hashes_call, hashes) || !hashes.is_array()) {
                return false;
            }
            // Electrum's headers stop at the tip, so they stop at the first height the node refuses
            json headers_call = json::array();
            for (const auto &entry : hashes) {
                if (!entry.value("error", json()).is_null() ||
                    !entry.value("result", json()).is_string()) {
                    break;
                }
                headers_call.push_back(json{{"jsonrpc", "1.0"},
                                            {"id", headers_call.size()},
                                            {"method", "getblockheader"},
                                            {"params", json::array({entry["result"], false})}});
            }
            std::string hex;
            if (!headers_call.empty()) {
                json headers;
                if (!post(headers_call, headers) || !headers.is_array() ||
                    headers.size() != headers_call.size()) {
                    return false;
                }
                for (const auto &entry : headers) {
                    if (!entry.value("error", json()).is_null() ||
                        !entry.value("result", json()).is_string()) {
                        return false;
                    }
                    hex += entry["result"].get<std::string>();
                }
            }
            reply = json{
                {"result", {{"count", headers_call.size()}, {"hex", hex}, {"max", HEADERS_MAX}}}};
            return true;
        }
    }
    return false;
}

void NodeClient::respond(const Request &request, json reply)
{
    auto response = std::make_shared<ElectrumResponse>();
    response->m_time = getTime();
    response->m_request_id = static_cast<int>(request.m_id);
    response->m_coin_type = m_ci->coinType();
    response->m_client_id = m_client_id;
    response->m_request = request.m_message;
    response->m_jdata = std::move(reply);
    {
        BSX_SCOPED_LOCK lock(m_mtx_response);
        m_responses.push_back(response);
    }
    if (m_notify_main_loop) {
        m_notify_main_loop();
    }
}

void NodeClient::worker()
{
    const auto byScript = [](Calls call) {
        return call == Calls::HISTORY || call == Calls::UNSPENT || call == Calls::STATUS;
    };
    while (running()) {
        if (getTime() >= m_next_poll) {
            m_next_poll = getTime() + m_poll_seconds;
            try {
                if (m_ready || connectToNode()) {
                    pollTip();
                    if (m_ready) {
                        scanBlocks();
                        dropUnmined();
                        notifyStatuses();
                        publishScan();
                    }
                }
            } catch (const std::exception &e) {
                setError(std::string("The node's reply is malformed: ") + e.what());
                m_ready = false;
            }
        }
        Request request;
        const auto waited = std::find_if(m_waiting.begin(), m_waiting.end(),
                                         [&](const Request &r) { return scanned(r.m_data); });
        if (waited != m_waiting.end()) {
            request = std::move(*waited);
            m_waiting.erase(waited);
        } else {
            std::unique_lock<std::mutex> lock(m_mtx);
            const int wait = static_cast<int>(std::max<int64_t>(0, m_next_poll - getTime()) * 1000);
            coopWait(lock, m_cv, wait,
                     [this] { return !m_running || !m_requests.empty() || m_login_changed; });
            if (m_login_changed) {
                m_login_changed = false;
                m_next_poll = 0;
                continue;
            }
            if (!m_running || m_requests.empty()) {
                continue;
            }
            request = std::move(m_requests.front());
            m_requests.pop_front();
        }
        if (byScript(request.m_call) && !scanned(request.m_data)) {
            // Answered once its blocks are scanned, which starts now
            m_waiting.push_back(std::move(request));
            m_next_poll = std::min(m_next_poll, getTime());
            continue;
        }
        json reply;
        bool answered = false;
        try {
            answered = answer(request, reply);
        } catch (const std::exception &e) {
            setError(std::string("The node's reply is malformed: ") + e.what());
        }
        bool current;
        {
            std::lock_guard<std::mutex> lock(m_mtx);
            current = request.m_generation == m_generation;
            if (current) {
                auto it = m_pending.find({request.m_message.m_watched_id,
                                          static_cast<int>(request.m_message.m_message_type)});
                if (it != m_pending.end()) {
                    m_pending.erase(it);
                }
                if (!answered) {
                    // As on a dropped Electrum connection, nothing asked so far is answered
                    m_requests.clear();
                    m_pending.clear();
                    ++m_generation;
                }
            }
        }
        if (!answered) {
            m_waiting.clear();
            m_ready = false;
            m_next_poll = 0;
            continue;
        }
        m_last_answer = getTime();
        if (current) {
            respond(request, std::move(reply));
        }
    }
}

} // namespace bsx
