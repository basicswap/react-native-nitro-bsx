/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "wallet/xmr/daemon.h"

#include "network/http_client.h"
#include "network/url.h"
#include "util/json.h"
#include "util/log.h"
#include "util/str.h"
#include "wallet/xmr/epee.h"

namespace bsx {
namespace xmr {

namespace {

// epee writes a blob field's bytes raw, escaping only \b \f \n \r \t \v " \ / (parserse_base_utils.cpp)
bool liftEpeeBlob(std::string &body, const std::string &field)
{
    size_t pos = body.find("\"" + field + "\"");
    if (pos == std::string::npos) {
        return true;
    }
    pos += field.size() + 2;
    auto skipSpace = [&] {
        while (pos < body.size() &&
               (body[pos] == ' ' || body[pos] == '\t' || body[pos] == '\r' || body[pos] == '\n')) {
            ++pos;
        }
    };
    skipSpace();
    if (pos >= body.size() || body[pos] != ':') {
        return false;
    }
    ++pos;
    skipSpace();
    if (pos >= body.size() || body[pos] != '"') {
        return false;
    }
    const size_t start = pos++;
    std::vector<unsigned char> raw;
    for (; pos < body.size() && body[pos] != '"'; ++pos) {
        if (body[pos] != '\\') {
            raw.push_back((unsigned char)body[pos]);
            continue;
        }
        if (++pos >= body.size()) {
            return false;
        }
        switch (body[pos]) {
            case 'b':
                raw.push_back('\b');
                break;
            case 'f':
                raw.push_back('\f');
                break;
            case 'n':
                raw.push_back('\n');
                break;
            case 'r':
                raw.push_back('\r');
                break;
            case 't':
                raw.push_back('\t');
                break;
            case 'v':
                raw.push_back('\v');
                break;
            case '"':
            case '\\':
            case '/':
                raw.push_back((unsigned char)body[pos]);
                break;
            default:
                return false;
        }
    }
    if (pos >= body.size()) {
        return false;
    }
    body.replace(start, pos + 1 - start, "\"" + hex_str(raw) + "\"");
    return true;
}

} // namespace

DaemonClient::~DaemonClient() { stop(); }

int DaemonClient::initialise(const std::string &url, int id)
{
    const std::string shown = urlWithoutLogin(url);
    if (shown != url) {
        LOGE("DaemonClient::initialise %s: a daemon URL takes no login; give its username and"
             " password",
             shown.c_str());
        return 1;
    }
    Url parsed;
    std::string str_error;
    if (0 != parseUrl(url, parsed, str_error)) {
        LOGE("DaemonClient::initialise %s: %s", shown.c_str(), str_error.c_str());
        return 1;
    }
    if (parsed.protocol == "http") {
        m_protocol = "tcp";
    } else if (parsed.protocol == "https") {
        m_protocol = "ssl";
    } else {
        LOGE("DaemonClient::initialise %s: protocol not supported", shown.c_str());
        return 1;
    }
    m_host = parsed.host;
    m_port = parsed.port;
    m_client_id = id;
    return 0;
}

int DaemonClient::start()
{
    std::lock_guard<std::mutex> lock(m_mtx_requests);
    if (m_running || m_protocol.empty()) {
        return 1;
    }
    m_running = true;
    m_worker = bsx::CoopThread(&DaemonClient::worker, this);
    return 0;
}

void DaemonClient::stop()
{
    {
        std::lock_guard<std::mutex> lock(m_mtx_requests);
        if (!m_running) {
            return;
        }
        m_running = false;
    }
    m_cv_requests.notify_all();
    if (m_worker.joinable()) {
        m_worker.join();
    }
}

size_t DaemonClient::queue(Request request)
{
    {
        std::lock_guard<std::mutex> lock(m_mtx_requests);
        if (!m_running) {
            return 0;
        }
        request.m_id = m_next_request_id++;
        m_requests.push_back(request);
    }
    m_cv_requests.notify_one();
    return request.m_id;
}

size_t DaemonClient::queueJsonRpc(DaemonRequests request, int64_t watched_id,
                                  const std::string &method, const nlohmann::json &params)
{
    const nlohmann::json body = {
        {"jsonrpc", "2.0"}, {"id", "0"}, {"method", method}, {"params", params}};
    return queue({0, request, watched_id, "/json_rpc", body.dump(), true});
}

size_t DaemonClient::queuePath(DaemonRequests request, int64_t watched_id, const std::string &path,
                               const nlohmann::json &params)
{
    return queue({0, request, watched_id, path, params.dump(), false});
}

size_t DaemonClient::getInfo(int64_t watched_id)
{
    return queueJsonRpc(DaemonRequests::GET_INFO, watched_id, "get_info", nlohmann::json::object());
}

size_t DaemonClient::getBlockHeadersRange(int64_t watched_id, uint64_t start_height,
                                          uint64_t end_height)
{
    if (end_height < start_height || end_height - start_height >= MAX_BLOCK_HEADERS) {
        return 0;
    }
    return queueJsonRpc(DaemonRequests::GET_BLOCK_HEADERS_RANGE, watched_id,
                        "get_block_headers_range",
                        {{"start_height", start_height}, {"end_height", end_height}});
}

size_t DaemonClient::getBlock(int64_t watched_id, uint64_t height)
{
    return queueJsonRpc(DaemonRequests::GET_BLOCK, watched_id, "get_block", {{"height", height}});
}

size_t DaemonClient::getTransactions(int64_t watched_id,
                                     const std::vector<std::vector<unsigned char>> &txids,
                                     bool prune)
{
    if (txids.empty() || txids.size() > MAX_TRANSACTIONS) {
        return 0;
    }
    nlohmann::json hashes = nlohmann::json::array();
    for (const auto &txid : txids) {
        if (txid.size() != 32) {
            return 0;
        }
        hashes.push_back(hex_str(txid));
    }
    return queuePath(DaemonRequests::GET_TRANSACTIONS, watched_id, "/get_transactions",
                     {{"txs_hashes", hashes}, {"decode_as_json", false}, {"prune", prune}});
}

size_t DaemonClient::getTransactionPoolHashes(int64_t watched_id)
{
    return queuePath(DaemonRequests::GET_TRANSACTION_POOL_HASHES, watched_id,
                     "/get_transaction_pool_hashes", nlohmann::json::object());
}

size_t DaemonClient::getBlocksBin(int64_t watched_id, uint64_t start_height, uint64_t max_blocks,
                                  bool prune)
{
    if (start_height == 0 || max_blocks == 0) {
        return 0;
    }
    const nlohmann::json params = {{"start_height", start_height},
                                   {"prune", prune},
                                   {"max_block_count", std::min(max_blocks, MAX_BLOCKS)}};
    std::vector<unsigned char> body;
    std::string str_error;
    if (0 != epee::toBinary(body, params, str_error)) {
        return 0;
    }
    return queue({0, DaemonRequests::GET_BLOCKS_BIN, watched_id, "/getblocks.bin",
                  std::string(body.begin(), body.end()), false, true});
}

size_t DaemonClient::getFeeEstimate(int64_t watched_id, uint64_t grace_blocks)
{
    return queueJsonRpc(DaemonRequests::GET_FEE_ESTIMATE, watched_id, "get_fee_estimate",
                        {{"grace_blocks", grace_blocks}});
}

size_t DaemonClient::getOutputDistribution(int64_t watched_id, uint64_t from_height,
                                           uint64_t to_height)
{
    if (to_height < from_height) {
        return 0;
    }
    return queueJsonRpc(DaemonRequests::GET_OUTPUT_DISTRIBUTION, watched_id,
                        "get_output_distribution",
                        {{"amounts", nlohmann::json::array({0})},
                         {"from_height", from_height},
                         {"to_height", to_height},
                         {"cumulative", false},
                         {"binary", true},
                         {"compress", true}});
}

size_t DaemonClient::getOuts(int64_t watched_id, const std::vector<uint64_t> &global_indices)
{
    if (global_indices.empty() || global_indices.size() > MAX_OUTS) {
        return 0;
    }
    nlohmann::json outputs = nlohmann::json::array();
    for (const uint64_t index : global_indices) {
        outputs.push_back({{"amount", 0}, {"index", index}});
    }
    return queuePath(DaemonRequests::GET_OUTS, watched_id, "/get_outs",
                     {{"outputs", outputs}, {"get_txid", true}});
}

size_t DaemonClient::isKeyImageSpent(int64_t watched_id,
                                     const std::vector<std::vector<unsigned char>> &key_images)
{
    if (key_images.empty() || key_images.size() > MAX_KEY_IMAGES) {
        return 0;
    }
    nlohmann::json images = nlohmann::json::array();
    for (const auto &key_image : key_images) {
        if (key_image.size() != 32) {
            return 0;
        }
        images.push_back(hex_str(key_image));
    }
    return queuePath(DaemonRequests::IS_KEY_IMAGE_SPENT, watched_id, "/is_key_image_spent",
                     {{"key_images", images}});
}

size_t DaemonClient::sendRawTransaction(int64_t watched_id,
                                        const std::vector<unsigned char> &tx_data)
{
    if (tx_data.empty()) {
        return 0;
    }
    return queuePath(DaemonRequests::SEND_RAW_TRANSACTION, watched_id, "/send_raw_transaction",
                     {{"tx_as_hex", hex_str(tx_data)}, {"do_not_relay", false}});
}

size_t DaemonClient::getTxpoolBacklog(int64_t watched_id)
{
    return queueJsonRpc(DaemonRequests::GET_TXPOOL_BACKLOG, watched_id, "get_txpool_backlog",
                        nlohmann::json::object());
}

std::deque<DaemonResponse> DaemonClient::takeResponses()
{
    std::deque<DaemonResponse> out;
    BSX_SCOPED_LOCK lock(m_mtx_responses);
    out.swap(m_responses);
    return out;
}

void DaemonClient::worker()
{
    for (;;) {
        Request request;
        {
            std::unique_lock<std::mutex> lock(m_mtx_requests);
            bsx::coopWait(lock, m_cv_requests, -1,
                          [this] { return !m_running || !m_requests.empty(); });
            if (!m_running) {
                break;
            }
            request = m_requests.front();
            m_requests.pop_front();
        }
        DaemonResponse response;
        try {
            response = call(request);
        } catch (const std::bad_alloc &) {
            LOGE("DaemonClient %d: out of memory reading a reply", m_client_id);
            // What is left of the reply would be read as the next one
            if (m_transport) {
                m_transport->close();
                m_transport.reset();
            }
            response = DaemonResponse();
            response.m_request_id = request.m_id;
            response.m_request = request.m_request;
            response.m_watched_id = request.m_watched_id;
            response.m_client_id = m_client_id;
            response.m_error = "out of memory";
            response.m_out_of_memory = true;
        }
        {
            BSX_SCOPED_LOCK lock(m_mtx_responses);
            m_responses.push_back(std::move(response));
        }
        if (m_notify) {
            m_notify();
        }
    }
    if (m_transport) {
        m_transport->close();
        m_transport.reset();
    }
}

int DaemonClient::post(HttpResponse &http, const Request &request, std::string &str_error)
{
    if (!m_transport || !m_transport->isActive()) {
        m_transport = makeTransport(m_protocol, m_cert_verifier, m_tls_options, m_proxy);
        if (!m_transport || !m_transport->setAddress(m_host.c_str(), m_port) ||
            !m_transport->connect()) {
            m_transport.reset();
            str_error = "connect failed";
            return 1;
        }
    }
    std::string authorization;
    if (0 != m_digest.authorization(authorization, "POST", request.m_path)) {
        str_error = "login not computed";
        return 1;
    }
    const std::string host = m_host + ":" + std::to_string(m_port);
    const auto stopping = [this] {
        std::lock_guard<std::mutex> lock(m_mtx_requests);
        return !m_running;
    };
    const int rv = httpRequest(http, *m_transport, "POST", host, request.m_path, request.m_body,
                               m_request_timeout_millis, m_max_response_bytes, str_error, stopping,
                               authorization);
    if (rv != 0 || !http.keep_alive) {
        m_transport->close();
        m_transport.reset();
        // The next connection has its own nonce
        m_digest.forget();
    }
    return rv;
}

DaemonResponse DaemonClient::call(const Request &request)
{
    DaemonResponse response;
    response.m_request_id = request.m_id;
    response.m_request = request.m_request;
    response.m_watched_id = request.m_watched_id;
    response.m_client_id = m_client_id;

    HttpResponse http;
    std::string str_error;
    if (0 != post(http, request, str_error)) {
        response.m_error = str_error;
        return response;
    }
    if (http.status == 401 && m_digest.hasLogin() &&
        0 == m_digest.challenge(http.headers["www-authenticate"]) &&
        0 != post(http, request, str_error)) {
        response.m_error = str_error;
        return response;
    }
    if (http.status == 401) {
        response.m_error = m_digest.hasLogin() ? "login refused" : "login needed";
        return response;
    }
    if (http.status != 200) {
        response.m_error = "http status " + std::to_string(http.status);
        return response;
    }

    if (request.m_request == DaemonRequests::GET_TXPOOL_BACKLOG &&
        !liftEpeeBlob(http.body, "backlog")) {
        response.m_error = "malformed backlog";
        return response;
    }
    if (request.m_request == DaemonRequests::GET_OUTPUT_DISTRIBUTION &&
        !liftEpeeBlob(http.body, "compressed_data")) {
        response.m_error = "malformed distribution";
        return response;
    }
    if (request.m_binary) {
        std::string str_error;
        const std::span<const unsigned char> bytes(
            reinterpret_cast<const unsigned char *>(http.body.data()), http.body.size());
        if (0 != epee::fromBinary(response.m_result, bytes, str_error)) {
            response.m_error = "malformed reply: " + str_error;
            return response;
        }
        const auto status = response.m_result.find("status");
        if (status != response.m_result.end() && status->is_binary()) {
            const auto &text = status->get_binary();
            *status = std::string(text.begin(), text.end());
        }
        checkStatus(response);
        return response;
    }
    nlohmann::json j;
    const int rv_parse = parse_json(j, http.body, str_error);
    if (rv_parse != 0 || !j.is_object()) {
        response.m_error = rv_parse == 2 ? "json " + str_error : "malformed json";
        return response;
    }
    if (request.m_json_rpc) {
        if (j.contains("error")) {
            const auto &error = j["error"];
            response.m_error =
                error.is_object() && error.contains("message") && error["message"].is_string()
                    ? error["message"].get<std::string>()
                    : "rpc error";
            if (error.is_object() && error.contains("code") && error["code"].is_number_integer()) {
                response.m_rpc_error_code = error["code"].get<int>();
            }
            return response;
        }
        if (!j.contains("result") || !j["result"].is_object()) {
            response.m_error = "no result";
            return response;
        }
        response.m_result = std::move(j["result"]);
    } else {
        response.m_result = std::move(j);
    }
    checkStatus(response);
    return response;
}

void DaemonClient::checkStatus(DaemonResponse &response)
{
    const auto status = response.m_result.find("status");
    if (status == response.m_result.end() || !status->is_string()) {
        response.m_error = "no status";
    } else if (*status != "OK") {
        response.m_error = "status " + status->get<std::string>();
    }
}

bool hexField(std::vector<unsigned char> &out, const nlohmann::json &j, const char *name,
              size_t size)
{
    const auto it = j.find(name);
    return it != j.end() && it->is_string() && 0 == decode_hex(out, it->get<std::string>()) &&
           (size == 0 || out.size() == size);
}

int parseFeeEstimate(FeeEstimate &estimate, const nlohmann::json &result)
{
    estimate = FeeEstimate();
    const auto fees = result.find("fees");
    const auto mask = result.find("quantization_mask");
    uint64_t quantization_mask = 0;
    // A daemon sends JSON integers. nlohmann stores those that fit in int64
    // as signed, so a check for unsigned only would refuse a real estimate.
    auto asU64 = [](const nlohmann::json &n, uint64_t &out) {
        if (n.is_number_unsigned()) {
            out = n.get<uint64_t>();
            return true;
        }
        if (n.is_number_integer()) {
            const int64_t v = n.get<int64_t>();
            if (v < 0) {
                return false;
            }
            out = (uint64_t)v;
            return true;
        }
        return false;
    };
    if (fees == result.end() || !fees->is_array() || fees->empty() || mask == result.end() ||
        !asU64(*mask, quantization_mask) || quantization_mask == 0) {
        return 1;
    }
    for (const auto &fee : *fees) {
        uint64_t value = 0;
        if (!asU64(fee, value)) {
            return 1;
        }
        // A tier's index is its priority, so every tier above one past the cap goes too.
        if (value > MAX_FEE_PER_BYTE) {
            break;
        }
        estimate.fees.push_back(value);
    }
    estimate.quantization_mask = quantization_mask;
    if (!feeEstimateSane(estimate)) {
        estimate = FeeEstimate();
        return 1;
    }
    return 0;
}

bool readVarint(uint64_t &v, const std::vector<unsigned char> &in, size_t &o)
{
    v = 0;
    for (int shift = 0; shift < 64 && o < in.size(); shift += 7) {
        const unsigned char b = in[o++];
        v |= (uint64_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) {
            return true;
        }
    }
    return false;
}

int parseDistribution(std::vector<uint64_t> &rct_offsets, const nlohmann::json &result,
                      uint64_t *start_height, size_t max_entries)
{
    rct_offsets.clear();
    const auto distributions = result.find("distributions");
    if (distributions == result.end() || !distributions->is_array() || distributions->size() != 1) {
        return 1;
    }
    const nlohmann::json &d = (*distributions)[0];
    const auto amount = d.find("amount");
    const auto base = d.find("base");
    const auto values = d.find("compressed_data");
    const auto start = d.find("start_height");
    if (amount == d.end() || !amount->is_number_unsigned() || amount->get<uint64_t>() != 0 ||
        base == d.end() || !base->is_number_unsigned() || values == d.end() ||
        !values->is_string() || start == d.end() || !start->is_number_unsigned()) {
        return 1;
    }
    std::vector<unsigned char> counts;
    if (0 != decode_hex(counts, values->get_ref<const std::string &>())) {
        return 1;
    }
    if (start_height) {
        *start_height = start->get<uint64_t>();
    }
    const size_t entries =
        std::count_if(counts.begin(), counts.end(), [](unsigned char b) { return !(b & 0x80); });
    rct_offsets.reserve(std::min(entries, max_entries));
    uint64_t total = base->get<uint64_t>();
    for (size_t o = 0; o < counts.size();) {
        uint64_t count = 0;
        if (rct_offsets.size() >= max_entries || !readVarint(count, counts, o) ||
            count > UINT64_MAX - total) {
            rct_offsets.clear();
            return 1;
        }
        total += count;
        rct_offsets.push_back(total);
    }
    return 0;
}

int parseOuts(std::vector<OutsEntry> &outs, const nlohmann::json &result)
{
    outs.clear();
    const auto entries = result.find("outs");
    if (entries == result.end() || !entries->is_array()) {
        return 1;
    }
    for (const auto &entry : *entries) {
        OutsEntry out;
        std::vector<unsigned char> key, mask;
        const auto unlocked = entry.find("unlocked");
        if (!entry.is_object() || !entry.contains("key") || !entry["key"].is_string() ||
            !entry.contains("mask") || !entry["mask"].is_string() || unlocked == entry.end() ||
            !unlocked->is_boolean() || 0 != decode_hex(key, entry["key"].get<std::string>()) ||
            0 != decode_hex(mask, entry["mask"].get<std::string>()) || key.size() != 32 ||
            mask.size() != 32) {
            return 1;
        }
        std::copy(key.begin(), key.end(), out.key.begin());
        std::copy(mask.begin(), mask.end(), out.mask.begin());
        out.unlocked = unlocked->get<bool>();
        outs.push_back(out);
    }
    return 0;
}

int parseTxpoolBacklog(std::vector<BacklogEntry> &backlog, const nlohmann::json &result)
{
    backlog.clear();
    if (!result.is_object()) {
        return 1;
    }
    const auto blob = result.find("backlog");
    if (blob == result.end()) {
        return 0;
    }
    std::vector<unsigned char> bytes;
    if (!blob->is_string() || 0 != decode_hex(bytes, blob->get<std::string>())) {
        return 1;
    }
    return parseBacklog(backlog, bytes);
}

} // namespace xmr
} // namespace bsx
