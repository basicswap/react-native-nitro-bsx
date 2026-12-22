/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "network/http_client.h"
#include "network/http_digest.h"
#include "network/transport.h"
#include "support/coop.h"
#include "util/mutex.h"
#include "wallet/xmr/decoys.h"
#include "wallet/xmr/fee.h"

#include <contrib/nlohmann/json.hpp>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace bsx {
namespace xmr {

enum class DaemonRequests {
    GET_INFO,
    GET_BLOCK_HEADERS_RANGE,
    GET_BLOCK,
    GET_TRANSACTIONS,
    GET_FEE_ESTIMATE,
    GET_OUTPUT_DISTRIBUTION,
    GET_OUTS,
    IS_KEY_IMAGE_SPENT,
    SEND_RAW_TRANSACTION,
    GET_TXPOOL_BACKLOG,
    GET_TRANSACTION_POOL_HASHES,
    GET_BLOCKS_BIN,
};

// CORE_RPC_ERROR_CODE_TOO_BIG_HEIGHT, from core_rpc_server_error_codes.h
constexpr int RPC_ERROR_TOO_BIG_HEIGHT = -2;

struct DaemonResponse {
    size_t m_request_id{0};
    DaemonRequests m_request{DaemonRequests::GET_INFO};
    int64_t m_watched_id{0};
    int m_client_id{-1};
    // Empty when the call succeeded; a failed status still leaves its result.
    std::string m_error;
    int m_rpc_error_code{0};
    nlohmann::json m_result;
    bool m_out_of_memory{false}; // This device's failure, not the daemon's
};

class DaemonClient {
  public:
    // A restricted node's caps, from core_rpc_server.cpp
    static constexpr uint64_t MAX_BLOCK_HEADERS = 1000;
    static constexpr size_t MAX_TRANSACTIONS = 100;
    static constexpr size_t MAX_KEY_IMAGES = 5000;
    static constexpr size_t MAX_OUTS = 5000;
    static constexpr uint64_t MAX_BLOCKS = 1000;

    ~DaemonClient();
    int initialise(const std::string &url, int id);
    // For a monerod started with --rpc-login. Before start
    int setLogin(const std::string &username, const SecureString &password)
    {
        return m_digest.setLogin(username, password);
    }
    void setCertVerifier(CertVerifier verifier) { m_cert_verifier = std::move(verifier); }
    void setTlsOptions(const TlsOptions &options) { m_tls_options = options; }
    TlsOptions tlsOptions() const { return m_tls_options; }
    const std::string &host() const { return m_host; }
    uint16_t port() const { return m_port; }
    const std::string &protocol() const { return m_protocol; }
    void setProxy(const ProxyOptions &proxy) { m_proxy = proxy; }
    void setNotify(std::function<void()> notify) { m_notify = std::move(notify); }
    int start();
    void stop();
    int id() const { return m_client_id; }

    // Each returns the request's id, or 0 when it wasn't queued.
    size_t getInfo(int64_t watched_id);
    size_t getBlockHeadersRange(int64_t watched_id, uint64_t start_height, uint64_t end_height);
    size_t getBlock(int64_t watched_id, uint64_t height);
    size_t getTransactions(int64_t watched_id, const std::vector<std::vector<unsigned char>> &txids,
                           bool prune);
    size_t getFeeEstimate(int64_t watched_id, uint64_t grace_blocks);
    size_t getOutputDistribution(int64_t watched_id, uint64_t from_height, uint64_t to_height);
    size_t getOuts(int64_t watched_id, const std::vector<uint64_t> &global_indices);
    size_t isKeyImageSpent(int64_t watched_id,
                           const std::vector<std::vector<unsigned char>> &key_images);
    size_t sendRawTransaction(int64_t watched_id, const std::vector<unsigned char> &tx_data);
    // The result's backlog is the hex of monerod's {weight, fee, time_in_pool} entries.
    size_t getTxpoolBacklog(int64_t watched_id);
    size_t getTransactionPoolHashes(int64_t watched_id);
    // From start_height (0 makes monerod read block ids); a pruned tx's prunable_hash is all zeros
    size_t getBlocksBin(int64_t watched_id, uint64_t start_height, uint64_t max_blocks, bool prune);

    std::deque<DaemonResponse> takeResponses();

    int m_request_timeout_millis{60000};
    size_t m_max_response_bytes{64 * 1024 * 1024};

  private:
    struct Request {
        size_t m_id;
        DaemonRequests m_request;
        int64_t m_watched_id;
        std::string m_path;
        std::string m_body;
        bool m_json_rpc;
        bool m_binary{false};
    };
    size_t queueJsonRpc(DaemonRequests request, int64_t watched_id, const std::string &method,
                        const nlohmann::json &params);
    size_t queuePath(DaemonRequests request, int64_t watched_id, const std::string &path,
                     const nlohmann::json &params);
    size_t queue(Request request);
    void worker();
    DaemonResponse call(const Request &request);
    // 0 with a reply of any status, the transport closed when it can't take another request
    int post(HttpResponse &http, const Request &request, std::string &str_error);
    static void checkStatus(DaemonResponse &response);

    std::string m_protocol;
    std::string m_host;
    uint16_t m_port{0};
    int m_client_id{-1};
    CertVerifier m_cert_verifier;
    TlsOptions m_tls_options;
    ProxyOptions m_proxy;
    std::function<void()> m_notify;
    std::atomic<size_t> m_next_request_id{1};

    std::mutex m_mtx_requests;
    std::condition_variable m_cv_requests;
    std::deque<Request> m_requests;
    bool m_running{false};
    bsx::CoopThread m_worker;

    // Only the worker touches the transport, and the login once it runs.
    std::unique_ptr<Transport> m_transport;
    HttpDigest m_digest;

    mutable BSX_MUTEX m_mtx_responses;
    std::deque<DaemonResponse> m_responses GUARDED_BY(m_mtx_responses);
};

bool hexField(std::vector<unsigned char> &out, const nlohmann::json &j, const char *name,
              size_t size = 0);
int parseFeeEstimate(FeeEstimate &estimate, const nlohmann::json &result);
bool readVarint(uint64_t &v, const std::vector<unsigned char> &in, size_t &o);
// Cumulative RingCT output counts per block, from getOutputDistribution.
int parseDistribution(std::vector<uint64_t> &rct_offsets, const nlohmann::json &result,
                      uint64_t *start_height = nullptr, size_t max_entries = SIZE_MAX);
int parseOuts(std::vector<OutsEntry> &outs, const nlohmann::json &result);
int parseTxpoolBacklog(std::vector<BacklogEntry> &backlog, const nlohmann::json &result);

} // namespace xmr
} // namespace bsx
