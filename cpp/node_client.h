/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "chain_client.h"
#include "network/transport.h"
#include "node_scan.h"
#include "support/allocators/secure.h"
#include "support/coop.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace bsx {

class BlockHeader;
class CoinInterface;

// A coin served by a node's JSON-RPC in place of Electrum servers, replying in Electrum's shapes
class NodeClient : public ChainClient {
  public:
    explicit NodeClient(std::shared_ptr<TimeKeeper> time_keeper);
    ~NodeClient() override;

    // url is http://host:port; the cookie file is reread at each connect, else the login is used
    int initialise(const std::string &url, CoinInterface *ci, int id,
                   const std::string &cookie_file);
    // Takes effect at the next connect, which it brings forward
    void setLogin(const std::string &user, const SecureString &password);
    void setProxy(const ProxyOptions &proxy) { m_proxy = proxy; }
    int start(int64_t now) override;
    void requestStop() override;
    int stop() override;
    int clearPending() override;
    // Why the node is not serving; empty while it is
    std::string lastError() const;

    bool live(int64_t now) override;
    int estimateFee(int conf_target,
                    ElectrumMessageTypes msg_type = ElectrumMessageTypes::ESTIMATE_FEE) override;
    int relayFee() override;
    int
    listUnspent(int64_t watched_id, const std::vector<unsigned char> &script_pk,
                ElectrumMessageTypes message_type = ElectrumMessageTypes::LIST_UNSPENT) override;
    int getHistory(int64_t watched_id, const std::vector<unsigned char> &script_pk,
                   ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_HISTORY) override;
    int subscribeScripthash(
        int64_t watched_id, const std::vector<unsigned char> &script_pk,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::SUBSCRIBE_SCRIPTHASH) override;
    int forgetScripthash(const std::vector<unsigned char> &script_pk) override;
    int unsubscribeScripthash(const std::vector<unsigned char> &script_pk) override;
    void watchSince(const std::vector<unsigned char> &script_pk, int64_t since) override;
    // Before start: what the scan found up to its last block
    void restoreScan(const NodeScan &scan);
    // The scan as it stands, once each time it changes; null when it hasn't
    std::shared_ptr<const NodeScan> takeScan();
    int getTransaction(
        int64_t watched_id, const std::vector<unsigned char> &txid,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_TRANSACTION) override;
    int getBlockHeader(
        int64_t watched_id, int block_height,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_BLOCK_HEADER) override;
    int getBlockHeaders(
        int64_t watched_id, int start_height, int count,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_BLOCK_HEADERS) override;
    int getStakeProofs(
        int64_t watched_id, int start_height, int count, int cp_height,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_STAKE_PROOFS) override;
    int getMerklePath(
        int64_t watched_id, const std::vector<unsigned char> &txid, int block_height,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_MERKLE_PATH) override;
    int submitTransaction(int64_t action_id, const std::vector<unsigned char> &tx_data) override;
    bool waitingForResponse(int64_t watched_id, ElectrumMessageTypes message_type) const override;

    int64_t m_poll_seconds{5};
    // Blocks scanned for watched scripts in one pass, so other requests keep being answered
    int m_scan_blocks_per_pass{200};

  private:
    enum class Calls {
        FEE,
        RELAY_FEE,
        TRANSACTION,
        BROADCAST,
        HEADER,
        HEADERS,
        HISTORY,
        UNSPENT,
        STATUS
    };
    struct Request {
        size_t m_id{0};
        uint64_t m_generation{0};
        Calls m_call{Calls::FEE};
        ElectrumMessage m_message;
        int m_number{0};
        int m_count{0};
        std::vector<unsigned char> m_data;
    };

    int queue(Request request);
    // Starts watching the script, answered once its blocks are scanned
    int queueScript(Calls call, int64_t watched_id, const std::vector<unsigned char> &script_pk,
                    ElectrumMessageTypes message_type);
    void worker();
    void respond(const Request &request, nlohmann::json reply);
    // The blocks since each watch began, as basicswap's checkForSpends walks them
    void scanBlocks();
    void indexTx(const std::vector<unsigned char> &tx_data, int height);
    void rewind(int height);
    void dropUnmined();
    int heightAtTime(int64_t time, int tip);
    bool scanned(const std::vector<unsigned char> &script_pk) const;
    nlohmann::json historyOf(const std::vector<unsigned char> &script_pk) const;
    nlohmann::json unspentOf(const std::vector<unsigned char> &script_pk) const;
    nlohmann::json statusOf(const std::vector<unsigned char> &script_pk) const;
    void notifyStatuses();
    void publishScan();
    // The height of the block the scan found the tx in, or -1
    int foundHeight(const std::string &txid) const;
    bool connectToNode();
    void pollTip();
    std::shared_ptr<BlockHeader> headerFor(const std::string &hash);
    // When the coin has no anchor: the block at height, which the coin interface checks
    bool anchorAt(int height);
    // False when the node did not answer; otherwise {"result"} or {"error"} as Electrum replies
    bool answer(const Request &request, nlohmann::json &reply);
    // One HTTP exchange; body is a call or a batch of them
    bool post(const nlohmann::json &body, nlohmann::json &reply);
    bool call(const std::string &method, const nlohmann::json &params, nlohmann::json &result,
              nlohmann::json &error);
    void setError(const std::string &error);
    bool running() const;

    CoinInterface *m_ci{nullptr};
    std::string m_protocol;
    uint16_t m_port{0};
    std::string m_cookie_file;
    std::string m_user;
    SecureString m_password;
    ProxyOptions m_proxy;
    std::string m_authorization;
    std::unique_ptr<Transport> m_transport;
    CoopThread m_worker;
    mutable std::mutex m_mtx;
    std::condition_variable m_cv;
    bool m_running{false};
    bool m_login_changed{false};
    std::deque<Request> m_requests;
    // (watched_id, message type) of each request queued or being answered
    std::multiset<std::pair<int64_t, int>> m_pending;
    std::string m_last_error;
    std::atomic<bool> m_ready{false};
    std::atomic<int64_t> m_last_answer{0};
    std::string m_tip_hash;
    int m_tip_height{-1};
    int64_t m_next_poll{0};
    size_t m_next_id{1};
    // Bumped when queued requests are dropped, so a reply to one already taken is dropped too
    uint64_t m_generation{0};

    struct ScriptWatch {
        // 0: from the tip when first scanned
        int64_t m_since{0};
        // Where its scan began, once known, and whether it has reached m_scanned_height
        int m_from{-1};
        bool m_done{false};
    };
    struct Subscription {
        int64_t m_watched_id{0};
        ElectrumMessageTypes m_message_type{ElectrumMessageTypes::SUBSCRIBE_SCRIPTHASH};
        std::string m_status;
        bool m_told{false};
    };
    std::map<std::vector<unsigned char>, ScriptWatch> m_watches;
    std::map<std::vector<unsigned char>, Subscription> m_subscriptions;

    // The worker's alone: what the scanned blocks and the module's own broadcasts hold
    struct Funded {
        std::vector<unsigned char> m_script;
        int64_t m_value{0};
        // 0 while unmined
        int m_height{0};
        std::string m_spent_by;
        int m_spent_height{-1};
    };
    std::map<std::pair<std::string, int>, Funded> m_outputs;
    std::map<std::vector<unsigned char>, std::map<std::string, int>> m_history;
    int m_scanned_height{-1};
    std::map<int, std::string> m_block_hashes;
    // Sent by the module and not yet seen in a block
    std::set<std::string> m_unmined;
    std::deque<Request> m_waiting;
    bool m_scan_changed{false};
    std::shared_ptr<const NodeScan> m_published_scan;
};

} // namespace bsx
