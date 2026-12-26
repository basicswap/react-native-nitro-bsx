/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "util/mutex.h"
#include "util/time.h"
#include <contrib/nlohmann/json.hpp>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace bsx {
enum class ElectrumMessageTypes {
    BROADCAST_TRANSACTION,
    ESTIMATE_FEE,
    GET_BLOCK_HEADER,
    GET_BLOCK_HEADERS,
    GET_HISTORY,
    GET_MERKLE_PATH,
    GET_STAKE_PROOFS,
    GET_TRANSACTION,
    LIST_UNSPENT,
    PING,
    RELAY_FEE,
    SUBSCRIBE_HEADERS,
    SUBSCRIBE_SCRIPTHASH,
    VERSION,
    CHECK_ANCHOR,
    CHECK_COMMITMENT,
    DEPOSIT_TX,
    DEPOSIT_PROOF,
    DEPOSIT_HISTORY,
    DEPOSIT_SCAN_TX,
    DEPOSIT_SCAN_UNSPENT,
    RECOVERY_INPUT_TX,
    RECOVERY_HEADER,
    RECOVERY_HEADERS,
    RECOVERY_LOCK_B_HISTORY,
    ESTIMATE_LOW_FEE,
    WALLET_STATUS,
    WALLET_HISTORY,
    WALLET_TX,
    WALLET_PROOF,
    UNSUBSCRIBE_SCRIPTHASH,
};

class ElectrumMessage {
  public:
    int64_t m_time;
    ElectrumMessageTypes m_message_type;
    int64_t m_watched_id;
    // blockchain.block.header replies carry no height, so the requested height
    // is stored here for the response handler.
    int m_height{-1};
    // For broadcasts: an error reply carries no txid, and an already-known
    // rejection still has to be settled against the tx that was sent.
    std::vector<unsigned char> m_txid;
};

class ElectrumResponse {
  public:
    int64_t m_time;
    int m_request_id;
    int m_coin_type;
    int m_client_id;
    ElectrumMessage m_request;
    nlohmann::json m_jdata;
};

// What the module asks of a chain source. Replies reach m_responses in Electrum's shapes, matched
// by message type and watched_id, whichever kind of source answers.
class ChainClient : public TimeBase {
  public:
    explicit ChainClient(std::shared_ptr<TimeKeeper> time_keeper) : TimeBase(time_keeper) {}
    virtual ~ChainClient() = default;

    virtual int start(int64_t now) = 0;
    // Asks the client to finish without waiting for it; stop() waits
    virtual void requestStop() = 0;
    virtual int stop() = 0;
    virtual void update(int64_t now) {}
    // Whether the module sends requests through it now
    virtual bool active() const { return true; }
    // Whether a tx handed over now could leave the device; a client that queues sends can't tell
    virtual bool connected() { return true; }
    // Drops queued requests and replies without dropping the connection
    virtual int clearPending() = 0;
    virtual bool live(int64_t now) = 0;
    virtual int estimateFee(int conf_target,
                            ElectrumMessageTypes msg_type = ElectrumMessageTypes::ESTIMATE_FEE) = 0;
    virtual int relayFee() = 0;
    virtual int
    listUnspent(int64_t watched_id, const std::vector<unsigned char> &script_pk,
                ElectrumMessageTypes message_type = ElectrumMessageTypes::LIST_UNSPENT) = 0;
    // Reply entries are {tx_hash, height}, spent outputs included.  The only
    // way to learn the height of a known txid when the server won't serve
    // verbose txs, since get_merkle requires the height it is meant to reveal.
    virtual int
    getHistory(int64_t watched_id, const std::vector<unsigned char> &script_pk,
               ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_HISTORY) = 0;
    // The reply and each later status change reach watched_id as {"result": status}; sent on every connect
    virtual int subscribeScripthash(
        int64_t watched_id, const std::vector<unsigned char> &script_pk,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::SUBSCRIBE_SCRIPTHASH) = 0;
    // Stops sending it on connect and ignores its status; the server keeps it until disconnect
    virtual int forgetScripthash(const std::vector<unsigned char> &script_pk) = 0;
    // Forgets it and asks the server to drop it too
    virtual int unsubscribeScripthash(const std::vector<unsigned char> &script_pk) = 0;
    // Nothing paid the script before since (unix time). Electrum servers index every script; a
    // node scans its blocks for it from then, as a wallet rescans from a key's birth
    virtual void watchSince(const std::vector<unsigned char> &script_pk, int64_t since) {}
    virtual int
    getTransaction(int64_t watched_id, const std::vector<unsigned char> &txid,
                   ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_TRANSACTION) = 0;
    virtual int
    getBlockHeader(int64_t watched_id, int block_height,
                   ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_BLOCK_HEADER) = 0;
    virtual int getBlockHeaders(
        int64_t watched_id, int start_height, int count,
        ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_BLOCK_HEADERS) = 0;
    virtual int
    getStakeProofs(int64_t watched_id, int start_height, int count, int cp_height,
                   ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_STAKE_PROOFS) = 0;
    virtual int
    getMerklePath(int64_t watched_id, const std::vector<unsigned char> &txid, int block_height,
                  ElectrumMessageTypes message_type = ElectrumMessageTypes::GET_MERKLE_PATH) = 0;
    virtual int submitTransaction(int64_t action_id, const std::vector<unsigned char> &tx_data) = 0;
    virtual bool waitingForResponse(int64_t watched_id,
                                    ElectrumMessageTypes message_type) const = 0;

    std::string m_url;
    std::string m_host;
    int m_client_id{-1};
    int64_t m_request_timeout{120};
    bool m_have_verbose_tx{true};
    mutable BSX_MUTEX m_mtx_response;
    std::deque<std::shared_ptr<ElectrumResponse>> m_responses GUARDED_BY(m_mtx_response);
    std::function<void()> m_notify_main_loop;
};
} // namespace bsx
