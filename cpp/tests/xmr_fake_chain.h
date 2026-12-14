/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "munit.h"

#include "coins/xmr/xmr.h"
#include "util/str.h"
#include "view_key_chain.h"
#include "wallet/xmr/daemon.h"
#include "wallet/xmr/epee.h"

#include "fake_http_server.h"
#include "xmr_test_helpers.h"

#include "crypto/hash.h"
#include "ringct/rctOps.h"

#include <atomic>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace {

// A chain a fake monerod serves, from base_height up, built with Monero's own functions.
// Below base_height are only prefix_outputs synthetic outputs, for decoys.
class FakeChain {
  public:
    FakeChain(bsx::xmr::Interface &ci, const TestWallet &miner, uint64_t base_height,
              uint64_t prefix_outputs = 1000)
        : m_ci(ci), m_miner(miner), m_base_height(base_height), m_prefix_outputs(prefix_outputs),
          m_next_global_index(prefix_outputs)
    {
        munit_assert_int(0, ==, bsx::get_strong_random_bytes(m_base_prev.data(), 32));
    }

    FakeChain(const FakeChain &other) : m_ci(other.m_ci), m_miner(other.m_miner)
    {
        std::lock_guard<std::mutex> lock(other.m_mtx);
        m_base_height = other.m_base_height;
        m_prefix_outputs = other.m_prefix_outputs;
        m_base_prev = other.m_base_prev;
        m_blocks = other.m_blocks;
        m_txs = other.m_txs;
        m_outs = other.m_outs;
        m_cumulative = other.m_cumulative;
        m_next_global_index = other.m_next_global_index;
    }

    uint64_t addBlock(const std::vector<bsx::xmr::Tx> &txs = {})
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        return addBlockLocked(txs);
    }

    void truncate(uint64_t height)
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_blocks.resize(height - m_base_height);
        m_cumulative.resize(height - m_base_height);
    }

    std::array<unsigned char, 32> blockId(uint64_t height) const
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        return m_blocks.at(height - m_base_height).m_id;
    }

    uint64_t globalIndexOf(const std::array<unsigned char, 32> &txid, size_t output) const
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        return m_txs.at(bsx::hex_str(txid.data(), 32)).m_output_indices.at(output);
    }

    uint64_t mineSent()
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        std::vector<bsx::xmr::Tx> txs;
        for (const auto &bytes : m_pool) {
            bsx::xmr::Tx tx;
            munit_assert_int(0, ==, m_ci.parseTx(tx, bytes));
            txs.push_back(tx);
        }
        m_pool.clear();
        return addBlockLocked(txs);
    }

    std::vector<bsx::xmr::Tx> poolTxs(std::vector<std::string> *txids = nullptr) const
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        std::vector<bsx::xmr::Tx> txs;
        for (const auto &bytes : m_pool) {
            bsx::xmr::Tx tx;
            std::vector<unsigned char> txid;
            munit_assert_int(0, ==, m_ci.parseTx(tx, bytes, &txid));
            txs.push_back(tx);
            if (txids) {
                txids->push_back(bsx::hex_str(txid));
            }
        }
        return txs;
    }

    void dropPool()
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_pool.clear();
    }

    void setFees(std::vector<uint64_t> fees, uint64_t quantization_mask)
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_fees = std::move(fees);
        m_quantization_mask = quantization_mask;
    }

    std::vector<std::vector<unsigned char>> sent() const
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        return m_sent;
    }

    std::vector<uint64_t> distributionFroms() const
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        return m_distribution_froms;
    }

    std::atomic<bool> m_serve_wrong_txs{false};
    std::atomic<bool> m_serve_next_block{false};
    std::atomic<uint64_t> m_distribution_shift{0};
    std::atomic<uint64_t> m_distribution_extra{0};
    std::atomic<uint64_t> m_distribution_short{0};
    std::atomic<bool> m_short_outs{false};
    // From 0: this many more get_outs answered in full, then each short
    std::atomic<int> m_outs_in_full{-1};
    // Sends refused before the fake takes any
    std::atomic<int> m_refuse_next_sends{0};
    std::atomic<bool> m_long_outs{false};
    std::atomic<bool> m_spent_key_images{false};
    std::atomic<int> m_spent_status{1};
    std::atomic<uint64_t> m_key_image_requests{0};
    std::atomic<bool> m_refuse_sends{false};
    std::atomic<bool> m_hold_sends{false};
    std::atomic<bool> m_refuse_fee_estimate{false};
    std::atomic<bool> m_refuse_info{false};
    std::atomic<bool> m_serve_below_base{false};
    uint8_t m_major_version{16};
    std::atomic<uint64_t> m_get_block_requests{0};
    std::atomic<uint64_t> m_pruned_get_block_requests{0};
    std::atomic<uint64_t> m_get_transactions_requests{0};
    std::atomic<uint64_t> m_get_blocks_bin_requests{0};
    std::atomic<uint64_t> m_pruned_blocks_bin_requests{0};

    struct ServedBatch {
        uint64_t m_start{0};
        uint64_t m_end{0};
        bool m_pruned{false};
    };
    std::vector<ServedBatch> servedBatches()
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        return m_served_batches;
    }
    std::atomic<uint64_t> m_blocks_bin_below{UINT64_MAX};

    // Never the one asked for, which the first tx by id can be, as ids are random
    auto otherTx(const std::string &hex)
    {
        const auto it = std::find_if(m_txs.begin(), m_txs.end(),
                                     [&](const auto &entry) { return entry.first != hex; });
        munit_assert_true(it != m_txs.end());
        return it;
    }

    std::string handle(const Received &request)
    {
        while (request.path == "/send_raw_transaction" && m_hold_sends) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        std::lock_guard<std::mutex> lock(m_mtx);
        if (request.path == "/getblocks.bin") {
            return blocksBin(request.body);
        }
        const nlohmann::json body = nlohmann::json::parse(request.body);
        const uint64_t tip = m_base_height + m_blocks.size() - 1;
        if (request.path == "/get_transactions") {
            m_get_transactions_requests++;
            nlohmann::json txs = nlohmann::json::array(), missed = nlohmann::json::array();
            for (const auto &hash : body["txs_hashes"]) {
                auto found = m_txs.find(hash.get<std::string>());
                if (found == m_txs.end()) {
                    if (pooled(hash.get<std::string>())) {
                        txs.push_back({{"tx_hash", hash}, {"in_pool", true}});
                    } else {
                        missed.push_back(hash);
                    }
                    continue;
                }
                if (m_serve_wrong_txs) {
                    found = otherTx(hash.get<std::string>());
                }
                txs.push_back({{"tx_hash", hash},
                               {"in_pool", false},
                               {"block_height", found->second.m_height},
                               {"pruned_as_hex", bsx::hex_str(found->second.m_pruned)},
                               {"prunable_hash", bsx::hex_str(found->second.m_prunable_hash)},
                               {"output_indices", found->second.m_output_indices}});
            }
            return reply(
                nlohmann::json({{"status", "OK"}, {"txs", txs}, {"missed_tx", missed}}).dump());
        }
        if (request.path == "/get_outs") {
            nlohmann::json outs = nlohmann::json::array();
            for (const auto &output : body["outputs"]) {
                const uint64_t index = output["index"];
                if (index >= m_next_global_index) {
                    return reply(nlohmann::json({{"status", "Failed"}}).dump());
                }
                const OutEntry &entry = out(index);
                outs.push_back({{"key", bsx::hex_str(entry.m_key.data(), 32)},
                                {"mask", bsx::hex_str(entry.m_mask.data(), 32)},
                                {"unlocked", true},
                                {"height", entry.m_height},
                                {"txid", std::string(64, '0')}});
            }
            if (m_outs_in_full == 0) {
                m_short_outs = true;
            } else if (m_outs_in_full > 0) {
                --m_outs_in_full;
            }
            if (m_short_outs && !outs.empty()) {
                outs.erase(outs.end() - 1);
            }
            if (m_long_outs && !outs.empty()) {
                outs.push_back(outs.back());
            }
            return reply(nlohmann::json({{"status", "OK"}, {"outs", outs}}).dump());
        }
        if (request.path == "/is_key_image_spent") {
            m_key_image_requests++;
            nlohmann::json statuses = nlohmann::json::array();
            for (const auto &image : body["key_images"]) {
                statuses.push_back(m_spent_key_images ? m_spent_status.load()
                                   : m_spent_images.count(image.get<std::string>()) ? 1
                                                                                    : 0);
            }
            return reply(nlohmann::json({{"status", "OK"}, {"spent_status", statuses}}).dump());
        }
        if (request.path == "/send_raw_transaction") {
            if (m_refuse_sends || (m_refuse_next_sends > 0 && m_refuse_next_sends-- > 0)) {
                return reply(
                    nlohmann::json(
                        {{"status", "Failed"}, {"reason", "double spend"}, {"double_spend", true}})
                        .dump());
            }
            std::vector<unsigned char> bytes;
            munit_assert_int(0, ==, bsx::decode_hex(bytes, body["tx_as_hex"].get<std::string>()));
            m_sent.push_back(bytes);
            if (!pooled(txidHex(bytes))) {
                m_pool.push_back(bytes);
            }
            return reply(nlohmann::json({{"status", "OK"}}).dump());
        }
        const std::string method = body["method"];
        const nlohmann::json &params = body["params"];
        if (method == "get_info") {
            if (m_refuse_info) {
                return reply(rpcError("busy"));
            }
            return reply(
                rpcResult({{"status", "OK"}, {"height", tip + 1}, {"block_weight_limit", 600000}}));
        }
        if (method == "get_fee_estimate") {
            if (m_refuse_fee_estimate) {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                return reply(rpcError("busy"));
            }
            return reply(rpcResult(
                {{"fees", m_fees}, {"quantization_mask", m_quantization_mask}, {"status", "OK"}}));
        }
        if (method == "get_txpool_backlog") {
            return reply(rpcResult({{"status", "OK"}}));
        }
        if (method == "get_output_distribution") {
            const uint64_t from = params["from_height"], to = params["to_height"];
            m_distribution_froms.push_back(from);
            if (to > tip || to < from) {
                return reply(rpcError("Failed to get output distribution"));
            }
            std::string counts;
            for (uint64_t h = from; h + m_distribution_short <= to; ++h) {
                uint64_t count = cumulativeAt(h) - (h > 0 ? cumulativeAt(h - 1) : 0);
                for (; count >= 0x80; count >>= 7) {
                    counts.push_back((char)(count | 0x80));
                }
                counts.push_back((char)count);
            }
            counts.append(m_distribution_extra, (char)1);
            const uint64_t base = (from > 0 ? cumulativeAt(from - 1) : 0) + m_distribution_shift;
            return reply("{\"jsonrpc\": \"2.0\", \"id\": \"0\", \"result\": {\"status\": \"OK\", "
                         "\"distributions\": [{\"amount\": 0, \"start_height\": " +
                         std::to_string(from) + ", \"base\": " + std::to_string(base) +
                         ", \"compressed_data\": \"" + epeeEscape(counts) + "\"}]}}");
        }
        if (method == "get_block") {
            m_get_block_requests++;
            const uint64_t height = params["height"];
            if (height < m_base_height && m_serve_below_base) {
                std::vector<unsigned char> bytes, id;
                bsx::xmr::Block parsed;
                munit_assert_int(0, ==, m_ci.serializeBlock(bytes, testBlock(m_miner, height, {})));
                munit_assert_int(0, ==, m_ci.parseBlock(parsed, bytes, &id));
                return reply(rpcResult(
                    {{"status", "OK"},
                     {"blob", bsx::hex_str(bytes)},
                     {"block_header", {{"hash", bsx::hex_str(id)}, {"height", height}}}}));
            }
            if (height < m_base_height || height > tip) {
                return reply(rpcError("height out of range"));
            }
            const uint64_t served = m_serve_next_block && height < tip ? height + 1 : height;
            const StoredBlock &block = m_blocks[served - m_base_height];
            return reply(
                rpcResult({{"status", "OK"},
                           {"blob", bsx::hex_str(block.m_bytes)},
                           {"block_header",
                            {{"hash", bsx::hex_str(block.m_id.data(), 32)}, {"height", height}}}}));
        }
        if (method == "get_block_headers_range") {
            const uint64_t start = params["start_height"], end = params["end_height"];
            if (start < m_base_height || end > tip) {
                return reply(rpcError("Invalid start/end heights"));
            }
            nlohmann::json headers = nlohmann::json::array();
            for (uint64_t h = start; h <= end; ++h) {
                headers.push_back(
                    {{"hash", bsx::hex_str(m_blocks[h - m_base_height].m_id.data(), 32)},
                     {"height", h},
                     {"block_weight", 1000}});
            }
            return reply(rpcResult({{"status", "OK"}, {"headers", headers}}));
        }
        return reply("{}", 404);
    }

  private:
    static nlohmann::json binary(const std::vector<unsigned char> &bytes)
    {
        return nlohmann::json::binary(std::vector<std::uint8_t>(bytes.begin(), bytes.end()));
    }

    static std::string epeeReply(const nlohmann::json &j)
    {
        std::vector<unsigned char> bytes;
        std::string str_error;
        munit_assert_int(0, ==, bsx::xmr::epee::toBinary(bytes, j, str_error));
        return reply(std::string(bytes.begin(), bytes.end()));
    }

    std::string blocksBin(const std::string &body)
    {
        m_get_blocks_bin_requests++;
        nlohmann::json request;
        std::string str_error;
        munit_assert_int(
            0, ==,
            bsx::xmr::epee::fromBinary(
                request,
                std::span(reinterpret_cast<const unsigned char *>(body.data()), body.size()),
                str_error));
        const uint64_t tip = m_base_height + m_blocks.size() - 1;
        const uint64_t start = request["start_height"], count = request["max_block_count"];
        const bool prune = request["prune"];
        if (prune) {
            m_pruned_blocks_bin_requests++;
        }
        const uint64_t below = m_blocks_bin_below;
        if (start < m_base_height || start > tip || start >= below) {
            return epeeReply({{"status", binary({'F', 'a', 'i', 'l', 'e', 'd'})}});
        }
        nlohmann::json blocks = nlohmann::json::array(), indices = nlohmann::json::array();
        for (uint64_t height = start; height <= tip && height < start + count && height < below;
             ++height) {
            m_get_block_requests++;
            if (prune) {
                m_pruned_get_block_requests++;
            }
            const uint64_t served = m_serve_next_block && height < tip ? height + 1 : height;
            const StoredBlock &stored = m_blocks[served - m_base_height];
            bsx::xmr::Block block;
            std::vector<unsigned char> id, miner_txid;
            munit_assert_int(0, ==, m_ci.parseBlock(block, stored.m_bytes, &id, &miner_txid));
            nlohmann::json entry = {{"block", binary(stored.m_bytes)}};
            if (prune) {
                entry["pruned"] = true;
            }
            nlohmann::json txs = nlohmann::json::array();
            nlohmann::json tx_indices = nlohmann::json::array();
            tx_indices.push_back(
                {{"indices", m_txs.at(bsx::hex_str(miner_txid)).m_output_indices}});
            for (const auto &hash : block.tx_hashes) {
                const std::string hex = bsx::hex_str(hash.data(), 32);
                const TxEntry &found = m_serve_wrong_txs ? otherTx(hex)->second : m_txs.at(hex);
                // As monerod: a pruned tx's prunable_hash is all zeros
                if (prune) {
                    txs.push_back({{"blob", binary(found.m_pruned)},
                                   {"prunable_hash", binary(std::vector<unsigned char>(32, 0))}});
                } else {
                    txs.push_back(binary(found.m_full));
                }
                tx_indices.push_back({{"indices", m_txs.at(hex).m_output_indices}});
            }
            if (!txs.empty()) {
                entry["txs"] = txs;
            }
            blocks.push_back(entry);
            indices.push_back({{"indices", tx_indices}});
        }
        m_served_batches.push_back({start, start + blocks.size(), prune});
        return epeeReply({{"status", binary({'O', 'K'})},
                          {"untrusted", false},
                          {"start_height", start},
                          {"current_height", tip + 1},
                          {"blocks", blocks},
                          {"output_indices", indices}});
    }

    struct StoredBlock {
        std::vector<unsigned char> m_bytes;
        std::array<unsigned char, 32> m_id{};
    };
    struct TxEntry {
        std::vector<unsigned char> m_pruned;
        std::vector<unsigned char> m_prunable_hash;
        std::vector<unsigned char> m_full;
        std::vector<uint64_t> m_output_indices;
        uint64_t m_height{0};
    };
    struct OutEntry {
        std::array<unsigned char, 32> m_key{};
        std::array<unsigned char, 32> m_mask{};
        uint64_t m_height{0};
    };

    static std::string rpcError(const std::string &message)
    {
        return nlohmann::json({{"jsonrpc", "2.0"},
                               {"id", "0"},
                               {"error", {{"code", -2}, {"message", message}}}})
            .dump();
    }

    std::string txidHex(const std::vector<unsigned char> &bytes) const
    {
        bsx::xmr::Tx tx;
        std::vector<unsigned char> txid;
        munit_assert_int(0, ==, m_ci.parseTx(tx, bytes, &txid));
        return bsx::hex_str(txid);
    }

    bool pooled(const std::string &txid_hex) const
    {
        for (const auto &bytes : m_pool) {
            if (txidHex(bytes) == txid_hex) {
                return true;
            }
        }
        return false;
    }

    uint64_t cumulativeAt(uint64_t height) const
    {
        if (height < m_base_height) {
            return m_prefix_outputs * (height + 1) / m_base_height;
        }
        return m_cumulative.at(height - m_base_height);
    }

    const OutEntry &out(uint64_t index)
    {
        auto found = m_outs.find(index);
        if (found == m_outs.end()) {
            OutEntry entry;
            const rct::key key = rct::scalarmultBase(rct::skGen());
            const rct::key mask = rct::scalarmultBase(rct::skGen());
            memcpy(entry.m_key.data(), key.bytes, 32);
            memcpy(entry.m_mask.data(), mask.bytes, 32);
            entry.m_height = index * m_base_height / m_prefix_outputs;
            found = m_outs.emplace(index, entry).first;
        }
        return found->second;
    }

    uint64_t addBlockLocked(const std::vector<bsx::xmr::Tx> &txs)
    {
        const uint64_t height = m_base_height + m_blocks.size();
        bsx::xmr::Block block = testBlock(m_miner, height, {});
        block.major_version = m_major_version;
        if (!m_blocks.empty()) {
            memcpy(block.prev_id.data(), m_blocks.back().m_id.data(), 32);
        } else {
            block.prev_id = m_base_prev;
        }
        std::vector<bsx::xmr::Tx> all{block.miner_tx};
        all.insert(all.end(), txs.begin(), txs.end());
        for (const auto &tx : txs) {
            for (const auto &input : tx.inputs) {
                m_spent_images.insert(bsx::hex_str(input.key_image.data(), 32));
            }
        }
        for (size_t i = 0; i < all.size(); ++i) {
            const std::array<unsigned char, 32> txid = txidOf(m_ci, all[i]);
            if (i > 0) {
                block.tx_hashes.push_back(txid);
            }
            std::vector<unsigned char> bytes;
            munit_assert_int(0, ==, m_ci.serializeTx(bytes, all[i]));
            TxEntry entry;
            entry.m_pruned.assign(bytes.begin(), bytes.end() - all[i].prunable.size());
            entry.m_full = bytes;
            const crypto::hash prunable_hash =
                crypto::cn_fast_hash(all[i].prunable.data(), all[i].prunable.size());
            entry.m_prunable_hash.assign((const unsigned char *)prunable_hash.data,
                                         (const unsigned char *)prunable_hash.data + 32);
            entry.m_height = height;
            for (size_t o = 0; o < all[i].outputs.size(); ++o) {
                OutEntry stored;
                stored.m_key = all[i].outputs[o].key;
                if (all[i].commitments.empty()) {
                    const rct::key zero = rct::zeroCommit(all[i].outputs[o].amount);
                    memcpy(stored.m_mask.data(), zero.bytes, 32);
                } else {
                    stored.m_mask = all[i].commitments[o];
                }
                stored.m_height = height;
                m_outs[m_next_global_index] = stored;
                entry.m_output_indices.push_back(m_next_global_index++);
            }
            m_txs[bsx::hex_str(txid.data(), 32)] = entry;
        }
        StoredBlock stored;
        munit_assert_int(0, ==, m_ci.serializeBlock(stored.m_bytes, block));
        bsx::xmr::Block parsed;
        std::vector<unsigned char> id;
        munit_assert_int(0, ==, m_ci.parseBlock(parsed, stored.m_bytes, &id));
        memcpy(stored.m_id.data(), id.data(), 32);
        m_blocks.push_back(stored);
        m_cumulative.push_back(m_next_global_index);
        return height;
    }

    bsx::xmr::Interface &m_ci;
    const TestWallet m_miner;
    mutable std::mutex m_mtx;
    uint64_t m_base_height{0};
    std::vector<ServedBatch> m_served_batches;
    uint64_t m_prefix_outputs{0};
    std::array<unsigned char, 32> m_base_prev{};
    std::vector<StoredBlock> m_blocks;
    std::map<std::string, TxEntry> m_txs;
    std::map<uint64_t, OutEntry> m_outs;
    std::vector<uint64_t> m_cumulative;
    std::vector<std::vector<unsigned char>> m_pool;
    // The key images of the inputs this chain has mined
    std::set<std::string> m_spent_images;
    std::vector<std::vector<unsigned char>> m_sent;
    std::vector<uint64_t> m_distribution_froms;
    uint64_t m_next_global_index{0};
    std::vector<uint64_t> m_fees{20000, 80000, 320000, 4000000};
    uint64_t m_quantization_mask{10000};
};

struct FakeDaemon {
    explicit FakeDaemon(std::shared_ptr<FakeChain> chain)
        : m_chain(std::move(chain)),
          m_server([this](const Received &request) { return answer(request); }),
          m_client(std::make_shared<bsx::xmr::DaemonClient>())
    {
        munit_assert_int(0, ==, m_client->initialise(m_server.url(), next_id++));
        munit_assert_int(0, ==, m_client->start());
    }
    ~FakeDaemon() { m_client->stop(); }

    // Txids it says are in its pool, whatever the chain holds
    void claimPooled(const std::vector<std::string> &txids)
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_claimed = std::set<std::string>(txids.begin(), txids.end());
    }

    std::string answer(const Received &request)
    {
        const std::string raw = m_chain->handle(request);
        std::lock_guard<std::mutex> lock(m_mtx);
        if (request.path != "/get_transactions" || m_claimed.empty()) {
            return raw;
        }
        nlohmann::json j = nlohmann::json::parse(raw.substr(raw.find("\r\n\r\n") + 4));
        nlohmann::json missed = nlohmann::json::array();
        for (const auto &hash : j["missed_tx"]) {
            if (m_claimed.count(hash.get<std::string>())) {
                j["txs"].push_back({{"tx_hash", hash}, {"in_pool", true}});
            } else {
                missed.push_back(hash);
            }
        }
        j["missed_tx"] = missed;
        return reply(j.dump());
    }

    std::shared_ptr<FakeChain> m_chain;
    std::mutex m_mtx;
    std::set<std::string> m_claimed;
    FakeHttpServer m_server;
    std::shared_ptr<bsx::xmr::DaemonClient> m_client;
    static inline int next_id = 1;
};

inline std::shared_ptr<bsx::xmr::DaemonClient> unreachableDaemon()
{
    auto client = std::make_shared<bsx::xmr::DaemonClient>();
    munit_assert_int(0, ==, client->initialise("http://127.0.0.1:1", 99));
    munit_assert_int(0, ==, client->start());
    return client;
}

inline bsx::ViewKeyLock lockOf(const TestWallet &w, uint64_t start, uint64_t amount)
{
    bsx::ViewKeyLock lock;
    lock.m_view_key = w.a;
    lock.m_spend_pubkey = w.spend_pubkeys[0];
    lock.m_start_height = start;
    lock.m_amount = amount;
    lock.m_depth = 3;
    return lock;
}

// A lock paid one block on, then buried past the spendable age.
inline std::array<unsigned char, 32> payLock(FakeChain &fake, bsx::xmr::Interface &ci,
                                             const TestWallet &lock, uint64_t amount)
{
    fake.addBlock();
    const bsx::xmr::Tx paid = sendTx({toDest(lock.std_dest, amount)}, false);
    fake.addBlock({paid});
    for (int i = 0; i < 12; ++i) {
        fake.addBlock();
    }
    return txidOf(ci, paid);
}

} // namespace
