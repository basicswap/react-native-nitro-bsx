/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "glue_config.h"
#include "munit.h"

#include "BSXContext.h"
#include "BSXModule.h"
#include "coins/xmr/xmr.h"
#include "messages_npb.h"
#include "network/http_client.h"
#include "network/url.h"
#include "util/str.h"
#include "util/tinyformat.h"
#include "wallet/xmr/builder.h"
#include "wallet/xmr/chain.h"
#include "wallet/xmr/daemon.h"
#include "wallet/xmr/decoys.h"
#include "wallet/xmr/fee.h"
#include "wallet/xmr/scanner.h"

#include "version.h"
#include "xmr_scanner_helpers.h"
#include "xmr_swap_helpers.h"
#include "xmr_test_helpers.h"

#include <contrib/nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

// Against a regtest monerod and monero-wallet-rpc: BSX_MONEROD and BSX_MONERO_WALLET_RPC.
class RigRpc {
  public:
    explicit RigRpc(const char *url) : m_url_str(url)
    {
        std::string str_error;
        munit_assert_int(0, ==, bsx::parseUrl(url, m_url, str_error));
    }

    nlohmann::json call(const std::string &method,
                        const nlohmann::json &params = nlohmann::json::object())
    {
        const nlohmann::json j = post(
            "/json_rpc", {{"jsonrpc", "2.0"}, {"id", "0"}, {"method", method}, {"params", params}});
        if (j.contains("error")) {
            munit_errorf("%s: %s", method.c_str(), j["error"].dump().c_str());
        }
        return j["result"];
    }

    nlohmann::json post(const std::string &path, const nlohmann::json &body)
    {
        auto transport = bsx::makeTransport("tcp");
        munit_assert_not_null(transport.get());
        munit_assert_true(transport->setAddress(m_url.host.c_str(), m_url.port));
        munit_assert_true(transport->connect());
        bsx::HttpResponse response;
        std::string str_error;
        const std::string host = m_url.host + ":" + std::to_string(m_url.port);
        munit_assert_int(0, ==,
                         bsx::httpRequest(response, *transport, "POST", host, path, body.dump(),
                                          120000, 64 * 1024 * 1024, str_error));
        transport->close();
        munit_assert_int(response.status, ==, 200);
        return nlohmann::json::parse(response.body);
    }

    const std::string m_url_str;

  private:
    bsx::Url m_url;
};

struct Rig {
    RigRpc monerod;
    RigRpc wallet;
    std::string miner_address;
};

std::unique_ptr<Rig> rig()
{
    const char *monerod = getenv("BSX_MONEROD");
    const char *wallet = getenv("BSX_MONERO_WALLET_RPC");
    if (!monerod || !wallet) {
        return nullptr;
    }
    auto r = std::unique_ptr<Rig>(new Rig{RigRpc(monerod), RigRpc(wallet), ""});
    r->wallet.call("open_wallet", {{"filename", "rig"}, {"password", ""}});
    r->miner_address = r->wallet.call("get_address", {{"account_index", 0}})["address"];
    return r;
}

void mine(Rig &r, int blocks)
{
    r.monerod.call("generateblocks",
                   {{"wallet_address", r.miner_address}, {"amount_of_blocks", blocks}});
    r.wallet.call("refresh");
}

uint64_t tipHeight(Rig &r)
{
    return r.monerod.call("get_block_count")["count"].get<uint64_t>() - 1;
}

std::string addressOf(bsx::xmr::Interface &ci, const std::vector<unsigned char> &dest)
{
    std::string address;
    munit_assert_int(0, ==, ci.encodeAddress(address, dest));
    return address;
}

std::string transfer(Rig &r, const nlohmann::json &destinations)
{
    r.wallet.call("refresh");
    const nlohmann::json result =
        r.wallet.call("transfer", {{"destinations", destinations}, {"priority", 0}});
    return result["tx_hash"];
}

std::vector<unsigned char> unhex(const std::string &hex)
{
    std::vector<unsigned char> out;
    munit_assert_int(0, ==, bsx::decode_hex(out, hex));
    return out;
}

bsx::xmr::DaemonResponse awaitResponse(bsx::xmr::DaemonClient &client, size_t request_id)
{
    munit_assert_size(request_id, !=, 0);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (std::chrono::steady_clock::now() < deadline) {
        for (auto &response : client.takeResponses()) {
            if (response.m_request_id == request_id) {
                return response;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    munit_error("no response from the daemon");
    return {};
}

std::shared_ptr<bsx::xmr::DaemonClient> daemonClient(Rig &r, int id)
{
    auto client = std::make_shared<bsx::xmr::DaemonClient>();
    munit_assert_int(0, ==, client->initialise(r.monerod.m_url_str, id));
    munit_assert_int(0, ==, client->start());
    return client;
}

nlohmann::json sendTo(Rig &r, const std::string &address, uint64_t amount, uint32_t priority,
                      bool relay)
{
    r.wallet.call("refresh");
    return r.wallet.call("transfer",
                         {{"destinations", {{{"amount", amount}, {"address", address}}}},
                          {"priority", priority},
                          {"do_not_relay", !relay}});
}

} // namespace

MunitResult test_xmr_rig_matches_monerod(const MunitParameter params[], void *data)
{
    auto r = rig();
    if (!r) {
        return MUNIT_SKIP;
    }
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci);
    const uint64_t first_height = tipHeight(*r) + 1;

    const std::string both =
        transfer(*r, nlohmann::json::array({
                         {{"amount", 1250000000000}, {"address", addressOf(ci, w.std_dest)}},
                         {{"amount", 330000000000}, {"address", addressOf(ci, w.sub_dest)}},
                     }));
    mine(*r, 1);
    const std::string sub_only =
        transfer(*r, nlohmann::json::array(
                         {{{"amount", 440000000000}, {"address", addressOf(ci, w.sub_dest)}}}));
    mine(*r, 1);

    const std::vector<std::pair<std::string, std::vector<uint64_t>>> sent = {
        {both, {1250000000000, 330000000000}}, {sub_only, {440000000000}}};
    for (const auto &[txid_hex, amounts] : sent) {
        nlohmann::json full = r->monerod.post(
            "/get_transactions",
            {{"txs_hashes", {txid_hex}}, {"decode_as_json", false}, {"prune", false}});
        const std::string status = full["status"];
        munit_assert_string_equal(status.c_str(), "OK");
        const nlohmann::json &entry = full["txs"][0];
        const std::vector<unsigned char> bytes =
            entry["as_hex"].get<std::string>().empty()
                ? unhex(entry["pruned_as_hex"].get<std::string>() +
                        entry["prunable_as_hex"].get<std::string>())
                : unhex(entry["as_hex"]);
        bsx::xmr::Tx tx;
        std::vector<unsigned char> txid, reserialized;
        munit_assert_int(0, ==, ci.parseTx(tx, bytes, &txid));
        const std::string parsed_txid = bsx::hex_str(txid);
        munit_assert_string_equal(parsed_txid.c_str(), txid_hex.c_str());
        munit_assert_int(0, ==, ci.serializeTx(reserialized, tx));
        munit_assert_true(reserialized == bytes);

        nlohmann::json pruned = r->monerod.post(
            "/get_transactions",
            {{"txs_hashes", {txid_hex}}, {"decode_as_json", false}, {"prune", true}});
        bsx::xmr::Tx pruned_tx;
        std::vector<unsigned char> pruned_txid;
        munit_assert_int(0, ==,
                         ci.parsePrunedTx(pruned_tx, unhex(pruned["txs"][0]["pruned_as_hex"]),
                                          unhex(pruned["txs"][0]["prunable_hash"]), &pruned_txid));
        munit_assert_true(pruned_txid == txid);

        std::vector<bsx::xmr::OwnedOutput> owned;
        munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, w.a, w.spend_pubkeys));
        std::vector<uint64_t> found;
        for (const auto &o : owned) {
            found.push_back(o.amount);
        }
        std::sort(found.begin(), found.end());
        std::vector<uint64_t> expected = amounts;
        std::sort(expected.begin(), expected.end());
        munit_assert_true(found == expected);
    }

    for (uint64_t height = first_height; height <= tipHeight(*r); ++height) {
        const nlohmann::json block = r->monerod.call("get_block", {{"height", height}});
        bsx::xmr::Block parsed;
        std::vector<unsigned char> block_id, miner_txid;
        munit_assert_int(0, ==,
                         ci.parseBlock(parsed, unhex(block["blob"]), &block_id, &miner_txid));
        const std::string expected_id = block["block_header"]["hash"];
        const std::string expected_miner_txid = block["miner_tx_hash"];
        const std::string parsed_id = bsx::hex_str(block_id),
                          parsed_miner_txid = bsx::hex_str(miner_txid);
        munit_assert_string_equal(parsed_id.c_str(), expected_id.c_str());
        munit_assert_string_equal(parsed_miner_txid.c_str(), expected_miner_txid.c_str());
        munit_assert_uint64(parsed.miner_tx.inputs[0].height, ==, height);
    }
    return MUNIT_OK;
}

MunitResult test_xmr_rig_scanner_finds_lock_b(const MunitParameter params[], void *data)
{
    auto r = rig();
    if (!r) {
        return MUNIT_SKIP;
    }
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet lock = testWallet(ci);
    const uint64_t start = tipHeight(*r) + 1;
    constexpr uint64_t amount = 2345000000000;
    const std::string lock_txid = transfer(
        *r,
        nlohmann::json::array({{{"amount", amount}, {"address", addressOf(ci, lock.std_dest)}}}));
    mine(*r, 3);

    std::vector<std::shared_ptr<bsx::xmr::DaemonClient>> clients;
    for (int i = 0; i < 2; ++i) {
        auto client = std::make_shared<bsx::xmr::DaemonClient>();
        munit_assert_int(0, ==, client->initialise(r->monerod.m_url_str, 50 + i));
        munit_assert_int(0, ==, client->start());
        clients.push_back(client);
    }
    bsx::xmr::Scanner scanner(ci, clients);
    Pump pump(scanner, clients);
    bsx::xmr::ScanWatch watch = lockWatch(lock, 1, start, amount);
    scanner.addWatch(watch);
    munit_assert_true(pump.until(
        [&] { return scanner.lockB(1).m_state == bsx::xmr::LockBStates::CONFIRMED; }, 60000));
    const bsx::xmr::LockBStatus status = scanner.lockB(1);
    const std::string found_txid = bsx::hex_str(status.m_lock->m_txid.data(), 32);
    munit_assert_string_equal(found_txid.c_str(), lock_txid.c_str());
    munit_assert_uint64(status.m_lock->m_output.amount, ==, amount);

    const nlohmann::json outs = r->monerod.post(
        "/get_outs", {{"outputs", {{{"amount", 0}, {"index", status.m_lock->m_global_index}}}},
                      {"get_txid", true}});
    const nlohmann::json &out = outs["outs"][0];
    const std::string out_key = out["key"], out_txid = out["txid"];
    const std::string found_key = bsx::hex_str(status.m_lock->m_key.data(), 32);
    munit_assert_string_equal(out_key.c_str(), found_key.c_str());
    munit_assert_string_equal(out_txid.c_str(), lock_txid.c_str());
    for (const auto &client : clients) {
        client->stop();
    }
    return MUNIT_OK;
}

MunitResult test_xmr_rig_fees_match_wallet2(const MunitParameter params[], void *data)
{
    auto r = rig();
    if (!r) {
        return MUNIT_SKIP;
    }
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci);
    const std::string address = addressOf(ci, w.std_dest);

    const std::vector<std::pair<size_t, size_t>> shapes = {{1, 2}, {2, 2}, {1, 3}, {3, 4}, {16, 2}};
    for (const auto &[inputs, outputs] : shapes) {
        const nlohmann::json estimated = r->wallet.call(
            "estimate_tx_size_and_weight",
            {{"n_inputs", inputs}, {"n_outputs", outputs}, {"ring_size", 16}, {"rct", true}});
        munit_assert_uint64(estimated["weight"].get<uint64_t>(), ==,
                            bsx::xmr::estimateTxWeight(inputs, outputs, 44));
    }

    bsx::xmr::FeeEstimate estimate;
    munit_assert_int(0, ==,
                     bsx::xmr::parseFeeEstimate(
                         estimate, r->monerod.call("get_fee_estimate", {{"grace_blocks", 10}})));
    // Regtest's block reward can put the top tiers past MAX_FEE_PER_BYTE.
    munit_assert_size(estimate.fees.size(), >=, 2);
    const uint32_t tiers = (uint32_t)estimate.fees.size();
    auto tierPaid = [&](const nlohmann::json &sent) {
        const uint64_t fee = sent["fee"], weight = sent["weight"];
        for (uint32_t tier = 1; tier <= tiers; ++tier) {
            uint64_t base_fee = 0;
            munit_assert_int(0, ==, bsx::xmr::baseFee(base_fee, estimate, tier));
            if (bsx::xmr::feeFromWeight(base_fee, weight, estimate.quantization_mask) == fee) {
                return tier;
            }
        }
        return 0u;
    };
    for (uint32_t priority = 1; priority <= tiers; ++priority) {
        munit_assert_uint32(tierPaid(sendTo(*r, address, 100000000000, priority, false)), ==,
                            priority);
    }

    auto client = daemonClient(*r, 60);
    std::vector<bsx::xmr::BacklogEntry> backlog;
    auto pooled = awaitResponse(*client, client->getTxpoolBacklog(0));
    munit_assert_string_equal(pooled.m_error.c_str(), "");
    munit_assert_int(0, ==, bsx::xmr::parseTxpoolBacklog(backlog, pooled.m_result));
    const nlohmann::json info = r->monerod.call("get_info");
    const uint64_t tip = tipHeight(*r);
    const nlohmann::json headers = r->monerod.call(
        "get_block_headers_range", {{"start_height", tip - 9}, {"end_height", tip}});
    std::vector<uint64_t> weights;
    for (const auto &header : headers["headers"]) {
        weights.push_back(header["block_weight"]);
    }
    const uint32_t tier = bsx::xmr::adjustPriority(
        0, estimate, backlog, info["block_weight_limit"].get<uint64_t>(), weights);
    munit_assert_uint32(tierPaid(sendTo(*r, address, 100000000000, 0, false)), ==, tier);

    const nlohmann::json relayed = sendTo(*r, address, 100000000000, 0, true);
    const uint64_t relayed_weight = relayed["weight"], relayed_fee = relayed["fee"];
    auto listed = [&] {
        return std::any_of(backlog.begin(), backlog.end(), [&](const bsx::xmr::BacklogEntry &e) {
            return e.weight == relayed_weight && e.fee == relayed_fee;
        });
    };
    // The backlog lists only broadcast txs, and monerod marks a relayed one a moment after accepting it
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    for (;;) {
        pooled = awaitResponse(*client, client->getTxpoolBacklog(0));
        munit_assert_string_equal(pooled.m_error.c_str(), "");
        munit_assert_int(0, ==, bsx::xmr::parseTxpoolBacklog(backlog, pooled.m_result));
        if (listed() || std::chrono::steady_clock::now() >= deadline) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    munit_assert_true(listed());
    mine(*r, 1);
    client->stop();
    return MUNIT_OK;
}

MunitResult test_xmr_rig_ring_for_wallet_output(const MunitParameter params[], void *data)
{
    auto r = rig();
    if (!r) {
        return MUNIT_SKIP;
    }
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci);
    const std::string txid_hex =
        sendTo(*r, addressOf(ci, w.std_dest), 1700000000000, 0, true)["tx_hash"];
    mine(*r, 11);

    const nlohmann::json txs =
        r->monerod.post("/get_transactions",
                        {{"txs_hashes", {txid_hex}}, {"decode_as_json", false}, {"prune", true}});
    const nlohmann::json &entry = txs["txs"][0];
    bsx::xmr::Tx tx;
    munit_assert_int(
        0, ==, ci.parsePrunedTx(tx, unhex(entry["pruned_as_hex"]), unhex(entry["prunable_hash"])));
    std::vector<bsx::xmr::OwnedOutput> owned;
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, w.a, w.spend_pubkeys));
    munit_assert_size(owned.size(), ==, 1);
    bsx::xmr::RingMember real;
    real.global_index = entry["output_indices"][owned[0].index];
    real.key = tx.outputs[owned[0].index].key;
    real.mask = tx.commitments[owned[0].index];

    auto client = daemonClient(*r, 61);
    std::vector<uint64_t> offsets;
    munit_assert_int(
        0, ==,
        bsx::xmr::parseDistribution(
            offsets,
            awaitResponse(*client, client->getOutputDistribution(0, 0, tipHeight(*r))).m_result));
    munit_assert_int(0, ==, bsx::xmr::checkDistribution(offsets, real.global_index));
    bsx::xmr::GammaPicker picker;
    munit_assert_int(0, ==, picker.init(offsets));
    std::vector<uint64_t> request, order;
    munit_assert_int(0, ==,
                     bsx::xmr::pickRingCandidates(request, order, picker, real.global_index));
    std::vector<bsx::xmr::OutsEntry> outs;
    munit_assert_int(
        0, ==,
        bsx::xmr::parseOuts(outs, awaitResponse(*client, client->getOuts(0, request)).m_result));
    munit_assert_size(outs.size(), ==, request.size());

    std::vector<bsx::xmr::RingMember> ring;
    size_t position = 0;
    munit_assert_int(0, ==, bsx::xmr::buildRing(ring, position, request, outs, order, real));
    munit_assert_size(ring.size(), ==, bsx::xmr::RING_SIZE);
    munit_assert_true(ring[position] == real);
    for (size_t i = 0; i < ring.size(); ++i) {
        const size_t at =
            std::find(request.begin(), request.end(), ring[i].global_index) - request.begin();
        munit_assert_size(at, <, request.size());
        munit_assert_true(outs[at].unlocked);
        munit_assert_true(outs[at].key == ring[i].key && outs[at].mask == ring[i].mask);
        if (i > 0) {
            munit_assert_uint64(ring[i - 1].global_index, <, ring[i].global_index);
        }
    }
    client->stop();
    return MUNIT_OK;
}

bsx::xmr::SpendSource rigSource(Rig &r, bsx::xmr::DaemonClient &client, bsx::xmr::Interface &ci,
                                const std::string &txid_hex,
                                std::span<const unsigned char> view_key,
                                const std::vector<std::vector<unsigned char>> &spend_pubkeys,
                                size_t spend_pubkey_index, const bsx::secure_bytes &spend_key)
{
    const nlohmann::json txs =
        r.monerod.post("/get_transactions",
                       {{"txs_hashes", {txid_hex}}, {"decode_as_json", false}, {"prune", true}});
    const nlohmann::json &entry = txs["txs"][0];
    bsx::xmr::Tx tx;
    munit_assert_int(
        0, ==, ci.parsePrunedTx(tx, unhex(entry["pruned_as_hex"]), unhex(entry["prunable_hash"])));
    std::vector<bsx::xmr::OwnedOutput> owned;
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, view_key, spend_pubkeys));
    const auto it = std::find_if(owned.begin(), owned.end(), [&](const bsx::xmr::OwnedOutput &o) {
        return o.spend_pubkey_index == spend_pubkey_index;
    });
    munit_assert_true(it != owned.end());
    const bsx::xmr::RingMember real{entry["output_indices"][it->index], tx.outputs[it->index].key,
                                    tx.commitments[it->index]};

    std::vector<uint64_t> offsets;
    munit_assert_int(
        0, ==,
        bsx::xmr::parseDistribution(
            offsets,
            awaitResponse(client, client.getOutputDistribution(0, 0, tipHeight(r))).m_result));
    munit_assert_int(0, ==, bsx::xmr::checkDistribution(offsets, real.global_index));
    bsx::xmr::GammaPicker picker;
    munit_assert_int(0, ==, picker.init(offsets));
    std::vector<uint64_t> request, order;
    munit_assert_int(0, ==,
                     bsx::xmr::pickRingCandidates(request, order, picker, real.global_index));
    std::vector<bsx::xmr::OutsEntry> outs;
    munit_assert_int(
        0, ==,
        bsx::xmr::parseOuts(outs, awaitResponse(client, client.getOuts(0, request)).m_result));
    bsx::xmr::SpendSource src;
    munit_assert_int(0, ==,
                     bsx::xmr::buildRing(src.ring, src.real_position, request, outs, order, real));
    src.owned = *it;
    src.spend_key = spend_key;
    return src;
}

MunitResult test_xmr_rig_spends_accepted(const MunitParameter params[], void *data)
{
    auto r = rig();
    if (!r) {
        return MUNIT_SKIP;
    }
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci);
    bsx::secure_bytes kbs, sub_key;
    munit_assert_int(0, ==, ci.sumKeys(kbs, testWallet(ci).b, testWallet(ci).b));
    const bsx::secure_bytes kbv = testWallet(ci).a;
    std::vector<unsigned char> Kbs, lock_dest;
    munit_assert_int(0, ==, ci.getPubkey(Kbs, kbs));
    munit_assert_int(0, ==, ci.subaddressDest(lock_dest, kbv, Kbs, 0, 0));
    munit_assert_int(0, ==, ci.subaddressSpendKey(sub_key, w.a, w.b, 0, 1));

    const std::string sent =
        transfer(*r, {{{"amount", 3000000000000}, {"address", addressOf(ci, w.std_dest)}},
                      {{"amount", 2000000000000}, {"address", addressOf(ci, w.sub_dest)}},
                      {{"amount", 1500000000000}, {"address", addressOf(ci, lock_dest)}}});
    mine(*r, 11);

    auto client = daemonClient(*r, 63);
    bsx::xmr::FeeEstimate estimate;
    munit_assert_int(0, ==,
                     bsx::xmr::parseFeeEstimate(
                         estimate, r->monerod.call("get_fee_estimate", {{"grace_blocks", 10}})));
    uint64_t base_fee = 0;
    munit_assert_int(0, ==, bsx::xmr::baseFee(base_fee, estimate, 1));
    const uint64_t mask = estimate.quantization_mask;

    const auto std_src = rigSource(*r, *client, ci, sent, w.a, w.spend_pubkeys, 0, w.b);
    const auto sub_src = rigSource(*r, *client, ci, sent, w.a, w.spend_pubkeys, 1, sub_key);
    const auto lock_src = rigSource(*r, *client, ci, sent, kbv, {Kbs}, 0, kbs);

    const nlohmann::json created = r->wallet.call("create_address", {{"account_index", 0}});
    std::vector<unsigned char> rig_main, rig_sub;
    munit_assert_int(0, ==, ci.getScriptForAddress(rig_main, r->miner_address));
    munit_assert_int(0, ==, ci.getScriptForAddress(rig_sub, created["address"]));

    const bsx::xmr::SpendAccount account{w.std_dest, w.a};
    bsx::xmr::BuiltTx transfer_tx, sweep_tx, lock_tx, again;
    munit_assert_int(0, ==,
                     bsx::xmr::buildTransfer(transfer_tx, ci, account, {std_src},
                                             {{rig_main, 1000000000000}}, base_fee, mask));
    munit_assert_int(
        0, ==, bsx::xmr::buildSweep(sweep_tx, ci, account, {sub_src}, rig_sub, base_fee, mask));
    munit_assert_int(
        0, ==,
        bsx::xmr::buildSweep(lock_tx, ci, {lock_dest, kbv}, {lock_src}, rig_main, base_fee, mask));
    munit_assert_int(0, ==,
                     bsx::xmr::buildSweep(again, ci, account, {std_src}, rig_main, base_fee, mask));

    for (const auto *built : {&transfer_tx, &sweep_tx, &lock_tx}) {
        const auto response = awaitResponse(*client, client->sendRawTransaction(0, built->data));
        munit_assert_string_equal(response.m_error.c_str(), "");
    }
    const auto rejected = awaitResponse(*client, client->sendRawTransaction(0, again.data));
    munit_assert_string_not_equal(rejected.m_error.c_str(), "");
    munit_assert_true(rejected.m_result["double_spend"].get<bool>());
    mine(*r, 1);

    const std::vector<std::pair<const bsx::xmr::BuiltTx *, uint64_t>> received = {
        {&transfer_tx, 1000000000000},
        {&sweep_tx, 2000000000000 - sweep_tx.tx.fee},
        {&lock_tx, 1500000000000 - lock_tx.tx.fee}};
    for (const auto &[built, amount] : received) {
        const nlohmann::json got =
            r->wallet.call("get_transfer_by_txid", {{"txid", bsx::hex_str(built->txid)}});
        munit_assert_uint64(got["transfer"]["amount"].get<uint64_t>(), ==, amount);
        munit_assert_uint64(built->amount, ==, amount);
    }
    const nlohmann::json at_sub =
        r->wallet.call("get_transfer_by_txid", {{"txid", bsx::hex_str(sweep_tx.txid)}});
    munit_assert_uint64(at_sub["transfer"]["subaddr_index"]["minor"].get<uint64_t>(), ==,
                        created["address_index"].get<uint64_t>());

    const nlohmann::json mined =
        r->monerod.post("/get_transactions", {{"txs_hashes", {bsx::hex_str(transfer_tx.txid)}},
                                              {"decode_as_json", false},
                                              {"prune", true}});
    bsx::xmr::Tx chain_tx;
    munit_assert_int(0, ==,
                     ci.parsePrunedTx(chain_tx, unhex(mined["txs"][0]["pruned_as_hex"]),
                                      unhex(mined["txs"][0]["prunable_hash"])));
    munit_assert_uint64(chain_tx.fee, ==, transfer_tx.tx.fee);
    std::vector<bsx::xmr::OwnedOutput> change;
    munit_assert_int(0, ==, ci.findOwnedOutputs(change, chain_tx, w.a, w.spend_pubkeys));
    munit_assert_size(change.size(), ==, 1);
    munit_assert_uint64(change[0].amount, ==, transfer_tx.change);

    nlohmann::json images = nlohmann::json::array();
    for (const auto *built : {&transfer_tx, &sweep_tx, &lock_tx, &again}) {
        for (const auto &image : built->key_images) {
            images.push_back(bsx::hex_str(image.data(), image.size()));
        }
    }
    const nlohmann::json spent = r->monerod.post("/is_key_image_spent", {{"key_images", images}});
    for (const auto &status : spent["spent_status"]) {
        munit_assert_int(status.get<int>(), ==, 1);
    }
    munit_assert_size(spent["spent_status"].size(), ==, 4);
    client->stop();
    return MUNIT_OK;
}

MunitResult test_xmr_rig_fee_outputs_paid(const MunitParameter params[], void *data)
{
    auto r = rig();
    if (!r) {
        return MUNIT_SKIP;
    }
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci), fee_to = testWallet(ci), other = testWallet(ci);
    const std::string sent =
        transfer(*r, {{{"amount", 3000000000000}, {"address", addressOf(ci, w.std_dest)}}});
    mine(*r, 11);

    auto client = daemonClient(*r, 64);
    bsx::xmr::FeeEstimate estimate;
    munit_assert_int(0, ==,
                     bsx::xmr::parseFeeEstimate(
                         estimate, r->monerod.call("get_fee_estimate", {{"grace_blocks", 10}})));
    uint64_t base_fee = 0;
    munit_assert_int(0, ==, bsx::xmr::baseFee(base_fee, estimate, 1));
    const uint64_t mask = estimate.quantization_mask;
    const auto src = rigSource(*r, *client, ci, sent, w.a, w.spend_pubkeys, 0, w.b);
    std::vector<unsigned char> rig_main;
    munit_assert_int(0, ==, ci.getScriptForAddress(rig_main, r->miner_address));

    const bsx::xmr::SpendAccount account{w.std_dest, w.a};
    bsx::xmr::BuiltTx paid;
    munit_assert_int(0, ==,
                     bsx::xmr::buildTransfer(paid, ci, account, {src},
                                             {{rig_main, 1000000000000},
                                              {fee_to.std_dest, 30000000000},
                                              {fee_to.sub_dest, 20000000000}},
                                             base_fee, mask));
    munit_assert_size(paid.tx.outputs.size(), ==, 4);
    const auto response = awaitResponse(*client, client->sendRawTransaction(0, paid.data));
    munit_assert_string_equal(response.m_error.c_str(), "");

    // monerod's own get_transaction_weight, clawback and all, is what the fee was paid on
    const nlohmann::json pool = r->monerod.post("/get_transaction_pool", nlohmann::json::object());
    bool pooled = false;
    for (const auto &entry : pool["transactions"]) {
        if (entry["id_hash"] == bsx::hex_str(paid.txid)) {
            pooled = true;
            const uint64_t weight = entry["weight"];
            munit_assert_uint64(weight, ==, bsx::xmr::txWeight(paid.data.size(), 4));
            munit_assert_uint64(weight, >, paid.data.size());
            munit_assert_uint64(entry["fee"].get<uint64_t>(), ==, paid.tx.fee);
            munit_assert_uint64(paid.tx.fee, >=, bsx::xmr::feeFromWeight(base_fee, weight, mask));
        }
    }
    munit_assert_true(pooled);
    mine(*r, 1);
    const nlohmann::json got =
        r->wallet.call("get_transfer_by_txid", {{"txid", bsx::hex_str(paid.txid)}});
    munit_assert_uint64(got["transfer"]["amount"].get<uint64_t>(), ==, 1000000000000);

    // The fee outputs found, as a leader checks lock tx b, in the tx monerod serves pruned
    const nlohmann::json mined = r->monerod.post(
        "/get_transactions",
        {{"txs_hashes", {bsx::hex_str(paid.txid)}}, {"decode_as_json", false}, {"prune", true}});
    std::vector<unsigned char> tx_data = unhex(mined["txs"][0]["pruned_as_hex"]);
    const std::vector<unsigned char> prunable_hash = unhex(mined["txs"][0]["prunable_hash"]);
    tx_data.insert(tx_data.end(), prunable_hash.begin(), prunable_hash.end());
    const auto feeOutput = [&](const std::vector<unsigned char> &dest, int64_t value,
                               const bsx::secure_bytes &view_key) {
        bsx::SwapFeeOutput fee_output;
        fee_output.m_script = dest;
        fee_output.m_value = value;
        fee_output.m_view_key.assign(view_key.begin(), view_key.end());
        return fee_output;
    };
    const bsx::SwapFeeOutput std_fee = feeOutput(fee_to.std_dest, 30000000000, fee_to.a);
    const bsx::SwapFeeOutput sub_fee = feeOutput(fee_to.sub_dest, 20000000000, fee_to.a);
    std::string str_error;
    munit_assert_int(0, ==, ci.verifyTxFeeOutputs(tx_data, {std_fee, sub_fee}, str_error));
    munit_assert_int(0, ==, ci.verifyTxFeeOutputs(tx_data, {sub_fee}, str_error));
    munit_assert_int(1, ==,
                     ci.verifyTxFeeOutputs(
                         tx_data, {feeOutput(fee_to.std_dest, 30000000001, fee_to.a)}, str_error));
    munit_assert_string_equal(str_error.c_str(), "Missing fee output 0, value 30000000001");
    munit_assert_int(1, ==, ci.verifyTxFeeOutputs(tx_data, {std_fee, std_fee}, str_error));
    munit_assert_string_equal(str_error.c_str(), "Missing fee output 1, value 30000000000");
    munit_assert_int(1, ==,
                     ci.verifyTxFeeOutputs(
                         tx_data, {feeOutput(fee_to.sub_dest, 20000000000, other.a)}, str_error));
    munit_assert_string_equal(str_error.c_str(), "Fee output 0's view key isn't its address's");
    munit_assert_int(1, ==,
                     ci.verifyTxFeeOutputs(
                         tx_data, {feeOutput(other.std_dest, 30000000000, other.a)}, str_error));
    munit_assert_string_equal(str_error.c_str(), "Missing fee output 0, value 30000000000");
    tx_data.resize(tx_data.size() - 32);
    munit_assert_int(1, ==, ci.verifyTxFeeOutputs(tx_data, {std_fee}, str_error));
    munit_assert_string_equal(str_error.c_str(), "tx decode failed");
    client->stop();
    return MUNIT_OK;
}

MunitResult test_xmr_rig_chain_scans(const MunitParameter params[], void *data)
{
    auto r = rig();
    if (!r) {
        return MUNIT_SKIP;
    }
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci);
    auto client = std::make_shared<bsx::xmr::DaemonClient>();
    munit_assert_int(0, ==, client->initialise(r->monerod.m_url_str, 64));
    bsx::xmr::Chain chain(ci, {client});
    munit_assert_int(0, ==, chain.start());
    const uint64_t tip = tipHeight(*r);
    chain.scanner().addWatch(lockWatch(w, 1, tip - 3, 1));
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (std::chrono::steady_clock::now() < deadline &&
           !(chain.scanner().atTip() && chain.chainHeight() == (int64_t)tip)) {
        chain.update(std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count());
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    munit_assert_true(chain.scanner().atTip());
    munit_assert_int64(chain.scanner().scannedHeight(), ==, (int64_t)tip);
    munit_assert_int64(chain.chainHeight(), ==, (int64_t)tip);
    chain.stop();
    return MUNIT_OK;
}

MunitResult test_xmr_rig_module_chain(const MunitParameter params[], void *data)
{
    auto r = rig();
    if (!r) {
        return MUNIT_SKIP;
    }
    const std::string dir = "/tmp/mbsx_unittests_xmr_rig_module";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    std::ofstream f(dir + "/config.json");
    f << "{\"chain\":\"regtest\",\"client\":\"test\","
         "\"coins\":{\"xmr\":{\"enabled\":true,\"monerod\":[{\"url\":\""
      << r->monerod.m_url_str << "\"}]}}}";
    f.close();
    bsx::BSXModule m;
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::REGTEST);
    m.m_bridge_enabled = false;
    writeGlueKey(dir);
    munit_assert_int(0, ==, m.initialise(/* start_thread */ false));

    bsx::xmr::FeeEstimate estimate;
    munit_assert_int(0, ==,
                     bsx::xmr::parseFeeEstimate(
                         estimate, r->monerod.call("get_fee_estimate", {{"grace_blocks", 10}})));
    const int64_t tip = (int64_t)tipHeight(*r);
    nlohmann::json coin;
    m.m_running = true;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (std::chrono::steady_clock::now() < deadline) {
        m.update();
        nlohmann::json info;
        munit_assert_int(0, ==, m.getInfo(info));
        coin = info["coins"]["XMR"];
        if (coin["chain_height"].get<int64_t>() == tip && coin.contains("fee_tier")) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    m.m_running = false;
    munit_assert_int64(coin["chain_height"].get<int64_t>(), ==, tip);
    munit_assert_int(coin["fee_tier"].get<int>(), ==, 1);
    munit_assert_uint64(coin["base_fee"].get<uint64_t>(), ==, estimate.fees[0]);
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_xmr_rig_lock_b_swept(const MunitParameter params[], void *data)
{
    auto r = rig();
    if (!r) {
        return MUNIT_SKIP;
    }
    const std::string dir = "/tmp/mbsx_unittests_xmr_rig_lock_b";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {r->monerod.m_url_str});
    munit_assert_int(0, ==, m.withViewKeyChain(bsx::Coins::XMR, [](bsx::ViewKeyChain &c) {
        auto &chain = dynamic_cast<bsx::xmr::Chain &>(c);
        chain.m_info_refresh_seconds = 1;
        chain.m_tx_refresh_seconds = 0;
        chain.m_cache_margin = 20;
        chain.scanner().m_tip_refresh_seconds = 1;
        chain.scanner().m_agreement_refresh_seconds = 1;
        return 0;
    }));
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);

    const auto pump = [&](const std::function<bool()> &done, int seconds) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
        while (std::chrono::steady_clock::now() < deadline) {
            m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &c) {
                c.update(m.getTime());
                return 0;
            });
            m.saveViewKeyChainCaches();
            checkViewKeyLocks(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return false;
    };
    munit_assert_true(pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) >= 0; }, 30));

    const nlohmann::json account = r->wallet.call("create_account");
    const uint32_t account_index = account["account_index"];
    std::vector<unsigned char> script_to;
    munit_assert_int(0, ==, ci.getScriptForAddress(script_to, account["address"]));
    const int64_t amount_to = 1500000000000;

    const auto sweep = [&](LeadingSwap &s, bsx::Action action, int tx_type, int end_state) {
        transfer(*r, {{{"address", addressOf(ci, s.lock_dest)}, {"amount", amount_to}}});
        mine(*r, 1);
        bsx::SwapTx lock_b;
        munit_assert_true(pump(
            [&] { return loadSwapTx(lock_b, m, s.info.m_swap_id, bsx::TxTypes::B_LOCK); }, 60));
        munit_assert_int(lock_b.m_state, ==, bsx::TxStates::IN_CHAIN);
        munit_assert_int(loadSwap(m, s.info.m_swap_id).m_state, ==,
                         bsx::SwapStates::SCRIPT_COIN_LOCKED);
        mine(*r, 2);
        munit_assert_true(pump(
            [&] {
                return loadSwap(m, s.info.m_swap_id).m_state ==
                       bsx::SwapStates::NOSCRIPT_COIN_LOCKED;
            },
            60));
        munit_assert_true(loadSwapTx(lock_b, m, s.info.m_swap_id, bsx::TxTypes::B_LOCK));
        munit_assert_int(lock_b.m_state, ==, bsx::TxStates::CONFIRMED);
        munit_assert_int64(lock_b.m_txout_value, ==, amount_to);
        munit_assert_true(hasAction(m, s.info.m_swap_id, bsx::ActionTypes::SEND_LOCK_TXA_RELEASE));

        action = recoverKbsf(m, s, end_state, action.m_action_type);
        // Spendable at depth 10
        mine(*r, 8);
        int rv = bsx::ReturnTypes::SUCCESS;
        bsx::SwapTx spend;
        auto mined_at = std::chrono::steady_clock::now();
        const bool removed = pump(
            [&] {
                rv = action.m_action_type == bsx::ActionTypes::SEND_LOCK_TXB_SPEND_TX
                         ? m.sendSwapLockBSpendTx(action)
                         : m.sendSwapLockBRefundTx(action);
                if (loadSwapTx(spend, m, s.info.m_swap_id, tx_type) &&
                    spend.m_state == bsx::TxStates::PUBLISHED &&
                    std::chrono::steady_clock::now() - mined_at > std::chrono::seconds(2)) {
                    mine(*r, 1);
                    mined_at = std::chrono::steady_clock::now();
                }
                return rv == bsx::ReturnTypes::REMOVE;
            },
            120);
        munit_assert_true(removed);
        munit_assert_true(loadSwapTx(spend, m, s.info.m_swap_id, tx_type));
        munit_assert_int(spend.m_state, ==, bsx::TxStates::CONFIRMED);
        r->wallet.call("refresh");
        const nlohmann::json in =
            r->wallet.call("get_transfer_by_txid", {{"txid", bsx::hex_str(spend.m_txid)},
                                                    {"account_index", account_index}});
        munit_assert_true(in["transfer"]["type"] == "in");
        munit_assert_uint64(in["transfer"]["amount"].get<uint64_t>() +
                                in["transfer"]["fee"].get<uint64_t>(),
                            ==, (uint64_t)amount_to);
        return spend;
    };

    LeadingSwap redeemed = saveLeadingSwap(m, ci, tipHeight(*r), amount_to, script_to);
    bsx::Action redeem;
    redeem.m_action_type = bsx::ActionTypes::SEND_LOCK_TXB_SPEND_TX;
    sweep(redeemed, redeem, bsx::TxTypes::B_LOCK_SPEND,
          bsx::SwapStates::NOSCRIPT_COIN_LOCK_RELEASED);
    munit_assert_int(loadSwap(m, redeemed.info.m_swap_id).m_state, ==, bsx::SwapStates::COMPLETED);
    munit_assert_true(hasAction(m, redeemed.info.m_swap_id, bsx::ActionTypes::DEACTIVATE_SWAP));

    LeadingSwap swiped = saveLeadingSwap(m, ci, tipHeight(*r), amount_to, script_to);
    bsx::Action mercy;
    mercy.m_action_type = bsx::ActionTypes::SEND_LOCK_TXB_REFUND_TX;
    sweep(swiped, mercy, bsx::TxTypes::B_LOCK_REFUND, bsx::SwapStates::FAILED_SWIPED_USING_MERCY);
    munit_assert_int(loadSwap(m, swiped.info.m_swap_id).m_state, ==,
                     bsx::SwapStates::FAILED_SWIPED_USED_MERCY);

    // The distribution below the margin was kept
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.openDB());
        std::map<int, std::vector<unsigned char>> caches;
        munit_assert_int(0, ==, m.loadChainCaches(caches));
        munit_assert_int(0, ==, m.closeDB());
        munit_assert_size(caches.count(bsx::Coins::XMR), ==, 1);
        munit_assert_size(caches[bsx::Coins::XMR].size(), >, 0);
    }
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static std::string moneroHex(const bsx::secure_bytes &key)
{
    return bsx::hex_str(std::vector<unsigned char>(key.rbegin(), key.rend()));
}

MunitResult test_xmr_rig_deposit_swept_back(const MunitParameter params[], void *data)
{
    auto r = rig();
    if (!r) {
        return MUNIT_SKIP;
    }
    const std::string dir = "/tmp/mbsx_unittests_xmr_rig_deposit";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {r->monerod.m_url_str});
    munit_assert_int(0, ==, m.withViewKeyChain(bsx::Coins::XMR, [](bsx::ViewKeyChain &c) {
        auto &chain = dynamic_cast<bsx::xmr::Chain &>(c);
        chain.m_info_refresh_seconds = 1;
        chain.m_tx_refresh_seconds = 0;
        chain.scanner().m_tip_refresh_seconds = 1;
        chain.scanner().m_agreement_refresh_seconds = 1;
        return 0;
    }));
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const auto pump = [&](const std::function<bool()> &done, int seconds) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
        while (std::chrono::steady_clock::now() < deadline) {
            m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &c) {
                c.update(m.getTime());
                return 0;
            });
            depositPass(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return false;
    };
    munit_assert_true(pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) >= 0; }, 30));

    const nlohmann::json account = r->wallet.call("create_account");
    const uint32_t account_index = account["account_index"];
    std::vector<unsigned char> refund_dest;
    munit_assert_int(0, ==, ci.getScriptForAddress(refund_dest, account["address"]));
    nlohmann::json jr;
    munit_assert_int(0, ==,
                     m.createDeposit(jr, xmrDepositOptions(m, ci, refund_dest, 1000000000000)));
    std::vector<unsigned char> deposit_id;
    munit_assert_int(0, ==, bsx::decode_hex(deposit_id, jr["deposit_id"].get<std::string>()));
    const std::string deposit_address = jr["address"];
    bsx::DepositInfo deposit = loadDeposit(m, deposit_id);

    transfer(*r, {{{"address", deposit_address}, {"amount", deposit.m_amount_due}}});
    mine(*r, 1);
    munit_assert_true(
        pump([&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::SEEN; }, 60));
    mine(*r, 9);
    munit_assert_true(pump(
        [&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::RECEIVED; }, 60));
    munit_assert_int64(loadDeposit(m, deposit_id).m_received, ==, deposit.m_amount_due);

    jr = nlohmann::json::object();
    munit_assert_int(0, ==, m.cancelDeposit(jr, deposit_id));
    auto mined_at = std::chrono::steady_clock::now();
    munit_assert_true(pump(
        [&] {
            const int state = loadDeposit(m, deposit_id).m_state;
            if (state == bsx::DepositStates::SWEEPING &&
                std::chrono::steady_clock::now() - mined_at > std::chrono::seconds(2)) {
                mine(*r, 1);
                mined_at = std::chrono::steady_clock::now();
            }
            return state == bsx::DepositStates::SWEPT;
        },
        120));
    deposit = loadDeposit(m, deposit_id);
    bsx::xmr::Tx sweep;
    munit_assert_int(0, ==, ci.parseTx(sweep, deposit.m_sweep_tx));
    r->wallet.call("refresh");
    const nlohmann::json balance =
        r->wallet.call("get_balance", {{"account_index", account_index}});
    munit_assert_uint64(balance["balance"].get<uint64_t>() + sweep.fee, ==,
                        (uint64_t)deposit.m_amount_due);

    // wallet2 takes the keys only for their address, and checks the view key is the spend key's
    // before it fails for want of a seed language, which keys alone don't set
    const auto keys = depositKeys(m, deposit);
    r->wallet.call("generate_from_keys",
                   {{"filename", strprintf("mbsx_deposit_%s", bsx::hex_str(deposit_id))},
                    {"address", deposit_address},
                    {"spendkey", moneroHex(keys.first)},
                    {"viewkey", moneroHex(keys.second)},
                    {"password", ""}});
    const nlohmann::json seed =
        r->wallet.post("/json_rpc", {{"jsonrpc", "2.0"},
                                     {"id", "0"},
                                     {"method", "query_key"},
                                     {"params", {{"key_type", "mnemonic"}}}});
    munit_assert_true(seed["error"]["message"] == "Failed to get seed.");
    r->wallet.call("open_wallet", {{"filename", "rig"}, {"password", ""}});
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_xmr_rig_reserve_proof_checked(const MunitParameter params[], void *data)
{
    auto r = rig();
    if (!r) {
        return MUNIT_SKIP;
    }
    const std::string dir = "/tmp/mbsx_unittests_xmr_rig_reserve_proof";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {r->monerod.m_url_str});
    munit_assert_int(0, ==, m.withViewKeyChain(bsx::Coins::XMR, [](bsx::ViewKeyChain &c) {
        auto &chain = dynamic_cast<bsx::xmr::Chain &>(c);
        chain.m_info_refresh_seconds = 1;
        chain.m_tx_refresh_seconds = 0;
        chain.scanner().m_tip_refresh_seconds = 1;
        chain.scanner().m_agreement_refresh_seconds = 1;
        return 0;
    }));
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const auto pump = [&](const std::function<bool()> &done, int seconds) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
        while (std::chrono::steady_clock::now() < deadline) {
            m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &c) {
                c.update(m.getTime());
                return 0;
            });
            depositPass(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return false;
    };
    munit_assert_true(pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) >= 0; }, 30));

    const nlohmann::json account = r->wallet.call("create_account");
    std::vector<unsigned char> refund_dest;
    munit_assert_int(0, ==, ci.getScriptForAddress(refund_dest, account["address"]));
    nlohmann::json jr;
    munit_assert_int(0, ==,
                     m.createDeposit(jr, xmrDepositOptions(m, ci, refund_dest, 1000000000000)));
    std::vector<unsigned char> deposit_id;
    munit_assert_int(0, ==, bsx::decode_hex(deposit_id, jr["deposit_id"].get<std::string>()));
    const std::string deposit_address = jr["address"];
    bsx::DepositInfo deposit = loadDeposit(m, deposit_id);
    const int64_t half = deposit.m_amount_due / 2;
    transfer(*r, {{{"address", deposit_address}, {"amount", half}}});
    mine(*r, 1);
    transfer(*r, {{{"address", deposit_address}, {"amount", deposit.m_amount_due - half}}});
    mine(*r, 10);
    munit_assert_true(pump(
        [&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::RECEIVED; }, 60));
    deposit = loadDeposit(m, deposit_id);
    int64_t watched_id{0};
    munit_assert_int(0, ==, depositViewKeyIdOf(m, watched_id, deposit_id));
    std::vector<bsx::DepositUtxo> confirmed;
    m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
        for (const auto &output : chain.outputs(watched_id)) {
            bsx::DepositUtxo utxo;
            utxo.m_txid = output.m_txid;
            utxo.m_vout = output.m_index;
            utxo.m_value = (int64_t)output.m_amount;
            utxo.m_height = (int)output.m_height;
            confirmed.push_back(utxo);
        }
        return 0;
    });
    munit_assert_size(confirmed.size(), ==, 2);

    bsx::SwapOptions options;
    int64_t total{0};
    munit_assert_int(0, ==, m.viewKeyDepositRequest(options, total, deposit, confirmed));
    // The glue holds a spend-all request's rate within ten times of bsx's own estimate
    const uint64_t estimate = r->monerod.call("get_fee_estimate")["fees"][0].get<uint64_t>() * 1000;
    munit_assert_int64(options.m_fee_rate_from, >=, (int64_t)(estimate / 10));
    munit_assert_int64(options.m_fee_rate_from, <=, (int64_t)(estimate * 10));
    bsx::npb::SwapRequest sr;
    sr.protocol_version = MBSX_PROTOCOL_VERSION;
    sr.coin_type_from = bsx::Coins::XMR;
    sr.coin_type_to = bsx::Coins::LTC;
    sr.amount_from = options.m_amount_from;
    sr.min_amount_to = options.m_amount_to;
    sr.expire_at = 1800003600;
    sr.spend_all = 1;
    sr.fee_rate_from = options.m_fee_rate_from;
    std::string str_error;
    munit_assert_int(0, ==, m.proveViewKeyRequest(sr, options, str_error));

    const auto check = [&](const bsx::npb::SwapRequest &request) {
        unsigned char commitment[32];
        std::vector<unsigned char> app_pkh;
        munit_assert_int(0, ==, m.getIdentityPkh(app_pkh));
        munit_assert_int(
            0, ==, request.ownershipCommitment(commitment, m.m_settings.m_bridge_pubkey, app_pkh));
        return r->wallet.call(
            "check_reserve_proof",
            {{"address", std::string(sr.address_from.begin(), sr.address_from.end())},
             {"message", bsx::hex_str(commitment, 32)},
             {"signature", std::string(sr.ownership_proof.begin(), sr.ownership_proof.end())}});
    };
    nlohmann::json checked = check(sr);
    munit_assert_true(checked["good"].get<bool>());
    munit_assert_uint64(checked["total"].get<uint64_t>(), ==, (uint64_t)deposit.m_amount_due);
    munit_assert_uint64(checked["spent"].get<uint64_t>(), ==, 0);
    bsx::npb::SwapRequest other = sr;
    other.amount_from += 1;
    munit_assert_false(check(other)["good"].get<bool>());

    // Swept back, the same proof shows its outputs spent
    jr = nlohmann::json::object();
    munit_assert_int(0, ==, m.cancelDeposit(jr, deposit_id));
    auto mined_at = std::chrono::steady_clock::now();
    munit_assert_true(pump(
        [&] {
            const int state = loadDeposit(m, deposit_id).m_state;
            if (state == bsx::DepositStates::SWEEPING &&
                std::chrono::steady_clock::now() - mined_at > std::chrono::seconds(2)) {
                mine(*r, 1);
                mined_at = std::chrono::steady_clock::now();
            }
            return state == bsx::DepositStates::SWEPT;
        },
        120));
    checked = check(sr);
    munit_assert_true(checked["good"].get<bool>());
    munit_assert_uint64(checked["spent"].get<uint64_t>(), ==, (uint64_t)deposit.m_amount_due);
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"xmr_rig_matches_monerod", test_xmr_rig_matches_monerod, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_rig_scanner_finds_lock_b", test_xmr_rig_scanner_finds_lock_b, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_rig_fees_match_wallet2", test_xmr_rig_fees_match_wallet2, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_rig_ring_for_wallet_output", test_xmr_rig_ring_for_wallet_output, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_rig_spends_accepted", test_xmr_rig_spends_accepted, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_rig_fee_outputs_paid", test_xmr_rig_fee_outputs_paid, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_rig_chain_scans", test_xmr_rig_chain_scans, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_rig_module_chain", test_xmr_rig_module_chain, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_rig_lock_b_swept", test_xmr_rig_lock_b_swept, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_rig_deposit_swept_back", test_xmr_rig_deposit_swept_back, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_rig_reserve_proof_checked", test_xmr_rig_reserve_proof_checked, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_xmr_rig_tests() { return tests; }
