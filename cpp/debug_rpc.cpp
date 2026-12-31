/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

// The debug rpc protocol BSXStandalone speaks, so test_glueserver.py can drive a
// module hosted in an app exactly as it drives the standalone binary.  Running
// inside the host is the point: the standalone has no js, so neither the debug
// wallet's key callback nor the host wallet's signing callback is reachable
// there, and a green run against it says nothing about either.
//
// Excluded from release builds at the source list, not merely disabled - see
// BSX_DEBUG_RPC in CMakeLists.txt.  Binds loopback only; adb forward reaches it
// and the network does not.

#include "debug_rpc.h"

#include "BSXModule.h"
#include "arith_uint256.h"
#include "coins/types.h"
#include "messages_npb.h"
#include "smsg.h"
#include "uint256.h"
#include "util/json.h"
#include "util/log.h"
#ifndef __EMSCRIPTEN__
#include "util/rpc.h"
#endif
#include "util/str.h"
#include "util/strencodings.h"
#include "util/tinyformat.h"
#include "wallet/base_wallet.h"

#include <contrib/nlohmann/json.hpp>
#include <cstdio>
#include <cstring>

using json = nlohmann::json;

namespace bsx {

int process_rpc_message(bsx::BSXModule &module, std::vector<unsigned char> &msg_buffer,
                        std::string &str_response)
{
    json jbody;
    try {
        jbody = json::parse(msg_buffer.data(), msg_buffer.data() + msg_buffer.size());
    } catch (json::parse_error &ex) {
        LOGW("rpc: JSON parse error: %s", ex.what());
        LOGD("body: %s", bsx::hex_str(msg_buffer).c_str());
        return 4;
    }
    std::string method = jbody["method"].get<std::string>();
    json &jparams = jbody["params"];

    if (method == "ping") {
        str_response = "{\"result\":\"pong\"}";
        return 0;
    } else if (method == "getinfo") {
        nlohmann::json j_info, j_result;
        int rv = module.getInfo(j_info);
        if (rv == 0) {
            j_result["result"] = j_info;
        } else {
            j_result["error"] = bsx::json_error(j_info, "getInfo failed");
        }
        str_response = j_result.dump();
        return 0;
    } else if (method == "getmemstats") {
        nlohmann::json j_stats, j_result;
        int rv = module.getMemStats(j_stats);
        if (rv == 0) {
            j_result["result"] = j_stats;
        } else {
            j_result["error"] = "getMemStats failed";
        }
        str_response = j_result.dump();
        return 0;
    } else if (method == "setdebugflag") {

        std::vector<unsigned char> request_id, swap_id;
        if (jparams.contains("request_id") && jparams.contains("swap_id")) {
            str_response = "{\"error\":\"request_id and swap_id parameter found\"}";
            return 0;
        } else if (jparams.contains("request_id")) {
            std::string id_hex = jparams["request_id"].get<std::string>();
            if (0 != bsx::decode_hex(request_id, id_hex)) {
                return 3;
            }
        } else if (jparams.contains("swap_id")) {
            std::string id_hex = jparams["swap_id"].get<std::string>();
            if (0 != bsx::decode_hex(swap_id, id_hex)) {
                return 3;
            }
        } else {
            str_response = "{\"error\":\"request_id and swap_id parameter not found\"}";
            return 0;
        }

        if (!jparams.contains("flag")) {
            str_response = "{\"error\":\"flag parameter not found\"}";
            return 0;
        }
        int flag = jparams["flag"].get<int>();
        int rv{1};
        {
            // The db handle is shared with the main loop thread, which opens it
            // under this lock.
            BSX_SCOPED_LOCK lock(module.m_mtx_db);
            module.openDB();
            if (request_id.size()) {
                rv = module.setDebugFlag(bsx::Concepts::SWAP_REQUEST, request_id, flag);
            } else if (swap_id.size()) {
                rv = module.setDebugFlag(bsx::Concepts::SWAP, swap_id, flag);
            }
            module.closeDB();
        }
        if (rv != 0) {
            str_response = strprintf("{\"error\":\"failed\",\"code\":%d}", rv);
            return 4;
        }
        str_response = "{\"result\":\"success\"}";
        return 0;
    } else if (method == "reset") {
        nlohmann::json jr;
        int rv = module.resetState(jr);
        if (rv != 0) {
            str_response =
                strprintf("{\"error\":%s}", nlohmann::json(bsx::json_error(jr, "failed")).dump());
            return 4;
        }
        str_response = strprintf("{\"result\":%s}", jr.dump());
        return 0;
    } else if (method == "addcacert") {
        if (!jparams.contains("pem")) {
            str_response = "{\"error\":\"pem parameter not found\"}";
            return 0;
        }
        const std::string pem = jparams["pem"].get<std::string>();
        const std::string label = jparams.value("label", "");
        // No host means an anchor for every server, which is how the built in
        // roots behave; a host narrows it to that one.
        const std::string host = jparams.value("host", "");
        const uint16_t port = jparams.value("port", 0);

        const int add_rv = module.addCaCert(label, host, port, pem);
        if (2 == add_rv) {
            str_response = "{\"error\":\"not a valid certificate\"}";
            return 0;
        }
        if (0 != add_rv) {
            str_response = "{\"error\":\"could not store the certificate\"}";
            return 4;
        }
        str_response = "{\"result\":\"added\"}";
        return 0;
    } else if (method == "listcacerts") {
        nlohmann::json jc;
        if (0 != module.listCaCerts(jc)) {
            str_response = "{\"error\":\"could not list the certificates\"}";
            return 4;
        }
        str_response = strprintf("{\"result\":%s}", jc.dump());
        return 0;
    } else if (method == "removecacert") {
        if (!jparams.contains("id")) {
            str_response = "{\"error\":\"id parameter not found\"}";
            return 0;
        }
        const int rv = module.removeCaCert(jparams["id"].get<int64_t>());
        if (2 == rv) {
            str_response = "{\"error\":\"no such certificate\"}";
            return 0;
        }
        if (0 != rv) {
            str_response = "{\"error\":\"could not remove the certificate\"}";
            return 4;
        }
        str_response = "{\"result\":\"removed\"}";
        return 0;
    } else if (method == "getrequestinfo") {
        if (!jparams.contains("request_id")) {
            str_response = "{\"error\":\"request_id parameter not found\"}";
            return 0;
        }
        std::string request_id_hex = jparams["request_id"].get<std::string>();
        std::vector<unsigned char> request_id;
        if (0 != bsx::decode_hex(request_id, request_id_hex)) {
            return 3;
        }

        nlohmann::json sri;
        int rv = module.getSwapRequestInfo(sri, request_id);
        if (rv != 0) {
            str_response =
                strprintf("{\"error\":%s}",
                          nlohmann::json(bsx::json_error(sri, "getSwapRequestInfo failed")).dump());
            return 4;
        }
        std::string json_str = sri.dump();
        str_response = strprintf("{\"result\":%s}", json_str);
        return 0;
    } else if (method == "requestswaprecovery") {
        std::string str_error;
        if (0 != module.requestSwapRecovery(str_error)) {
            nlohmann::json jr;
            jr["error"] = str_error;
            str_response = jr.dump();
            return 0;
        }
        str_response = "{\"result\":true}";
        return 0;
    } else if (method == "revokerequest") {
        if (!jparams.contains("request_id")) {
            str_response = "{\"error\":\"request_id parameter not found\"}";
            return 0;
        }
        std::string request_id_hex = jparams["request_id"].get<std::string>();
        std::vector<unsigned char> request_id;
        if (0 != bsx::decode_hex(request_id, request_id_hex)) {
            return 3;
        }

        int rv = module.revokeSwapRequest(request_id);
        if (rv != 0) {
            str_response = strprintf("{\"error\":\"revokeSwapRequest failed: %d\"}", rv);
            return 0;
        }
        str_response = "{\"result\":true}";
        return 0;
    } else if (method == "rescandeposits") {
        if (!jparams.contains("coin")) {
            str_response = "{\"error\":\"coin parameter not found\"}";
            return 0;
        }
        const int coin_type = module.coinTypeFromTicker(jparams["coin"].get<std::string>().c_str());
        const int64_t from_height =
            jparams.contains("height") ? jparams["height"].get<int64_t>() : -1;
        const std::string from_date =
            jparams.contains("date") ? jparams["date"].get<std::string>() : "";
        const int rv = module.rescanDepositChain(coin_type, from_height, from_date);
        if (2 == rv) {
            str_response = "{\"error\":\"a scan is already running\"}";
            return 0;
        }
        if (3 == rv) {
            str_response = "{\"error\":\"the coin's scan needs a height or a date\"}";
            return 0;
        }
        if (4 == rv) {
            str_response = "{\"error\":\"the date is unreadable or in the future\"}";
            return 0;
        }
        if (0 != rv) {
            str_response = "{\"error\":\"no native wallet for the coin\"}";
            return 0;
        }
        str_response = "{\"result\":\"scanning\"}";
        return 0;
    } else if (method == "listdeposits") {
        nlohmann::json jr;
        if (0 != module.listDeposits(jr)) {
            str_response = "{\"error\":\"listDeposits failed\"}";
            return 0;
        }
        str_response = strprintf("{\"result\":%s}", jr.dump());
        return 0;
    } else if (method == "getmnemonic") {
        const std::string password = jparams.contains("password")
                                         ? jparams["password"].get<std::string>()
                                         : std::string(BSXModule::SEED_PASSWORD);
        SecureString mnemonic, passphrase;
        std::string birthday;
        const int rv = module.getMnemonic(mnemonic, passphrase, birthday,
                                          SecureString(password.begin(), password.end()));
        if (2 == rv) {
            str_response = "{\"error\":\"no phrase is stored\"}";
            return 0;
        }
        if (3 == rv) {
            str_response = "{\"error\":\"the password does not open the phrase\"}";
            return 0;
        }
        if (0 != rv) {
            str_response = "{\"error\":\"getMnemonic failed\"}";
            return 0;
        }
        nlohmann::json jr;
        jr["mnemonic"] = std::string(mnemonic.begin(), mnemonic.end());
        jr["birthday"] = birthday;
        jr["passphrase"] = std::string(passphrase.begin(), passphrase.end());
        str_response = strprintf("{\"result\":%s}", jr.dump());
        return 0;
    } else if (method == "createdeposit") {
        bsx::DepositOptions options;
        options.m_coin_from = jparams["coin_from"].get<int>();
        options.m_coin_to = jparams["coin_to"].get<int>();
        options.m_amount_from = jparams["amount_from"].get<int64_t>();
        options.m_min_amount_to = jparams["min_amount_to"].get<int64_t>();
        options.m_refund_address = jparams["refund_address"].get<std::string>();
        options.m_address_to = jparams["address_to"].get<std::string>();
        options.m_referrer = jparams.value("referrer", "");
        options.m_min_reputation = jparams.value("min_reputation", options.m_min_reputation);
        options.m_min_lock_time = jparams.value("min_lock_time", options.m_min_lock_time);
        nlohmann::json jr;
        if (0 != module.createDeposit(jr, options)) {
            str_response = strprintf(
                "{\"error\":%s}", nlohmann::json(jr.value("error", "createDeposit failed")).dump());
            return 0;
        }
        str_response = strprintf("{\"result\":%s}", jr.dump());
        return 0;
    } else if (method == "canceldeposit") {
        if (!jparams.contains("deposit_id")) {
            str_response = "{\"error\":\"deposit_id parameter not found\"}";
            return 0;
        }
        std::vector<unsigned char> deposit_id;
        if (0 != bsx::decode_hex(deposit_id, jparams["deposit_id"].get<std::string>())) {
            return 3;
        }
        nlohmann::json jr;
        if (0 != module.cancelDeposit(jr, deposit_id)) {
            str_response = strprintf(
                "{\"error\":%s}", nlohmann::json(jr.value("error", "cancelDeposit failed")).dump());
            return 0;
        }
        str_response = strprintf("{\"result\":%s}", jr.dump());
        return 0;
    } else if (method == "paydepositfromwallet") {
        if (!jparams.contains("deposit_id")) {
            str_response = "{\"error\":\"deposit_id parameter not found\"}";
            return 0;
        }
        std::vector<unsigned char> deposit_id;
        if (0 != bsx::decode_hex(deposit_id, jparams["deposit_id"].get<std::string>())) {
            return 3;
        }
        nlohmann::json jr;
        if (0 != module.payDepositFromWallet(jr, deposit_id, jparams.value("dry_run", false))) {
            str_response =
                strprintf("{\"error\":%s}",
                          nlohmann::json(jr.value("error", "payDepositFromWallet failed")).dump());
            return 0;
        }
        str_response = strprintf("{\"result\":%s}", jr.dump());
        return 0;
    } else if (method == "requestdepositagain" || method == "setdepositrefundaddress") {
        const bool again = method == "requestdepositagain";
        if (!jparams.contains("deposit_id") ||
            !jparams.contains(again ? "min_amount_to" : "address")) {
            str_response = "{\"error\":\"deposit_id or a value parameter not found\"}";
            return 0;
        }
        std::vector<unsigned char> deposit_id;
        if (0 != bsx::decode_hex(deposit_id, jparams["deposit_id"].get<std::string>())) {
            return 3;
        }
        nlohmann::json jr;
        int rv{0};
        if (again) {
            const int coin_to =
                jparams.contains("coin_to")
                    ? module.coinTypeFromTicker(jparams["coin_to"].get<std::string>().c_str())
                    : 0;
            rv = module.requestDepositAgain(jr, deposit_id, jparams["min_amount_to"].get<int64_t>(),
                                            coin_to, jparams.value("address_to", ""));
        } else {
            rv = module.setDepositRefundAddress(jr, deposit_id,
                                                jparams["address"].get<std::string>());
        }
        if (rv != 0) {
            str_response = strprintf("{\"error\":%s}",
                                     nlohmann::json(jr.value("error", method + " failed")).dump());
            return 0;
        }
        str_response = strprintf("{\"result\":%s}", jr.dump());
        return 0;
    } else if (method == "listwalletlocks") {
        bool unreleased_only = true;
        if (jparams.contains("unreleased_only")) {
            unreleased_only = jparams["unreleased_only"].get<bool>();
        }
        nlohmann::json j;
        if (0 != module.listWalletLocks(j, unreleased_only)) {
            return 4;
        }
        std::string json_str = j.dump();
        str_response = strprintf("{\"result\":%s}", json_str);
        return 0;
    } else if (method == "getswapinfo") {
        if (!jparams.contains("swap_id")) {
            str_response = "{\"error\":\"swap_id parameter not found\"}";
            return 0;
        }
        std::string swap_id_hex = jparams["swap_id"].get<std::string>();
        std::vector<unsigned char> swap_id;
        if (0 != bsx::decode_hex(swap_id, swap_id_hex)) {
            return 3;
        }

        nlohmann::json si;
        int rv = module.getSwapInfo(si, swap_id, true);
        if (rv != 0) {
            return 4;
        }
        std::string json_str = si.dump();
        str_response = strprintf("{\"result\":%s}", json_str);
        return 0;
    } else if (method == "getbalance") {
        if (!jparams.contains("coin")) {
            str_response = "{\"error\":\"coin parameter not found\"}";
            return 0;
        }
        const int coin_type = Coins::from_str(jparams["coin"].get<std::string>().c_str());
        auto w = module.wallet(coin_type);
        if (!w) {
            str_response = "{\"error\":\"no wallet for coin\"}";
            return 0;
        }
        int64_t balance{0};
        if (0 != w->getBalance(balance)) {
            str_response = "{\"error\":\"balance not available\"}";
            return 0;
        }
        // As a string: the value is 64 bit and json numbers are not.
        str_response = strprintf("{\"result\":{\"balance\":\"%ld\"}}", (long)balance);
        return 0;
    } else if (method == "getbalances") {
        nlohmann::json jr;
        if (0 != module.getBalances(jr)) {
            str_response = strprintf(
                "{\"error\":%s}", nlohmann::json(jr.value("error", "getBalances failed")).dump());
            return 0;
        }
        str_response = strprintf("{\"result\":%s}", jr.dump());
        return 0;
    } else if (method == "getreceiveaddress") {
        if (!jparams.contains("coin")) {
            str_response = "{\"error\":\"coin parameter not found\"}";
            return 0;
        }
        const int coin_type = Coins::from_str(jparams["coin"].get<std::string>().c_str());
        nlohmann::json jr;
        if (0 != module.getReceiveAddress(jr, coin_type, jparams.value("new_address", false))) {
            str_response =
                strprintf("{\"error\":%s}",
                          nlohmann::json(jr.value("error", "getReceiveAddress failed")).dump());
            return 0;
        }
        str_response = strprintf("{\"result\":%s}", jr.dump());
        return 0;
    } else if (method == "initswap") {
        bsx::SwapOptions swap_options;
        swap_options.m_coin_from = jparams["coin_from"].get<int>();
        swap_options.m_coin_to = jparams["coin_to"].get<int>();
        swap_options.m_amount_from = jparams["amount_from"].get<int64_t>();
        swap_options.m_amount_to = jparams["amount_to"].get<int64_t>();
        swap_options.m_address_to = jparams["address_to"].get<std::string>();
        swap_options.m_referrer = jparams.value("referrer", "");
        swap_options.m_min_reputation =
            jparams.value("min_reputation", swap_options.m_min_reputation);
        swap_options.m_min_lock_time = jparams.value("min_lock_time", swap_options.m_min_lock_time);

        auto ci_from = module.ci(swap_options.m_coin_from);

        int64_t inputs_amount_total{0};
        if (jparams.contains("outputs")) {
            for (const auto &jstr : jparams["outputs"]) {
                bsx::SwapInput prevout;
                std::string outputs_hex = jstr.get<std::string>();
                std::vector<unsigned char> output_bytes;
                if (0 != bsx::decode_hex(output_bytes, outputs_hex)) {
                    return 3;
                }

                prevout.m_outpoint = ci_from->getOutpoint();
                int rv = prevout.m_outpoint->from_bytes(output_bytes.data(), output_bytes.size());
                if (rv <= 0) {
                    return 3;
                }

                size_t o = rv;
                prevout.m_output = ci_from->getOutput();
                rv = prevout.m_output->from_bytes(output_bytes.data() + o, output_bytes.size() - o);
                if (rv <= 0) {
                    return 3;
                }
                inputs_amount_total += prevout.m_output->value();
                swap_options.m_outputs_from.push_back(std::move(prevout));
            }
        }

        if (inputs_amount_total < swap_options.m_amount_from) {
            LOGI("requestSwap - Not enough funds.");
            str_response =
                strprintf("{\"error\":\"Not enough funds: inputs %ld < amount_from %ld\"}",
                          (long)inputs_amount_total, (long)swap_options.m_amount_from);
            return 1;
        }

        if (jparams.contains("output_keys")) {
            for (const auto &jkey : jparams["output_keys"]) {
                std::string key_hex = jkey.get<std::string>();
                std::vector<unsigned char> key_bytes;
                if (0 != bsx::decode_hex(key_bytes, key_hex)) {
                    return 3;
                }
                if (key_bytes.size() != 32) {
                    return 3;
                }
                int rv = module.storeKey(key_bytes);
                if (rv != 0) {
                    LOGW("storeKey failed.");
                    // return 3;
                }
            }
        }

        bsx::SwapRequestReturn srr;
        int rv = module.requestSwap(swap_options, srr);
        if (rv != 0) {
            str_response = strprintf("{\"error\":\"%s\"}", srr.m_str_error);
            return 1;
        }
        str_response = strprintf("{\"result\":{\"request_id\":\"%s\"}}",
                                 bsx::hex_str(srr.m_request_id, sizeof(srr.m_request_id)));

        return 0;
    } else if (method == "acceptoffer") {
        if (!jparams.contains("offer_id")) {
            str_response = "{\"error\":\"offer_id parameter not found\"}";
            return 0;
        }
        std::string offer_id_hex = jparams["offer_id"].get<std::string>();
        std::vector<unsigned char> offer_id;
        if (0 != bsx::decode_hex(offer_id, offer_id_hex)) {
            return 3;
        }

        nlohmann::json ai;
        int rv = module.acceptOffer(ai, offer_id);
        if (rv != 0) {
            str_response = strprintf("{\"error\":%s}",
                                     nlohmann::json(bsx::json_error(ai, "accept failed")).dump());
            return 0;
        }
        str_response = strprintf("{\"result\":%s}", ai.dump());
        return 0;
    } else {
        LOGW("rpc: method not found: %s", method.c_str());
        return 2;
    }

    return 1;
}

void answer_rpc_message(BSXModule &module, std::vector<unsigned char> &msg_buffer,
                        std::string &str_response)
{
    int rv;
    try {
        str_response.clear();
        rv = process_rpc_message(module, msg_buffer, str_response);
    } catch (const std::exception &e) {
        LOGE("process_rpc_message failed: %s", e.what());
        rv = 1;
    }
    if (rv != 0 && str_response.empty()) {
        std::string str_error;
        if (rv == 2) {
            str_error = "Unknown method";
        } else if (rv == 3) {
            str_error = "Malformed message";
        } else {
            str_error = strprintf("Unknown %d", rv);
        }
        str_response = strprintf("{\"error\":\"%s\"}", str_error);
    }
}

#ifndef __EMSCRIPTEN__
const static size_t max_rpc_message_size = 64000;
const static size_t max_buffer_size = max_rpc_message_size * 2;

int parse_rpc_buffer(std::vector<unsigned char> &rpc_buffer, size_t &bc,
                     std::vector<unsigned char> &msg_buffer)
{
    const char *clen = "Content-Length:";
    const char *tag_end = "\r\n";
    const char *body_sep = "\r\n\r\n";

    size_t data_len = rpc_buffer.size();
    const char *clen_start = bsx::strnistr((char *)rpc_buffer.data() + bc, clen, data_len - bc);
    if (!clen_start) {
        return 1;
    }
    bc = clen_start - (char *)rpc_buffer.data();
    data_len = rpc_buffer.size();
    const char *clen_end = bsx::strnstr(clen_start + 15, tag_end, data_len - (bc + 15));
    if (!clen_end) {
        return 1;
    }

    const std::string_view value(clen_start + 15, clen_end - (clen_start + 15));
    const size_t content_len = ToIntegral<size_t>(TrimStringView(value)).value_or(0);

    size_t content_len_end_index = clen_end - (char *)rpc_buffer.data();
    if (content_len <= 0 || content_len > max_rpc_message_size) {
        LOGW("Invalid content length found %zu, skipping.", content_len);
        bc = content_len_end_index;
        return 2; // retry
    }

    if (rpc_buffer.size() - content_len_end_index < content_len) {
        // Wait for next chunk to be added to rpc_buffer
        return 1;
    }
    const char *body_tag_start = bsx::strnstr((char *)rpc_buffer.data() + content_len_end_index,
                                              body_sep, data_len - content_len_end_index);
    if (!body_tag_start) {
        return 1;
    }
    size_t body_start_index = (body_tag_start - (char *)rpc_buffer.data()) + 4;
    if (rpc_buffer.size() - body_start_index < content_len) {
        // Wait for next chunk to be added to rpc_buffer
        return 1;
    }
    msg_buffer.resize(content_len);
    if (content_len) {
        memcpy(msg_buffer.data(), rpc_buffer.data() + body_start_index, content_len);
    }
    rpc_buffer.erase(rpc_buffer.begin(), rpc_buffer.begin() + body_start_index + content_len);
    bc = 0;

    return 0;
}

void DebugRpcServer::loop(size_t port)
{
    dc::tcp_server server("127.0.0.1", port);

    if (!server.listen()) {
        LOGE("Failed to start debug rpc server on port: %zu", port);
        return;
    }

    LOGI("Started debug RPC server on port: %zu", port);
    while (m_running && server.is_active()) {
        dc::conn_info client;
        if (server.try_accept(client, 1000) != dc::RET_ACCEPT_SUCCESS) {
            // printf("Waiting client to connect...\n");
            // std::this_thread::sleep_for(std::chrono::milliseconds(500));
            continue;
        }
        LOGI("New client connected: (socket: %d) %s:%" PRIu16, (int)client.socket_id,
             client.address.c_str(), client.port);

        const size_t BUF_SIZE = 4096;
        uint8_t buffer[BUF_SIZE];
        std::string str_response;
        int rv;

        std::vector<unsigned char> rpc_buffer, msg_buffer;
        size_t bc{0};
        while (m_running && server.is_active()) {
            size_t buf_size = BUF_SIZE;
            dc::ret_recv res =
                server.try_recv(client.socket_id, buffer, &buf_size, 1000 /* timeout */);

            if (res == dc::RET_RECV_SUCCESS) {
                size_t rpc_buffer_len = rpc_buffer.size();
                if (rpc_buffer_len + buf_size > max_buffer_size) {
                    size_t drop_bytes = rpc_buffer_len + buf_size - max_buffer_size;
                    LOGW("RPC buffer dropping %zu bytes.", drop_bytes);
                    rpc_buffer.erase(rpc_buffer.begin(), rpc_buffer.begin() + drop_bytes);
                    if (bc > drop_bytes) {
                        bc -= drop_bytes;
                    } else {
                        bc = 0;
                    }
                    rpc_buffer_len = rpc_buffer.size();
                }
                rpc_buffer.resize(rpc_buffer_len + buf_size);
                if (buf_size) {
                    memcpy(rpc_buffer.data() + rpc_buffer_len, buffer, buf_size);
                }
                do {
                    rv = parse_rpc_buffer(rpc_buffer, bc, msg_buffer);
                } while (rv == 2);
                if (rv == 1) {
                    continue;
                }

                answer_rpc_message(*m_module, msg_buffer, str_response);
                std::string str_send = strprintf("HTTP/1.0 200 OK\r\nContent-type: "
                                                 "text/json\r\nContent-length: %d\r\n\r\n%s",
                                                 str_response.size(), str_response);

                rv = server.send(client.socket_id, (unsigned char *)str_send.data(),
                                 str_send.size());
                if (rv == dc::RET_SEND_FAIL) {
                    LOGW("Failed to send rpc message");
                    continue;
                }
            } else if (res == dc::RET_RECV_CLOSED) {
                break;
            } else if (res == dc::RET_RECV_FAIL) {
                LOGW("Debug rpc: failed to read from client %d",
                     static_cast<int>(client.socket_id));
                break;
            }
        }
    }

    server.close();
}
int DebugRpcServer::start(size_t port)
{
    if (m_running) {
        return 1;
    }
    m_running = true;
    m_thread = std::thread([this, port]() { loop(port); });
    return 0;
}

void DebugRpcServer::stop()
{
    if (!m_running) {
        return;
    }
    m_running = false;
    if (m_thread.joinable()) {
        m_thread.join();
    }
}
#endif

} // namespace bsx
