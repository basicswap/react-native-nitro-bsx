/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "../glue_config.h"
#include "BSXModule.h"
#include "coins/interface.h"
#include "crypto/extkey.h"
#include "electrum.h"
#include "messages_npb.h"
#include "util/log.h"
#include "util/mutex.h"
#include "util/str.h"
#include "version.h"
#include "wallet/base_wallet.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iterator>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

// Accepts any number of connections and discards what they send, so every
// coin's electrum client stays live without a real server.
class SilentServer {
  public:
    int start()
    {
        m_listen = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t len = sizeof(addr);
        if (m_listen < 0 || 0 != bind(m_listen, (sockaddr *)&addr, sizeof(addr)) ||
            0 != listen(m_listen, 64) || 0 != getsockname(m_listen, (sockaddr *)&addr, &len)) {
            return 0;
        }
        std::thread(&SilentServer::run, this).detach();
        return ntohs(addr.sin_port);
    }

  private:
    void run()
    {
        std::vector<pollfd> fds{{m_listen, POLLIN, 0}};
        unsigned char buf[4096];
        for (;;) {
            if (poll(fds.data(), fds.size(), -1) < 0) {
                continue;
            }
            for (size_t i = fds.size(); i-- > 1;) {
                if (fds[i].revents && read(fds[i].fd, buf, sizeof(buf)) <= 0) {
                    close(fds[i].fd);
                    fds.erase(fds.begin() + i);
                }
            }
            if (fds[0].revents & POLLIN) {
                const int fd = accept(m_listen, nullptr, nullptr);
                if (fd >= 0) {
                    fds.push_back({fd, POLLIN, 0});
                }
            }
        }
    }

    int m_listen{-1};
};

class FuzzModule : public bsx::BSXModule {
  public:
    int sendMessage(const bsx::npb::NonProtobuf &, std::vector<unsigned char> *, int64_t) override
    {
        return 0;
    }
};

FuzzModule module;
SilentServer server;
std::string data_dir;
std::string server_url;
std::vector<std::shared_ptr<bsx::CoinInterface>> coins;
std::vector<std::shared_ptr<bsx::ElectrumClient>> clients;
std::vector<unsigned char> fee_settings;
unsigned char main_extkey[bsx::ExtKey::SERIALISED_SIZE];
size_t inputs_since_restart{0};

// A restart waits out each client's one second receive, so most inputs only
// reset the module's state.
constexpr size_t RESTART_EVERY = 256;

// The tables resetState leaves; clearing wallet_keys also restarts the deposit
// key index, so each input's first deposit pays the same script.
constexpr const char *CLEARED_TABLES[] = {"offers", "deposits", "wallet_keys", "walletlocks",
                                          "swapstates"};
// Every input runs at this time, so seeds can carry expiries and inputs replay
// the same way later.
constexpr int64_t FUZZ_TIME = 1790000000;
constexpr int REQUEST_STATES[] = {bsx::SwapRequestStates::SENT,
                                  bsx::SwapRequestStates::OFFER_RECEIVED,
                                  bsx::SwapRequestStates::ACCEPT_SENT};
constexpr int COINS[] = {bsx::Coins::PART, bsx::Coins::BTC, bsx::Coins::LTC, bsx::Coins::FIRO};
constexpr bsx::ElectrumMessageTypes REPLY_TYPES[] = {
    bsx::ElectrumMessageTypes::LIST_UNSPENT,
    bsx::ElectrumMessageTypes::GET_TRANSACTION,
    bsx::ElectrumMessageTypes::BROADCAST_TRANSACTION,
    bsx::ElectrumMessageTypes::GET_BLOCK_HEADERS,
    bsx::ElectrumMessageTypes::GET_STAKE_PROOFS,
    bsx::ElectrumMessageTypes::GET_BLOCK_HEADER,
    bsx::ElectrumMessageTypes::GET_HISTORY,
    bsx::ElectrumMessageTypes::SUBSCRIBE_HEADERS,
    bsx::ElectrumMessageTypes::CHECK_ANCHOR,
    bsx::ElectrumMessageTypes::CHECK_COMMITMENT,
    bsx::ElectrumMessageTypes::GET_MERKLE_PATH,
    bsx::ElectrumMessageTypes::ESTIMATE_FEE,
    bsx::ElectrumMessageTypes::RELAY_FEE,
    bsx::ElectrumMessageTypes::DEPOSIT_TX,
    bsx::ElectrumMessageTypes::DEPOSIT_PROOF,
    bsx::ElectrumMessageTypes::DEPOSIT_HISTORY,
};
constexpr const char *BRIDGE_PUBKEY =
    "02af84fc6f5f1ad0b8b58172a0097270fa1525d2fb6fd98473c61dc7384e83c85d";
// coin, type, client id, request id, height, watched id, txid
constexpr size_t REPLY_HEADER = 1 + 1 + 1 + 4 + 4 + 8 + 32;

} // namespace

static std::string addressFor(bsx::CoinInterface &c_i, unsigned char fill)
{
    std::vector<unsigned char> script;
    std::string address;
    if (0 != c_i.getScriptForPubkeyHash(script, std::vector<unsigned char>(20, fill)) ||
        0 != c_i.getAddressForScript(address, script)) {
        abort();
    }
    return address;
}

static void clearRows()
{
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    if (0 != module.openDB()) {
        abort();
    }
    for (const char *table : CLEARED_TABLES) {
        module.removeRows(table, {});
    }
    module.storeServerSettings(fee_settings);
    module.closeDB();
}

static void pinTime()
{
    module.m_time->m_offset = 0;
    module.m_time->m_offset = FUZZ_TIME - module.getTime();
}

static void startModule()
{
    pinTime();
    std::filesystem::remove(data_dir + "/db.sqlite");
    module.setDataDir(data_dir);
    module.setDataChainType(bsx::ChainParams::REGTEST);
    module.m_bridge_enabled = false;
    writeGlueKey(data_dir, BRIDGE_PUBKEY);
    if (0 != module.setMainExtkey(main_extkey) ||
        0 != module.initialise(/* start_thread */ false)) {
        abort();
    }
    const int64_t now = module.getTime();
    for (const int coin : COINS) {
        if (0 != module.addCi(coin)) {
            continue;
        }
        auto c_i = module.ci(coin);
        auto client = std::make_shared<bsx::ElectrumClient>(module.m_time);
        if (0 != client->initialise(server_url, c_i.get(), 1, 0)) {
            abort();
        }
        c_i->addElectrumServer(client);
        client->start(now);
        coins.push_back(c_i);
        clients.push_back(client);
        module.addWallet(coin, bsx::WalletTypes::NATIVE);
    }
    std::vector<bsx::npb::FeeRule> rules;
    for (auto &c_i : coins) {
        bsx::npb::FeeSpec fee;
        fee.coin = c_i->coinType();
        fee.bps = 50;
        fee.desc = "fuzz";
        fee.address = addressFor(*c_i, 0x11);
        bsx::npb::FeeRule rule;
        rule.coin_a = c_i->coinType();
        rule.payer = {bsx::npb::FEE_PARTY_APP};
        rule.fees = {fee};
        rules.push_back(rule);
    }
    bsx::npb::ServerSettings settings;
    bsx::npb::ServerSettings::packFeeRules(settings.fee_rules, rules);
    settings.to_bytes(fee_settings);
    clearRows();
}

static void stopModule()
{
    for (auto &client : clients) {
        client->stop();
    }
    clients.clear();
    coins.clear();
    module.finalise();
}

// No module thread runs, so nothing contends for the private m_mtx_swap_state
static void glueMessage(const std::vector<unsigned char> &msg,
                        uint32_t record) NO_THREAD_SAFETY_ANALYSIS;

static void glueMessage(const std::vector<unsigned char> &msg, uint32_t record)
{
    std::vector<unsigned char> msg_id(28, 0);
    memcpy(msg_id.data(), &record, sizeof(record));
    try {
        module.dispatchMessage(msg_id, msg);
    } catch (const std::exception &) {
    }
}

static void electrumReply(const std::vector<unsigned char> &payload, bool hex_result)
{
    if (payload.size() < REPLY_HEADER || coins.empty()) {
        return;
    }
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_time = module.getTime();
    response->m_coin_type = coins[payload[0] % coins.size()]->coinType();
    response->m_request.m_message_type = REPLY_TYPES[payload[1] % std::size(REPLY_TYPES)];
    response->m_client_id = payload[2] & 1 ? payload[2] : 0;
    memcpy(&response->m_request_id, &payload[3], 4);
    memcpy(&response->m_request.m_height, &payload[7], 4);
    memcpy(&response->m_request.m_watched_id, &payload[11], 8);
    response->m_request.m_txid.assign(payload.begin() + 19, payload.begin() + REPLY_HEADER);
    const unsigned char *body = payload.data() + REPLY_HEADER;
    const size_t body_len = payload.size() - REPLY_HEADER;
    if (hex_result) {
        response->m_jdata = {{"result", bsx::hex_str(body, body_len)}};
    } else {
        response->m_jdata = nlohmann::json::parse(body, body + body_len, nullptr, false);
        if (response->m_jdata.is_discarded()) {
            return;
        }
    }
    try {
        module.processElectrumResponse(response);
    } catch (const std::exception &) {
    }
}

// from, to, amount_from, min_amount_to
static void createDeposit(const std::vector<unsigned char> &payload)
{
    if (payload.size() < 10 || coins.empty()) {
        return;
    }
    auto &from = coins[payload[0] % coins.size()];
    auto &to = coins[payload[1] % coins.size()];
    uint32_t amount_from, min_amount_to;
    memcpy(&amount_from, &payload[2], 4);
    memcpy(&min_amount_to, &payload[6], 4);
    bsx::DepositOptions options;
    options.m_coin_from = from->coinType();
    options.m_coin_to = to->coinType();
    options.m_amount_from = amount_from;
    options.m_min_amount_to = min_amount_to;
    options.m_refund_address = addressFor(*from, 0x22);
    options.m_address_to = addressFor(*to, 0x33);
    from->m_est_fee_rate = 1000;
    nlohmann::json jr;
    try {
        module.createDeposit(jr, options);
    } catch (const std::exception &) {
    }
}

// Stored as the app's own request, its id 28 bytes of the first, so glue
// messages can name it: id byte, state, from, to, amount_from, min_amount_to,
// spend-all fee rate
static void storeRequest(const std::vector<unsigned char> &payload)
{
    if (payload.size() < 16 || coins.empty()) {
        return;
    }
    std::vector<unsigned char> request_id(28, payload[0]);
    uint32_t amount_from, min_amount_to, fee_rate;
    memcpy(&amount_from, &payload[4], 4);
    memcpy(&min_amount_to, &payload[8], 4);
    memcpy(&fee_rate, &payload[12], 4);
    bsx::npb::SwapRequest sr;
    sr.protocol_version = MBSX_PROTOCOL_VERSION;
    sr.coin_type_from = coins[payload[2] % coins.size()]->coinType();
    sr.coin_type_to = coins[payload[3] % coins.size()]->coinType();
    sr.amount_from = amount_from;
    sr.min_amount_to = min_amount_to;
    sr.expire_at = module.getTime() + 600;
    sr.spend_all = fee_rate > 0;
    sr.fee_rate_from = fee_rate;
    bsx::db::SwapRequestData data;
    data.m_protocol_version = MBSX_PROTOCOL_VERSION;
    data.m_created_at = module.getTime();
    data.m_state = REQUEST_STATES[payload[1] % std::size(REQUEST_STATES)];
    data.m_request_id = request_id.data();
    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    if (0 != module.openDB()) {
        abort();
    }
    int64_t rowid{0};
    module.saveSwapRequest(rowid, data, sr, {});
    module.closeDB();
}

static void serverMessage(const std::vector<unsigned char> &payload)
{
    if (payload.empty() || clients.empty()) {
        return;
    }
    nlohmann::json jbody =
        nlohmann::json::parse(payload.begin() + 1, payload.end(), nullptr, false);
    if (jbody.is_discarded()) {
        return;
    }
    try {
        clients[payload[0] % clients.size()]->processMessage(jbody);
    } catch (const std::exception &) {
    }
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    bsx::SetLogLevel(bsx::LOG_ERROR + 1);
    data_dir =
        (std::filesystem::temp_directory_path() / ("mbsx_fuzz_module_" + std::to_string(getpid())))
            .string();
    std::filesystem::create_directories(data_dir);
    const int port = server.start();
    if (port == 0) {
        abort();
    }
    server_url = "tcp://127.0.0.1:" + std::to_string(port);
    bsx::ExtKey key(module);
    const std::vector<unsigned char> seed(32, 0x07);
    if (0 != key.setSeed(seed.data(), seed.size()) || 0 != key.encodeV(main_extkey)) {
        abort();
    }
    startModule();
    return 0;
}

// Each input is a sequence of records, each a kind byte, a two-byte little
// endian length and that many bytes, run against a module reset to empty:
// a glue message, an electrum reply with a json body or a hex result, a raw
// message from an electrum server, a pay-in deposit created, or a swap request
// stored.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (++inputs_since_restart >= RESTART_EVERY) {
        inputs_since_restart = 0;
        stopModule();
        startModule();
    } else {
        nlohmann::json jr;
        module.resetState(jr);
        clearRows();
        pinTime();
    }
    size_t o = 0;
    uint32_t record = 0;
    while (size - o >= 3) {
        const uint8_t kind = data[o];
        const size_t len = std::min<size_t>(data[o + 1] | (data[o + 2] << 8), size - o - 3);
        o += 3;
        const std::vector<unsigned char> payload(data + o, data + o + len);
        o += len;
        switch (kind % 6) {
            case 0:
                glueMessage(payload, record++);
                break;
            case 1:
                electrumReply(payload, false);
                break;
            case 2:
                electrumReply(payload, true);
                break;
            case 3:
                serverMessage(payload);
                break;
            case 4:
                createDeposit(payload);
                break;
            default:
                storeRequest(payload);
                break;
        }
    }
    return 0;
}
