/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "glue_config.h"
#include "munit.h"

#include "BSXModule.h"
#include "bsx/types.h"
#include "coins/btc_base/primitives.h"
#include "coins/part/primitives.h"
#include "crypto/extkey.h"
#include "crypto/util.h"
#include "height_search.h"
#include "network/bridge_link.h"
#include "smsg.h"
#include "util/str.h"
#include "version.h"
#include "wallet/debug_wallet.h"

#include <algorithm>
#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

static const std::string TEST_DIR = "/tmp/mbsx_unittests/recovery";
// The test plays the glue: it holds this key, sends its offers and keeps the app's messages
static const std::vector<unsigned char> GLUE_KEY(32, 0x47);
static const int LTC = bsx::Coins::LTC, BTC = bsx::Coins::BTC, PART = bsx::Coins::PART;

static void start(bsx::BSXModule &m, const std::string &name, unsigned char seed_byte,
                  bool fresh = true, bool wallets = true, const std::string &restore_birthday = "",
                  bool skip_recovery = false, const std::string &config = "")
{
    const std::string dir = TEST_DIR + "/" + name;
    if (fresh) {
        fs::remove_all(dir);
    }
    fs::create_directories(dir);
    if (!config.empty()) {
        std::ofstream(dir + "/config.json") << config;
    }
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::REGTEST);
    m.m_bridge_enabled = false;
    std::vector<unsigned char> glue_pubkey;
    munit_assert_int(0, ==, m.getPubkey(glue_pubkey, GLUE_KEY));
    writeGlueKey(dir, bsx::hex_str(glue_pubkey));
    bsx::ExtKey main_key(m);
    unsigned char seed[32], serialised[bsx::ExtKey::SERIALISED_SIZE];
    memset(seed, seed_byte, sizeof(seed));
    munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.encodeV(serialised));
    munit_assert_int(0, ==, m.setMainExtkey(serialised));
    if (!restore_birthday.empty()) {
        munit_assert_int(0, ==, m.setRestoreBirthday(restore_birthday));
    }
    if (skip_recovery) {
        munit_assert_int(0, ==, m.setSkipRecovery());
    }
    munit_assert_int(0, ==, m.initialise(/* start_thread */ false));
    for (int coin : {LTC, BTC}) {
        munit_assert(m.ci(coin) || 0 == m.addCi(coin));
        munit_assert(!wallets || 0 == m.addWallet(coin, bsx::WalletTypes::DEBUG_WALLET));
    }
    m.m_glue_protocol_version = MBSX_PROTOCOL_VERSION;
}

static std::vector<unsigned char> timeBE(int64_t t)
{
    std::vector<unsigned char> out(8);
    for (size_t i = 0; i < 8; i++) {
        out[i] = (unsigned char)(t >> (56 - 8 * i));
    }
    return out;
}

// What the glue keeps of a message the app sent, as basicswap's receivedForm makes it
static std::vector<unsigned char>
receivedForm(bsx::BSXModule &m, const std::vector<unsigned char> &payload, int64_t sent_at)
{
    std::vector<unsigned char> smsg_msg, decoded, pk_from, sig;
    munit_assert_int(0, ==, m.encryptToGlue(smsg_msg, payload, sent_at));
    munit_assert_int(0, ==, bsx::smsg::decrypt(decoded, pk_from, GLUE_KEY, smsg_msg, &m, &sig));
    std::vector<unsigned char> out = timeBE(sent_at);
    out.insert(out.end(), sig.begin(), sig.end());
    out.insert(out.end(), decoded.begin(), decoded.end());
    return out;
}

static std::vector<unsigned char>
fromGlue(bsx::BSXModule &m, const std::vector<unsigned char> &payload, int64_t sent_at)
{
    std::vector<unsigned char> pk_module, smsg_msg;
    munit_assert_int(0, ==, m.getIdentityPubkey(pk_module));
    bsx::smsg::EncryptOptions options;
    options.timestamp = sent_at;
    options.difficulty_target = 0x2100ffff;
    munit_assert_int(0, ==,
                     bsx::smsg::encrypt(smsg_msg, GLUE_KEY, pk_module, payload, &m, &options));
    return smsg_msg;
}

struct Accepted {
    bsx::RequestId request_id;
    int64_t request_at{0};
    std::vector<unsigned char> request, offer_smsg, offer_id, accept_payload, accept;
    std::vector<unsigned char> sign, release;
    std::vector<unsigned char> script_to, change_script;
    bsx::OfferData offer;
    std::vector<unsigned char> input_tx, input_txid, input_script;
    int64_t input_value{0};
};

// A tx paying the request's one input, as the chain would hold it
static void fundRequest(Accepted &s, bsx::SwapInput &input, const bsx::CoinInterface &c_i,
                        int64_t value, unsigned char tag)
{
    auto tx = c_i.getTransaction();
    auto txin = tx->makeInput();
    auto prevout = c_i.getOutpoint();
    memset(prevout->txid_data(), tag, 32);
    munit_assert_int(0, ==, txin->setPrevout(prevout.get()));
    tx->m_vin.push_back(std::move(txin));
    auto txout = tx->makeOutput();
    txout->setValue(value);
    *txout->script() = {0x00, 0x14};
    txout->script()->insert(txout->script()->end(), 20, tag);
    s.input_script = *txout->script();
    s.input_value = value;
    tx->m_vout.push_back(std::move(txout));
    munit_assert(tx->to_bytes(s.input_tx) > 0);
    s.input_txid.resize(32);
    munit_assert_int(0, ==, tx->getTxid(s.input_txid.data()));

    input.m_outpoint = c_i.getOutpoint();
    munit_assert_int(0, ==, tx->getTxid(input.m_outpoint->txid_data(), true));
    input.m_outpoint->setVout(0);
    input.m_output = c_i.getOutput();
    input.m_output->setValue(value);
    *input.m_output->script() = s.input_script;
}

static std::vector<unsigned char> acceptPayload(const bsx::OfferData &offer,
                                                const std::vector<unsigned char> &offer_id)
{
    bsx::npb::PrivateAccept accept;
    accept.protocol_version = MBSX_PROTOCOL_VERSION;
    accept.private_offer_id = offer_id;
    accept.pubkey_a = offer.m_pubkey_a;
    accept.pubkey_b = offer.m_pubkey_b;
    accept.kbs_dleag = offer.m_kbs_dleag;
    accept.kbv = offer.m_kbv;
    accept.utxos = offer.m_accept_utxos;
    accept.change_script = offer.m_change_script;
    accept.coin_to_dest = offer.m_coin_to_dest;
    std::vector<unsigned char> payload{bsx::npb::GLUE_PRIVATE_ACCEPT};
    munit_assert_int(0, ==, accept.to_bytes(payload, true));
    return payload;
}

// No module thread runs, so nothing contends for the private locks
static Accepted acceptedSwap(bsx::BSXModule &m, int request_version = MBSX_PROTOCOL_VERSION,
                             int offer_version = MBSX_PROTOCOL_VERSION) NO_THREAD_SAFETY_ANALYSIS;

static Accepted acceptedSwap(bsx::BSXModule &m, int request_version, int offer_version)
{
    Accepted s;
    const int64_t now = m.getTime();
    s.request_at = now - 60;
    bsx::npb::SwapRequest sr;
    sr.protocol_version = request_version;
    sr.coin_type_from = LTC;
    sr.coin_type_to = BTC;
    sr.amount_from = 100000100;
    sr.min_amount_to = 50000000;
    sr.expire_at = s.request_at + 3600;
    sr.min_reputation = 40;
    sr.min_lock_time = 3600;
    bsx::SwapInput input;
    fundRequest(s, input, *m.ci(LTC), 150000000, 0x55);
    munit_assert(input.m_outpoint->to_bytes(sr.utxos, true) > 0);
    std::vector<unsigned char> request_payload{bsx::npb::GLUE_SWAP_REQUEST};
    munit_assert_int(0, ==, sr.to_bytes(request_payload, true));
    s.request = receivedForm(m, request_payload, s.request_at);
    munit_assert_int(0, ==,
                     bsx::npb::payloadId(s.request_id, bsx::npb::GLUE_SWAP_REQUEST,
                                         timeBE(s.request_at), request_payload.data() + 1,
                                         request_payload.size() - 1));
    s.change_script.assign(20, 0x33);
    s.script_to = {0x00, 0x14};
    s.script_to.insert(s.script_to.end(), 20, 0x44);
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.openDB());
        bsx::db::SwapRequestData data;
        // Lets this app take an offer at offer_version, as one before version pinning would
        data.m_protocol_version = offer_version;
        data.m_created_at = s.request_at;
        data.m_request_id = s.request_id.data();
        data.m_state = bsx::SwapRequestStates::SENT;
        data.m_script_to = s.script_to;
        data.m_change_script = s.change_script;
        int64_t rowid;
        munit_assert_int(0, ==, m.saveSwapRequest(rowid, data, sr, {input}));
        munit_assert_int(0, ==, m.closeDB());
    }

    bsx::npb::PrivateOffer offer;
    offer.protocol_version = offer_version;
    offer.swap_request_id = s.request_id;
    offer.coin_type_from = LTC;
    offer.coin_type_to = BTC;
    offer.amount_from = 100000000;
    offer.amount_to = 50000000;
    offer.lock_type = bsx::TxLockTypes::SEQUENCE_LOCK_TIME;
    offer.lock_time_1 = 48 * 60 * 60;
    offer.lock_time_2 = 48 * 60 * 60;
    offer.fee_rate_from = 1000;
    offer.fee_rate_to = 1000;
    offer.expire_at = now + 570;
    offer.nonce.assign(16, 0x09);
    std::vector<unsigned char> offer_payload{bsx::npb::GLUE_PRIVATE_OFFER};
    munit_assert_int(0, ==, offer.to_bytes(offer_payload, true));
    s.offer_smsg = fromGlue(m, offer_payload, now - 30);
    std::vector<unsigned char> msg_id(28);
    munit_assert_int(0, ==,
                     bsx::smsg::getID(msg_id.data(), s.offer_smsg.data(), s.offer_smsg.size()));
    munit_assert_int(0, ==,
                     bsx::npb::payloadId(s.offer_id, bsx::npb::GLUE_PRIVATE_OFFER, msg_id,
                                         offer_payload.data() + 1, offer_payload.size() - 1));
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.tryProcessOffer(s.offer_id, offer_payload));
    }

    nlohmann::json ai;
    munit_assert_int(0, ==, m.recordAccept(ai, s.offer, s.offer_id));
    s.accept_payload = acceptPayload(s.offer, s.offer_id);
    s.accept = receivedForm(m, s.accept_payload, s.offer.m_accepted_at);
    return s;
}

static std::vector<unsigned char> recoveryEntry(const Accepted &s, int count = 1, int index = 0)
{
    bsx::npb::SwapRecovery entry;
    entry.protocol_version = MBSX_PROTOCOL_VERSION;
    entry.index = index;
    entry.count = count;
    if (count > 0) {
        entry.request = s.request;
        entry.offer = s.offer_smsg;
        entry.accept = s.accept;
        entry.sign = s.sign;
        entry.release = s.release;
    }
    std::vector<unsigned char> data{bsx::npb::GLUE_SWAP_RECOVERY};
    munit_assert_int(0, ==, entry.to_bytes(data, true));
    return data;
}

static int deliverUnasked(bsx::BSXModule &m,
                          const std::vector<unsigned char> &data) NO_THREAD_SAFETY_ANALYSIS;

static int deliverUnasked(bsx::BSXModule &m, const std::vector<unsigned char> &data)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    return m.processSwapRecovery(std::vector<unsigned char>(28, 0xee), data);
}

// An entry answering a request the app sent
static int deliver(bsx::BSXModule &m, const std::vector<unsigned char> &data)
{
    m.m_swap_recovery_requested = true;
    return deliverUnasked(m, data);
}

static size_t queuedRecoveries(bsx::BSXModule &m) NO_THREAD_SAFETY_ANALYSIS;

static size_t queuedRecoveries(bsx::BSXModule &m)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<bsx::Action> actions;
    munit_assert_int(0, ==,
                     m.getActions(actions, {bsx::FilterData("action_type",
                                                            (int)bsx::ActionTypes::RECOVER_SWAP)}));
    munit_assert_int(0, ==, m.closeDB());
    return actions.size();
}

static size_t requestCount(bsx::BSXModule &m,
                           const bsx::RequestId &request_id) NO_THREAD_SAFETY_ANALYSIS;

static size_t requestCount(bsx::BSXModule &m, const bsx::RequestId &request_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<bsx::SwapRequestInfo> requests;
    munit_assert_int(0, ==, m.getSwapRequestList(requests, &request_id));
    munit_assert_int(0, ==, m.closeDB());
    return requests.size();
}

static void assertRebuilt(bsx::BSXModule &m, const Accepted &s) NO_THREAD_SAFETY_ANALYSIS;

static void assertRebuilt(bsx::BSXModule &m, const Accepted &s)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<bsx::SwapRequestInfo> requests;
    munit_assert_int(0, ==, m.getSwapRequestList(requests, &s.request_id));
    munit_assert_size(requests.size(), ==, 1);
    munit_assert_int(requests[0].m_state, ==, bsx::SwapRequestStates::ACCEPT_SENT);
    munit_assert_int64(requests[0].m_created_at, ==, s.request_at);
    munit_assert_int(requests[0].m_coin_from, ==, LTC);
    munit_assert_int64(requests[0].m_amount_from, ==, 100000100);
    munit_assert_int(requests[0].m_min_reputation, ==, 40);
    munit_assert_int(requests[0].m_min_lock_time, ==, 3600);

    bsx::db::SwapRequestData request_data;
    std::vector<std::string> fields = {"script_to", "change_script"};
    munit_assert_int(0, ==, m.loadSwapRequest(request_data, s.request_id, &fields));
    munit_assert(request_data.m_script_to == s.script_to);
    munit_assert(request_data.m_change_script == s.change_script);

    bsx::OfferData stored;
    munit_assert_int(0, ==, m.loadOffer(stored, s.offer_id));
    munit_assert_int64(stored.m_accepted_at, ==, s.offer.m_accepted_at);
    munit_assert_int(stored.m_day_key_count, ==, s.offer.m_day_key_count);
    munit_assert(stored.m_pubkey_a == s.offer.m_pubkey_a);
    munit_assert(stored.m_pubkey_b == s.offer.m_pubkey_b);
    munit_assert(stored.m_kbs_dleag == s.offer.m_kbs_dleag);
    munit_assert(stored.m_coin_to_dest == s.offer.m_coin_to_dest);
    munit_assert(stored.m_change_script == s.offer.m_change_script);
    munit_assert_int64(stored.m_amount_to, ==, 50000000);

    std::vector<bsx::SwapInput> inputs;
    munit_assert_int(0, ==, m.loadSwapRequestOutputs(inputs, s.request_id));
    munit_assert_size(inputs.size(), ==, 1);
    munit_assert_int64(inputs[0].m_output->value(), ==, s.input_value);
    munit_assert(*inputs[0].m_output->script() == s.input_script);
    munit_assert_int(0, ==, m.closeDB());
}

static int64_t inputFetch(bsx::BSXModule &m, const Accepted &s) NO_THREAD_SAFETY_ANALYSIS;

static int64_t inputFetch(bsx::BSXModule &m, const Accepted &s)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    auto it = m.m_recovery_inputs.find(s.request_id);
    munit_assert(it != m.m_recovery_inputs.end());
    munit_assert_size(it->second.m_fetching.size(), ==, 1);
    munit_assert(it->second.m_fetching.begin()->second == s.input_txid);
    return it->second.m_fetching.begin()->first;
}

static void electrumTxReply(bsx::BSXModule &m, int64_t watched_id,
                            const std::vector<unsigned char> &tx)
{
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = LTC;
    response->m_request.m_message_type = bsx::ElectrumMessageTypes::RECOVERY_INPUT_TX;
    response->m_request.m_watched_id = watched_id;
    response->m_jdata["result"] = bsx::hex_str(tx);
    munit_assert_int(0, ==, m.processElectrumResponse(response));
}

static void
saveRecoveredDeposit(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id,
                     const std::vector<unsigned char> &script) NO_THREAD_SAFETY_ANALYSIS;

static void saveRecoveredDeposit(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id,
                                 const std::vector<unsigned char> &script)
{
    bsx::DepositInfo deposit;
    deposit.m_deposit_id = deposit_id;
    deposit.m_coin_type = LTC;
    deposit.m_script = script;
    deposit.m_state = bsx::DepositStates::RECOVERED;
    deposit.m_created_at = m.getTime();
    deposit.m_expire_at = m.getTime() + 3600;
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    munit_assert_int(0, ==, m.saveDeposit(deposit));
    m.closeDB();
}

static bsx::DepositInfo depositRow(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id)
    NO_THREAD_SAFETY_ANALYSIS;

static bsx::DepositInfo depositRow(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<bsx::DepositInfo> rows;
    munit_assert_int(0, ==, m.loadDeposits(rows, {bsx::FilterData("deposit_id", deposit_id)}));
    m.closeDB();
    munit_assert_size(rows.size(), ==, 1);
    return rows[0];
}

// A connected server that keeps what the app sends it
class FakeLink : public bsx::BridgeLink {
  public:
    int connect() override { return 0; }
    int finalise() override { return 0; }
    int send(const std::vector<unsigned char> &msg) override
    {
        m_sent.push_back(msg);
        return 0;
    }
    bool isConnected() const override { return true; }
    bool hasReceived() override { return false; }
    bool popReceived(std::vector<unsigned char> &msg) override { return false; }
    bool maintain(int64_t now) override { return false; }

    std::vector<std::vector<unsigned char>> m_sent;
};

class RequestModule : public bsx::BSXModule {
  public:
    using bsx::BSXModule::sendDepositRequest;
};

// The requests the server got, as it reads them
static std::vector<bsx::npb::SwapRequest> requestsSent(bsx::BSXModule &m, const FakeLink &link)
{
    std::vector<bsx::npb::SwapRequest> requests;
    for (const auto &msg : link.m_sent) {
        std::vector<unsigned char> decoded, pk_from;
        munit_assert_int(0, ==, bsx::smsg::decrypt(decoded, pk_from, GLUE_KEY, msg, &m));
        if (decoded.at(0) == bsx::npb::GLUE_SWAP_REQUEST) {
            requests.emplace_back();
            munit_assert_int(0, ==,
                             requests.back().from_bytes(decoded.data() + 1, decoded.size() - 1));
        }
    }
    return requests;
}

// What the request's proof has in its OP_RETURN is what the server works out for this app
static void assertProofFits(bsx::BSXModule &m, const bsx::npb::SwapRequest &request)
{
    std::vector<unsigned char> app_pkh, signed_for{0x6a, 0x20};
    munit_assert_int(0, ==, m.getIdentityPkh(app_pkh));
    unsigned char commitment[32];
    munit_assert_int(
        0, ==, request.ownershipCommitment(commitment, m.m_settings.m_bridge_pubkey, app_pkh));
    signed_for.insert(signed_for.end(), commitment, commitment + 32);
    munit_assert(std::search(request.ownership_proof.begin(), request.ownership_proof.end(),
                             signed_for.begin(),
                             signed_for.end()) != request.ownership_proof.end());
}

static bsx::SwapRequestInfo storedRequest(bsx::BSXModule &m,
                                          const unsigned char *id) NO_THREAD_SAFETY_ANALYSIS;

static bsx::SwapRequestInfo storedRequest(bsx::BSXModule &m, const unsigned char *id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    const bsx::RequestId request_id(id, id + 28);
    std::vector<bsx::SwapRequestInfo> requests;
    munit_assert_int(0, ==, m.getSwapRequestList(requests, &request_id));
    munit_assert_size(requests.size(), ==, 1);
    munit_assert_int(0, ==, m.closeDB());
    return requests[0];
}

MunitResult test_a_request_sends_and_keeps_its_limits(const MunitParameter params[], void *data)
{
    RequestModule app;
    start(app, "limits", 0x5a);
    auto fake_link = std::make_unique<FakeLink>();
    FakeLink &link = *fake_link;
    link.m_state = 1;
    app.m_bridge = std::move(fake_link);

    const std::vector<unsigned char> key(32, 0x61);
    std::vector<unsigned char> pubkey;
    munit_assert_int(0, ==, app.getPubkey(pubkey, key));
    unsigned char key_id[20];
    munit_assert_int(0, ==, bsx::get_pubkeyid(key_id, pubkey.data()));
    std::dynamic_pointer_cast<bsx::DebugWallet>(app.wallet(LTC))
        ->setGetKeyCallback([&key](std::vector<unsigned char> &found, const std::string &coin,
                                   const std::vector<unsigned char> &wanted) {
            found = key;
            return 0;
        });

    Accepted funding;
    bsx::SwapInput input;
    fundRequest(funding, input, *app.ci(LTC), 150000000, 0x55);
    *input.m_output->script() = {0x00, 0x14};
    input.m_output->script()->insert(input.m_output->script()->end(), key_id, key_id + 20);
    bsx::SwapOptions options;
    options.m_coin_from = LTC;
    options.m_coin_to = BTC;
    options.m_amount_from = 100000000;
    options.m_amount_to = 50000000;
    options.m_outputs_from = {input};
    munit_assert_int(0, ==,
                     app.ci(BTC)->encodeSegwitAddress(options.m_address_to, 0,
                                                      std::vector<unsigned char>(20, 0x44)));
    options.m_min_reputation = 65;
    options.m_min_lock_time = 7200;

    bsx::SwapRequestReturn srr;
    munit_assert_int(0, ==, app.requestSwap(options, srr));
    munit_assert_size(requestsSent(app, link).size(), ==, 1);
    munit_assert_int(requestsSent(app, link)[0].min_reputation, ==, 65);
    munit_assert_int(requestsSent(app, link)[0].min_lock_time, ==, 7200);
    assertProofFits(app, requestsSent(app, link)[0]);
    munit_assert_int(storedRequest(app, srr.m_request_id).m_min_reputation, ==, 65);
    munit_assert_int(storedRequest(app, srr.m_request_id).m_min_lock_time, ==, 7200);

    // An earlier server refuses fields it doesn't know, so the app alone holds the offers to them
    app.m_glue_protocol_version = bsx::npb::PROTOCOL_OFFER_LIMITS - 1;
    munit_assert_int(0, ==, app.requestSwap(options, srr));
    app.m_glue_protocol_version = MBSX_PROTOCOL_VERSION;
    munit_assert_size(requestsSent(app, link).size(), ==, 2);
    munit_assert_int(requestsSent(app, link)[1].min_reputation, ==, 0);
    munit_assert_int(requestsSent(app, link)[1].min_lock_time, ==, 0);
    assertProofFits(app, requestsSent(app, link)[1]);
    munit_assert_int(storedRequest(app, srr.m_request_id).m_min_reputation, ==, 65);
    munit_assert_int(storedRequest(app, srr.m_request_id).m_min_lock_time, ==, 7200);

    bsx::DepositInfo deposit;
    deposit.m_min_reputation = 70;
    deposit.m_min_lock_time = 3600;
    app.sendDepositRequest(deposit, options, 100000000);
    munit_assert_size(requestsSent(app, link).size(), ==, 3);
    munit_assert_int(requestsSent(app, link)[2].min_reputation, ==, 70);
    munit_assert_int(requestsSent(app, link)[2].min_lock_time, ==, 3600);

    options.m_min_reputation = 101;
    munit_assert_int(1, ==, app.requestSwap(options, srr));
    munit_assert_string_equal(srr.m_str_error.c_str(), "Invalid min_reputation or min_lock_time");
    munit_assert_size(requestsSent(app, link).size(), ==, 3);
    bsx::DepositOptions estimate;
    estimate.m_coin_from = LTC;
    estimate.m_coin_to = BTC;
    estimate.m_amount_from = 100000000;
    estimate.m_min_amount_to = 50000000;
    estimate.m_min_lock_time = -1;
    nlohmann::json jr;
    munit_assert_int(1, ==, app.requestOffersEstimate(jr, estimate));
    munit_assert(jr["error"] == "Invalid min_reputation or min_lock_time");
    return MUNIT_OK;
}

MunitResult test_recovery_rebuilds_the_accepted_offer(const MunitParameter params[], void *data)
{
    bsx::BSXModule app, restored;
    start(app, "app", 0x5a);
    const Accepted s = acceptedSwap(app);

    start(restored, "restored", 0x5a);
    const std::vector<unsigned char> funding_id(20, 0xd1), other_id(20, 0xd2);
    saveRecoveredDeposit(restored, funding_id, s.input_script);
    saveRecoveredDeposit(restored, other_id, std::vector<unsigned char>(22, 0x00));
    munit_assert_int(0, ==, deliver(restored, recoveryEntry(s)));
    munit_assert_size(queuedRecoveries(restored), ==, 1);

    // Nothing is rebuilt until the input's tx comes from the chain, and only that tx will do
    munit_assert_int(0, ==, restored.checkActions(restored.getTime()));
    munit_assert_size(queuedRecoveries(restored), ==, 1);
    munit_assert_size(requestCount(restored, s.request_id), ==, 0);
    Accepted other;
    bsx::SwapInput unused;
    fundRequest(other, unused, *restored.ci(LTC), 150000000, 0x66);
    electrumTxReply(restored, inputFetch(restored, s), other.input_tx);
    munit_assert_int(0, ==, restored.checkActions(restored.getTime() + 10));
    munit_assert_size(requestCount(restored, s.request_id), ==, 0);

    electrumTxReply(restored, inputFetch(restored, s), s.input_tx);
    munit_assert_int(0, ==, restored.checkActions(restored.getTime() + 20));
    munit_assert_size(queuedRecoveries(restored), ==, 0);
    assertRebuilt(restored, s);

    // The deposit whose coins fund the request is its own again, and only that one
    const bsx::DepositInfo claimed = depositRow(restored, funding_id);
    munit_assert_int(claimed.m_state, ==, bsx::DepositStates::REQUESTED);
    munit_assert(claimed.m_request_id == s.request_id);
    munit_assert_int(claimed.m_coin_to, ==, BTC);
    munit_assert_int64(claimed.m_min_amount_to, ==, 50000000);
    munit_assert_false(claimed.m_address_to.empty());
    munit_assert_int(depositRow(restored, other_id).m_state, ==, bsx::DepositStates::RECOVERED);

    munit_assert_int(bsx::ReturnTypes::DUPLICATE, ==, deliver(restored, recoveryEntry(s)));
    munit_assert_size(queuedRecoveries(restored), ==, 0);

    app.finalise();
    restored.finalise();
    return MUNIT_OK;
}

MunitResult test_recovery_rebuilds_an_offer_at_another_version(const MunitParameter params[],
                                                               void *data) NO_THREAD_SAFETY_ANALYSIS
{
    bsx::BSXModule app, restored;
    start(app, "app", 0x5a);
    const Accepted s = acceptedSwap(app, MBSX_PROTOCOL_VERSION, MBSX_PROTOCOL_VERSION - 1);

    start(restored, "restored", 0x5a);
    saveRecoveredDeposit(restored, std::vector<unsigned char>(20, 0xd1), s.input_script);
    munit_assert_int(0, ==, deliver(restored, recoveryEntry(s)));
    munit_assert_int(0, ==, restored.checkActions(restored.getTime()));
    electrumTxReply(restored, inputFetch(restored, s), s.input_tx);
    munit_assert_int(0, ==, restored.checkActions(restored.getTime() + 10));
    munit_assert_size(queuedRecoveries(restored), ==, 0);
    assertRebuilt(restored, s);

    BSX_SCOPED_LOCK lock(restored.m_mtx_db);
    munit_assert_int(0, ==, restored.openDB());
    std::vector<bsx::SwapRequestInfo> requests;
    munit_assert_int(0, ==, restored.getSwapRequestList(requests, &s.request_id));
    munit_assert_size(requests.size(), ==, 1);
    munit_assert_int(requests[0].m_protocol_version, ==, MBSX_PROTOCOL_VERSION);
    munit_assert_int(0, ==, restored.closeDB());
    return MUNIT_OK;
}

MunitResult test_recovery_refuses_a_request_below_the_minimum_version(const MunitParameter params[],
                                                                      void *data)
{
    bsx::BSXModule app, restored;
    start(app, "app", 0x5a);
    const Accepted s =
        acceptedSwap(app, MBSX_MIN_PROTOCOL_VERSION - 1, MBSX_MIN_PROTOCOL_VERSION - 1);

    start(restored, "restored", 0x5a);
    munit_assert_int(0, ==, deliver(restored, recoveryEntry(s)));
    munit_assert_size(queuedRecoveries(restored), ==, 1);
    munit_assert_int(0, ==, restored.checkActions(restored.getTime()));
    munit_assert_size(queuedRecoveries(restored), ==, 0);
    munit_assert_size(requestCount(restored, s.request_id), ==, 0);
    return MUNIT_OK;
}

MunitResult test_recovery_refuses_what_the_app_never_sent(const MunitParameter params[], void *data)
{
    bsx::BSXModule app, restored, other;
    start(app, "app", 0x5a);
    const Accepted s = acceptedSwap(app);
    start(restored, "restored", 0x5a);
    start(other, "other", 0x6b);

    munit_assert_int(4, ==, deliverUnasked(restored, recoveryEntry(s)));
    munit_assert_size(queuedRecoveries(restored), ==, 0);

    Accepted tampered = s;
    tampered.request.back() ^= 1;
    munit_assert_int(4, ==, deliver(restored, recoveryEntry(tampered)));

    Accepted foreign = s;
    foreign.accept = receivedForm(other, s.accept_payload, s.offer.m_accepted_at);
    munit_assert_int(4, ==, deliver(restored, recoveryEntry(foreign)));

    Accepted elsewhere = s;
    elsewhere.accept = receivedForm(
        app, acceptPayload(s.offer, std::vector<unsigned char>(28, 0x77)), s.offer.m_accepted_at);
    munit_assert_int(4, ==, deliver(restored, recoveryEntry(elsewhere)));

    const std::vector<unsigned char> swap_id(28, 0x3c);
    bsx::npb::SwapSign sign;
    sign.swap_id = swap_id;
    sign.lock_tx_a_refund_sig_l.assign(71, 0x30);
    std::vector<unsigned char> sign_payload{bsx::npb::GLUE_SWAP_SIGN};
    munit_assert_int(0, ==, sign.to_bytes(sign_payload, true));
    bsx::npb::SwapRelease release;
    release.swap_id = swap_id;
    release.lock_tx_a_spend_otves_l.assign(196, 0x02);
    std::vector<unsigned char> release_payload{bsx::npb::GLUE_SWAP_RELEASE};
    munit_assert_int(0, ==, release.to_bytes(release_payload, true));
    const int64_t signed_at = s.offer.m_accepted_at + 20, released_at = signed_at + 3600;

    Accepted forged_sign = s;
    forged_sign.sign = receivedForm(other, sign_payload, signed_at);
    munit_assert_int(4, ==, deliver(restored, recoveryEntry(forged_sign)));
    Accepted forged_release = s;
    forged_release.sign = receivedForm(app, sign_payload, signed_at);
    forged_release.release = receivedForm(other, release_payload, released_at);
    munit_assert_int(4, ==, deliver(restored, recoveryEntry(forged_release)));

    Accepted sent = s;
    sent.sign = receivedForm(app, sign_payload, signed_at);
    sent.release = receivedForm(app, release_payload, released_at);
    {
        const auto data = recoveryEntry(sent);
        bsx::npb::SwapRecovery entry;
        munit_assert_int(0, ==, entry.from_bytes(data.data() + 1, data.size() - 1));
        bsx::BSXModule::RecoveredSwap recovered;
        munit_assert_int(0, ==, restored.readRecoveredSwap(recovered, entry));
        munit_assert(recovered.m_sign_payload == sign_payload);
        munit_assert(recovered.m_release_payload == release_payload);
    }

    munit_assert_int(0, ==, deliver(restored, recoveryEntry(s, 0)));
    munit_assert_size(queuedRecoveries(restored), ==, 0);

    // Signed by the app, but with keys it never derived: queued, then dropped unbuilt
    Accepted rekeyed = s;
    bsx::OfferData other_keys = s.offer;
    other_keys.m_pubkey_a = s.offer.m_pubkey_b;
    rekeyed.accept =
        receivedForm(app, acceptPayload(other_keys, s.offer_id), s.offer.m_accepted_at);
    munit_assert_int(0, ==, deliver(restored, recoveryEntry(rekeyed)));
    munit_assert_size(queuedRecoveries(restored), ==, 1);
    munit_assert_int(0, ==, restored.checkActions(restored.getTime()));
    munit_assert_size(queuedRecoveries(restored), ==, 0);
    munit_assert_size(requestCount(restored, s.request_id), ==, 0);

    app.finalise();
    restored.finalise();
    other.finalise();
    return MUNIT_OK;
}

// wallet2's stopping rules: a two-day buffer and a 1440-block range
static const uint64_t SEARCH_SLACK_SECONDS = 2 * 24 * 60 * 60, SEARCH_SLACK_BLOCKS = 2 * 24 * 30;
static const uint64_t BLOCK_SPACING = 150, GENESIS_TIME = 1600000000;
static uint64_t blockTime(uint64_t height) { return GENESIS_TIME + height * BLOCK_SPACING; }

static void assertBeforeSetup(uint64_t found, uint64_t setup_height)
{
    munit_assert_uint64(found, <=, setup_height);
    munit_assert_uint64(setup_height - found, <=,
                        SEARCH_SLACK_SECONDS / BLOCK_SPACING + SEARCH_SLACK_BLOCKS);
}

MunitResult test_recovery_height_search(const MunitParameter params[], void *data)
{
    const uint64_t tip = 100000, setup_height = 90000;
    bsx::HeightSearch search;
    search.m_result.m_state = bsx::ViewKeySearchStates::SEARCHING;
    search.m_target = blockTime(setup_height);
    search.m_max = tip;
    size_t steps{0};
    for (auto needed = bsx::stepHeightSearch(search); !needed.empty();
         needed = bsx::stepHeightSearch(search)) {
        for (const uint64_t height : needed) {
            search.m_timestamps[height] = blockTime(height);
        }
        munit_assert_size(++steps, <, 64);
    }
    munit_assert_int(search.m_result.m_state, ==, bsx::ViewKeySearchStates::FOUND);
    assertBeforeSetup(search.m_result.m_height, setup_height);

    bsx::HeightSearch late;
    late.m_result.m_state = bsx::ViewKeySearchStates::SEARCHING;
    late.m_target = blockTime(tip) + 1;
    late.m_max = tip;
    for (auto needed = bsx::stepHeightSearch(late); !needed.empty();
         needed = bsx::stepHeightSearch(late)) {
        for (const uint64_t height : needed) {
            late.m_timestamps[height] = blockTime(height);
        }
    }
    munit_assert_int(late.m_result.m_state, ==, bsx::ViewKeySearchStates::FAILED);
    return MUNIT_OK;
}

bool check_header_pow(std::shared_ptr<bsx::CoinInterface> c_i,
                      std::shared_ptr<bsx::btc_base::BlockHeader> bh);

static std::shared_ptr<bsx::btc_base::BlockHeader> headerAt(const bsx::CoinInterface &c_i,
                                                            uint64_t height)
{
    auto bh = std::dynamic_pointer_cast<bsx::btc_base::BlockHeader>(c_i.getBlockHeader());
    bh->m_version = 1;
    bh->m_bits = 0x207fffff;
    bh->m_time = (uint32_t)blockTime(height);
    bh->m_nonce = (uint32_t)height;
    return bh;
}

static int startHeight(bsx::BSXModule &m, int64_t &height, const bsx::RequestId &request_id,
                       int64_t at) NO_THREAD_SAFETY_ANALYSIS;

static int startHeight(bsx::BSXModule &m, int64_t &height, const bsx::RequestId &request_id,
                       int64_t at)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    return m.recoveryStartHeight(height, request_id, LTC, at);
}

static std::map<int64_t, uint64_t>
headersAsked(bsx::BSXModule &m, const bsx::RequestId &request_id) NO_THREAD_SAFETY_ANALYSIS;

static std::map<int64_t, uint64_t> headersAsked(bsx::BSXModule &m, const bsx::RequestId &request_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    auto it = m.m_recovery_heights.find(std::make_pair(request_id, LTC));
    munit_assert(it != m.m_recovery_heights.end());
    return it->second.m_asking;
}

MunitResult test_recovery_start_height_from_headers(const MunitParameter params[], void *data)
{
    bsx::BSXModule m;
    start(m, "heights", 0x5a);
    const uint64_t tip = 100000, setup_height = 90000;
    auto c_i = m.ci(LTC);
    auto anchor = headerAt(*c_i, tip);
    while (!check_header_pow(c_i, anchor)) {
        ++anchor->m_nonce;
    }
    const std::vector<unsigned char> chain_work(32, 0x01);
    munit_assert(nullptr !=
                 c_i->newChainAnchorDBLock((int)tip, uint256(chain_work.data(), 32), anchor));
    munit_assert_int(c_i->getChainHeight(), ==, (int)tip);

    const bsx::RequestId request_id(28, 0x21);
    int64_t height{-1};
    int rv{0};
    size_t replies{0};
    while (bsx::ReturnTypes::RETRY ==
           (rv = startHeight(m, height, request_id, (int64_t)blockTime(setup_height)))) {
        const auto asked = headersAsked(m, request_id);
        munit_assert_false(asked.empty());
        for (const auto &[watched_id, asked_height] : asked) {
            auto response = std::make_shared<bsx::ElectrumResponse>();
            response->m_coin_type = LTC;
            response->m_request.m_message_type = bsx::ElectrumMessageTypes::RECOVERY_HEADER;
            response->m_request.m_watched_id = watched_id;
            response->m_request.m_height = (int)asked_height;
            std::vector<unsigned char> header_data;
            munit_assert(headerAt(*c_i, asked_height)->to_bytes(header_data) > 0);
            response->m_jdata["result"] = bsx::hex_str(header_data);
            munit_assert_int(0, ==, m.processElectrumResponse(response));
            munit_assert_size(++replies, <, 200);
        }
    }
    munit_assert_int(rv, ==, 0);
    assertBeforeSetup((uint64_t)height, setup_height);

    m.finalise();
    return MUNIT_OK;
}

// Heights from..to, each header naming the one before it, mined at regtest difficulty
static std::map<int, std::shared_ptr<bsx::btc_base::BlockHeader>>
minedChain(std::shared_ptr<bsx::CoinInterface> c_i, int from, int to,
           const std::map<int, std::vector<unsigned char>> &txids = {})
{
    std::map<int, std::shared_ptr<bsx::btc_base::BlockHeader>> chain;
    uint256 prev_hash;
    for (int h = from; h <= to; ++h) {
        auto bh = headerAt(*c_i, h);
        memcpy(bh->m_hash_prev_block, prev_hash.data(), 32);
        memset(bh->m_hash_merkle_root, 0, 32);
        if (txids.count(h)) {
            std::reverse_copy(txids.at(h).begin(), txids.at(h).end(), bh->m_hash_merkle_root);
        }
        while (!check_header_pow(c_i, bh)) {
            ++bh->m_nonce;
        }
        munit_assert_int(0, ==, bh->getBlockHash(prev_hash));
        chain[h] = bh;
    }
    return chain;
}

static int backfill(bsx::BSXModule &m, int64_t height, int coin = LTC) NO_THREAD_SAFETY_ANALYSIS;

static int backfill(bsx::BSXModule &m, int64_t height, int coin)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    return m.recoveryBackfill(coin, height);
}

static std::map<int64_t, std::pair<int, int>>
headerBatchesAsked(bsx::BSXModule &m, int coin = LTC) NO_THREAD_SAFETY_ANALYSIS;

static std::map<int64_t, std::pair<int, int>> headerBatchesAsked(bsx::BSXModule &m, int coin)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    auto it = m.m_recovery_backfills.find(coin);
    munit_assert(it != m.m_recovery_backfills.end());
    return it->second.m_asking;
}

template <class Header>
static void replyHeaderBatches(bsx::BSXModule &m,
                               const std::map<int, std::shared_ptr<Header>> &chain,
                               int tampered_height = -1, int coin = LTC)
{
    for (const auto &[watched_id, range] : headerBatchesAsked(m, coin)) {
        std::vector<unsigned char> data;
        for (int h = range.first; h < range.first + range.second; ++h) {
            auto header = std::make_shared<Header>(*chain.at(h));
            if (h == tampered_height) {
                header->m_hash_prev_block[0] ^= 1;
            }
            munit_assert(header->to_bytes(data, true) > 0);
        }
        auto response = std::make_shared<bsx::ElectrumResponse>();
        response->m_coin_type = coin;
        response->m_request.m_message_type = bsx::ElectrumMessageTypes::RECOVERY_HEADERS;
        response->m_request.m_watched_id = watched_id;
        response->m_jdata["result"]["count"] = range.second;
        response->m_jdata["result"]["hex"] = bsx::hex_str(data);
        munit_assert_int(0, ==, m.processElectrumResponse(response));
    }
}

static int storedAnchorHeight(bsx::BSXModule &m, int height,
                              int coin = LTC) NO_THREAD_SAFETY_ANALYSIS;

static int storedAnchorHeight(bsx::BSXModule &m, int height, int coin)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    bsx::BlockIndexData bi_data;
    const int rv = m.getAnchorHeader(bi_data, coin, height);
    munit_assert_int(0, ==, m.closeDB());
    return rv == 0 ? bi_data.m_block_height : -1;
}

MunitResult test_recovery_backfills_below_the_anchor(const MunitParameter params[], void *data)
{
    const int low = 1500, start_height = 2000, anchor_height = 3000;
    bsx::BSXModule m;
    start(m, "backfill", 0x5a);
    auto c_i = m.ci(LTC);
    const auto chain = minedChain(c_i, low, anchor_height);
    const std::vector<unsigned char> chain_work(32, 0x01);
    munit_assert(nullptr != c_i->newChainAnchorDBLock(anchor_height, uint256(chain_work.data(), 32),
                                                      chain.at(anchor_height),
                                                      chain.at(anchor_height - 1)));

    // A batch whose headers don't chain to the anchor leaves it where it was
    munit_assert_int(bsx::ReturnTypes::RETRY, ==, backfill(m, start_height));
    replyHeaderBatches(m, chain, 2500);
    munit_assert_int(bsx::ReturnTypes::RETRY, ==, backfill(m, start_height));
    munit_assert_int(c_i->anchorHeight(), ==, anchor_height);

    int rounds{0};
    while (bsx::ReturnTypes::RETRY == backfill(m, start_height)) {
        replyHeaderBatches(m, chain);
        munit_assert_int(++rounds, <, 4);
    }
    const int lowered = c_i->anchorHeight();
    munit_assert_int(lowered, <=, start_height);
    munit_assert_int(lowered, >=, low + 1);
    for (int h : {lowered, start_height, anchor_height - 1}) {
        bsx::BlockIndex *index = c_i->getBlockIndexAtHeight(h);
        munit_assert(index != nullptr);
        uint256 hash;
        munit_assert_int(0, ==, chain.at(h)->getBlockHash(hash));
        munit_assert(*index->m_pblock_hash == hash);
    }
    munit_assert(c_i->getBlockIndexAtHeight(lowered)->m_chain_work <
                 c_i->getBlockIndexAtHeight(anchor_height)->m_chain_work);
    // A lock mined at the start height counts from the median time of the block below
    munit_assert_int64(c_i->getMedianChainTimePast(start_height - 1), ==,
                       (int64_t)blockTime(start_height - 6));
    // The anchor's parent is the lowest header; a median that needs one below it isn't known
    const int lowest = lowered - 1;
    munit_assert_int64(c_i->getMedianChainTimePast(lowest + 10), ==,
                       (int64_t)blockTime(lowest + 5));
    munit_assert_int64(c_i->getMedianChainTimePast(lowest + 9), ==, -1);
    munit_assert_int(storedAnchorHeight(m, start_height), ==, lowered);
    m.finalise();

    // Stored, it roots the chain on a restart as a handshake's anchor would
    bsx::BSXModule restarted;
    start(restarted, "backfill", 0x5a, false);
    auto restarted_ci = restarted.ci(LTC);
    restarted_ci->m_height_lowest_active = start_height;
    munit_assert_int(0, ==, restarted_ci->loadBlockIndex());
    munit_assert_int(restarted_ci->anchorHeight(), ==, lowered);
    munit_assert_int(restarted_ci->getChainHeight(), ==, anchor_height);
    restarted.finalise();
    return MUNIT_OK;
}

MunitResult test_recovery_backfills_to_the_chain_start(const MunitParameter params[], void *data)
{
    const int start_height = 5, anchor_height = 20;
    bsx::BSXModule m;
    start(m, "backfill_start", 0x5d);
    auto c_i = m.ci(LTC);
    const auto chain = minedChain(c_i, 0, anchor_height);
    const std::vector<unsigned char> chain_work(32, 0x01);
    munit_assert(nullptr != c_i->newChainAnchorDBLock(anchor_height, uint256(chain_work.data(), 32),
                                                      chain.at(anchor_height),
                                                      chain.at(anchor_height - 1)));
    munit_assert_int(bsx::ReturnTypes::RETRY, ==, backfill(m, start_height));
    replyHeaderBatches(m, chain);
    munit_assert_int(0, ==, backfill(m, start_height));
    // No header is missing from a median over fewer blocks than usual
    munit_assert_int64(c_i->getMedianChainTimePast(start_height - 1), ==, (int64_t)blockTime(2));
    m.finalise();
    return MUNIT_OK;
}

static bool backfillStarted(bsx::BSXModule &m, int coin) NO_THREAD_SAFETY_ANALYSIS;

static bool backfillStarted(bsx::BSXModule &m, int coin)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    return m.m_recovery_backfills.count(coin) > 0;
}

static void setCommitment(bsx::BSXModule &m, int coin, int height) NO_THREAD_SAFETY_ANALYSIS;

static void setCommitment(bsx::BSXModule &m, int coin, int height)
{
    const std::vector<unsigned char> modifier(32, 0x33), frontier(32, 0x44);
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.ci(coin)->setChainCommitment(height, modifier, frontier, 0));
}

static int verifiedHeight(bsx::BSXModule &m, int coin) NO_THREAD_SAFETY_ANALYSIS;

static int verifiedHeight(bsx::BSXModule &m, int coin)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    return m.ci(coin)->verifiedHeight();
}

// Heights from..to of PART headers, each naming the one before it
static std::map<int, std::shared_ptr<bsx::part::BlockHeader>> partChain(int from, int to)
{
    std::map<int, std::shared_ptr<bsx::part::BlockHeader>> chain;
    uint256 prev_hash;
    for (int h = from; h <= to; ++h) {
        auto bh = std::make_shared<bsx::part::BlockHeader>();
        bh->m_version = 0xa0000000;
        memcpy(bh->m_hash_prev_block, prev_hash.data(), 32);
        memset(bh->m_hash_merkle_root, 0, 32);
        memset(bh->m_hash_witness_merkle_root, 0, 32);
        bh->m_time = (uint32_t)blockTime(h);
        bh->m_bits = 0x207fffff;
        bh->m_nonce = 0;
        munit_assert_int(0, ==, bh->getBlockHash(prev_hash));
        chain[h] = bh;
    }
    return chain;
}

MunitResult test_recovery_backfills_part_below_the_anchor(const MunitParameter params[], void *data)
{
    // One frontier node commits to 2048 blocks
    const int low = 1000, start_height = 1500, anchor_height = 2047;
    bsx::BSXModule m;
    start(m, "backfill_part", 0x5a);
    munit_assert(m.ci(PART) || 0 == m.addCi(PART));
    auto c_i = m.ci(PART);
    munit_assert_true(c_i->verifiesStake());
    const auto chain = partChain(low, anchor_height);
    const std::vector<unsigned char> chain_work(32, 0x01);
    munit_assert(nullptr != c_i->newChainAnchorDBLock(anchor_height, uint256(chain_work.data(), 32),
                                                      chain.at(anchor_height),
                                                      chain.at(anchor_height - 1)));

    // The anchor stays where its stake commitment was asked until that's applied
    munit_assert_int(bsx::ReturnTypes::RETRY, ==, backfill(m, start_height, PART));
    munit_assert_false(backfillStarted(m, PART));
    setCommitment(m, PART, anchor_height);

    int rounds{0};
    while (bsx::ReturnTypes::RETRY == backfill(m, start_height, PART)) {
        replyHeaderBatches(m, chain, -1, PART);
        munit_assert_int(++rounds, <, 4);
    }
    const int lowered = c_i->anchorHeight();
    munit_assert_int(lowered, <=, start_height);
    munit_assert_int(lowered, >=, low + 1);
    bsx::BlockIndex *index = c_i->getBlockIndexAtHeight(start_height);
    munit_assert(index != nullptr);
    uint256 hash;
    munit_assert_int(0, ==, chain.at(start_height)->getBlockHash(hash));
    munit_assert(*index->m_pblock_hash == hash);
    munit_assert(c_i->getBlockIndexAtHeight(lowered)->m_chain_work <
                 c_i->getBlockIndexAtHeight(anchor_height)->m_chain_work);
    munit_assert_int(storedAnchorHeight(m, start_height, PART), ==, lowered);
    munit_assert_int(verifiedHeight(m, PART), ==, anchor_height);
    m.finalise();
    return MUNIT_OK;
}

static void payInReply(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id,
                       bsx::ElectrumMessageTypes message_type, const nlohmann::json &result,
                       const std::vector<unsigned char> &txid = {},
                       int height = -1) NO_THREAD_SAFETY_ANALYSIS;

static void payInReply(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id,
                       bsx::ElectrumMessageTypes message_type, const nlohmann::json &result,
                       const std::vector<unsigned char> &txid, int height)
{
    int64_t watched_id{0};
    munit_assert_int(0, ==, m.depositWatchId(watched_id, deposit_id));
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = LTC;
    response->m_request.m_message_type = message_type;
    response->m_request.m_watched_id = watched_id;
    response->m_request.m_txid = txid;
    response->m_request.m_height = height;
    response->m_jdata = {{"result", result}};
    munit_assert_int(0, ==, m.processElectrumResponse(response));
}

static int64_t payInReceived(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id)
    NO_THREAD_SAFETY_ANALYSIS;

static int64_t payInReceived(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<bsx::DepositInfo> rows;
    munit_assert_int(0, ==, m.loadDeposits(rows, {bsx::FilterData("deposit_id", deposit_id)}));
    m.closeDB();
    munit_assert_size(rows.size(), ==, 1);
    return rows[0].m_received;
}

MunitResult test_recovered_pay_in_below_the_anchor_is_counted(const MunitParameter params[],
                                                              void *data) NO_THREAD_SAFETY_ANALYSIS
{
    const int low = 1500, funded = 2000, anchor_height = 3000;
    const int64_t value = 5000000;
    bsx::BSXModule m;
    start(m, "pay_in_backfill", 0x5c);
    auto c_i = m.ci(LTC);

    const std::vector<unsigned char> deposit_id(20, 0x77);
    std::vector<unsigned char> script;
    munit_assert_int(0, ==, c_i->getScriptForPubkeyHash(script, deposit_id));
    auto tx = c_i->getTransaction();
    auto txin = tx->makeInput();
    auto prevout = c_i->getOutpoint();
    memset(prevout->txid_data(), 0x41, 32);
    munit_assert_int(0, ==, txin->setPrevout(prevout.get()));
    tx->m_vin.push_back(std::move(txin));
    auto txout = tx->makeOutput();
    *txout->script() = script;
    txout->setValue(value);
    tx->m_vout.push_back(std::move(txout));
    std::vector<unsigned char> tx_bytes, txid(32);
    munit_assert(tx->to_bytes(tx_bytes) > 0);
    munit_assert_int(0, ==, tx->getTxid(txid.data()));
    tx->m_vout[0]->setValue(value + 1);
    std::vector<unsigned char> made_up_bytes, made_up_txid(32);
    munit_assert(tx->to_bytes(made_up_bytes) > 0);
    munit_assert_int(0, ==, tx->getTxid(made_up_txid.data()));

    // A reorg moved the coin a block below the height the deposit was recovered from
    const int mined = funded - 1;
    const int below_margin = bsx::BSXModule::depositLowestHeight(funded) - 1;
    const auto chain = minedChain(c_i, low, anchor_height, {{mined, txid}});
    const std::vector<unsigned char> chain_work(32, 0x01);
    munit_assert(nullptr != c_i->newChainAnchorDBLock(anchor_height, uint256(chain_work.data(), 32),
                                                      chain.at(anchor_height),
                                                      chain.at(anchor_height - 1)));

    const int64_t now = m.getTime();
    bsx::DepositInfo deposit;
    deposit.m_deposit_id = deposit_id;
    deposit.m_coin_type = LTC;
    deposit.m_script = script;
    deposit.m_state = bsx::DepositStates::RECOVERED;
    deposit.m_created_at = now;
    deposit.m_expire_at = now + bsx::BSXModule::DEPOSIT_VALID_SECONDS;
    deposit.m_created_height = funded;
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.openDB());
        munit_assert_int(0, ==, m.saveDeposit(deposit));
        m.closeDB();
    }
    munit_assert_int(0, ==, m.activateDeposits());
    munit_assert_int(c_i->m_height_lowest_active, ==, bsx::BSXModule::depositLowestHeight(funded));

    // Listed further below the height the deposit was recovered from than a reorg moves a
    // coin, a coin asks for no headers
    payInReply(m, deposit_id, bsx::ElectrumMessageTypes::LIST_UNSPENT,
               nlohmann::json::array({{{"tx_hash", bsx::hex_str(made_up_txid)},
                                       {"tx_pos", 0},
                                       {"height", below_margin},
                                       {"value", value + 1}}}));
    payInReply(m, deposit_id, bsx::ElectrumMessageTypes::DEPOSIT_TX, bsx::hex_str(made_up_bytes),
               made_up_txid);
    munit_assert_int64(payInReceived(m, deposit_id), ==, 0);
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert(!m.m_recovery_backfills.count(LTC));
    }

    const nlohmann::json unspent = nlohmann::json::array(
        {{{"tx_hash", bsx::hex_str(txid)}, {"tx_pos", 0}, {"height", mined}, {"value", value}}});
    payInReply(m, deposit_id, bsx::ElectrumMessageTypes::LIST_UNSPENT, unspent);
    payInReply(m, deposit_id, bsx::ElectrumMessageTypes::DEPOSIT_TX, bsx::hex_str(tx_bytes), txid);
    munit_assert_int64(payInReceived(m, deposit_id), ==, 0);
    munit_assert_size(headerBatchesAsked(m).size(), >, 0);

    int rounds{0};
    while (c_i->anchorHeight() > mined) {
        replyHeaderBatches(m, chain);
        payInReply(m, deposit_id, bsx::ElectrumMessageTypes::LIST_UNSPENT, unspent);
        munit_assert_int(++rounds, <, 4);
    }
    payInReply(m, deposit_id, bsx::ElectrumMessageTypes::DEPOSIT_PROOF,
               {{"block_height", mined}, {"merkle", nlohmann::json::array()}, {"pos", 0}}, txid,
               mined);
    munit_assert_int64(payInReceived(m, deposit_id), ==, value);
    m.finalise();
    return MUNIT_OK;
}

static void saveFollowerSwap(bsx::BSXModule &m, const std::vector<unsigned char> &swap_id,
                             bool recovered, int64_t accepted_ago = 0) NO_THREAD_SAFETY_ANALYSIS;

static void saveFollowerSwap(bsx::BSXModule &m, const std::vector<unsigned char> &swap_id,
                             bool recovered, int64_t accepted_ago)
{
    bsx::SwapInfo swap_info;
    swap_info.m_swap_id = swap_id;
    swap_info.m_created_at = m.getTime() - accepted_ago;
    swap_info.m_request_id = bsx::RequestId(28, swap_id[0]);
    swap_info.m_coin_from = BTC;
    swap_info.m_coin_to = LTC;
    swap_info.m_participating = true;
    swap_info.m_state = bsx::SwapStates::SCRIPT_COIN_LOCKED;
    swap_info.m_fee_outputs = {0x00};
    auto c_i = m.ci(LTC);
    munit_assert_int(0, ==, c_i->getPubkey(swap_info.m_Kbl, bsx::secure_bytes(32, swap_id[0])));
    munit_assert_int(0, ==, c_i->getPubkey(swap_info.m_Kbf, bsx::secure_bytes(32, 0x22)));
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    int64_t rowid;
    munit_assert_int(0, ==, m.saveSwapInfo(rowid, swap_info));
    if (recovered) {
        munit_assert_int(0, ==, m.logEvent(swap_id, bsx::EventLogTypes::SWAP_RECOVERED));
    }
    m.closeDB();
}

static std::pair<int64_t, int64_t>
lockBState(bsx::BSXModule &m, const std::vector<unsigned char> &swap_id) NO_THREAD_SAFETY_ANALYSIS;

static std::pair<int64_t, int64_t> lockBState(bsx::BSXModule &m,
                                              const std::vector<unsigned char> &swap_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    bsx::SwapTx stx;
    const std::vector<bsx::FilterData> tx_filters = {
        bsx::FilterData("swap_id", swap_id), bsx::FilterData("tx_type", int(bsx::TxTypes::B_LOCK))};
    const int64_t rows = 0 == m.loadSwapTx(stx, tx_filters) ? 1 : 0;
    int64_t warnings{0};
    munit_assert_int(
        0, ==,
        m.countEvents(warnings, {bsx::FilterData("swap_id", swap_id),
                                 bsx::FilterData("event_type", bsx::EventLogTypes::WARNING)}));
    m.closeDB();
    return {rows, warnings};
}

static int64_t lockBHistoryAsked(bsx::BSXModule &m, const std::vector<unsigned char> &swap_id)
    NO_THREAD_SAFETY_ANALYSIS;

static int64_t lockBHistoryAsked(bsx::BSXModule &m, const std::vector<unsigned char> &swap_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    auto it = m.m_recovery_lock_b.find(swap_id);
    munit_assert(it != m.m_recovery_lock_b.end());
    munit_assert_false(it->second.m_answered);
    return it->second.m_watched_id;
}

static void replyLockBHistory(bsx::BSXModule &m, int64_t watched_id, const nlohmann::json &history)
{
    auto response = std::make_shared<bsx::ElectrumResponse>();
    response->m_coin_type = LTC;
    response->m_request.m_message_type = bsx::ElectrumMessageTypes::RECOVERY_LOCK_B_HISTORY;
    response->m_request.m_watched_id = watched_id;
    response->m_jdata["result"] = history;
    munit_assert_int(0, ==, m.processElectrumResponse(response));
}

MunitResult test_recovery_holds_lock_b(const MunitParameter params[], void *data)
{
    bsx::BSXModule m;
    start(m, "hold", 0x5a);
    const std::vector<unsigned char> sent_id(28, 0x41), unsent_id(28, 0x43), live_id(28, 0x42);
    saveFollowerSwap(m, sent_id, true);
    saveFollowerSwap(m, unsent_id, true);
    saveFollowerSwap(m, live_id, false);
    bsx::Action action;
    action.m_action_type = bsx::ActionTypes::SEND_LOCK_TXB;

    // The app before the restore sent it: the chain's lock tx b script has a tx
    action.m_linked_id = sent_id;
    munit_assert_int(bsx::ReturnTypes::RETRY, ==, m.sendSwapLockBTx(action));
    replyLockBHistory(m, lockBHistoryAsked(m, sent_id),
                      nlohmann::json::array({{{"tx_hash", std::string(64, 'b')}, {"height", 0}}}));
    munit_assert_int(bsx::ReturnTypes::REMOVE, ==, m.sendSwapLockBTx(action));
    const auto held = lockBState(m, sent_id);
    munit_assert_int64(held.first, ==, 0);
    munit_assert_int64(held.second, ==, 1);

    // It never sent one: the hold ends and this app builds it
    action.m_linked_id = unsent_id;
    munit_assert_int(bsx::ReturnTypes::RETRY, ==, m.sendSwapLockBTx(action));
    replyLockBHistory(m, lockBHistoryAsked(m, unsent_id), nlohmann::json::array());
    m.sendSwapLockBTx(action);
    munit_assert_int64(lockBState(m, unsent_id).second, ==, 0);

    // Nothing on chain, but accepted longer ago than the long accept timeout: not sent
    const std::vector<unsigned char> stale_id(28, 0x44);
    saveFollowerSwap(m, stale_id, true, m.m_settings.m_lock_tx_a_long_timeout + 60);
    action.m_linked_id = stale_id;
    munit_assert_int(bsx::ReturnTypes::RETRY, ==, m.sendSwapLockBTx(action));
    replyLockBHistory(m, lockBHistoryAsked(m, stale_id), nlohmann::json::array());
    munit_assert_int(bsx::ReturnTypes::REMOVE, ==, m.sendSwapLockBTx(action));
    const auto stale = lockBState(m, stale_id);
    munit_assert_int64(stale.first, ==, 0);
    munit_assert_int64(stale.second, ==, 1);

    // The same swap not recovered goes on past the hold
    action.m_linked_id = live_id;
    m.sendSwapLockBTx(action);
    munit_assert_int64(lockBState(m, live_id).second, ==, 0);
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_size(m.m_recovery_lock_b.size(), ==, 0);
    }

    m.finalise();
    return MUNIT_OK;
}

class AskModule : public bsx::BSXModule {
  public:
    int sendMessage(const bsx::npb::NonProtobuf &msg, std::vector<unsigned char> *smsg_id,
                    int64_t timestamp) override
    {
        if (msg.messageType() == bsx::npb::GLUE_SWAP_RECOVERY_REQUEST) {
            ++m_asked;
        }
        return 0;
    }
    int m_asked{0};
};

static void connect(AskModule &m, int64_t handshake_at) NO_THREAD_SAFETY_ANALYSIS;

static void connect(AskModule &m, int64_t handshake_at)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    m.m_bridge->m_state = 1;
    m.m_bridge->m_last_handshake = handshake_at;
    m.checkSwapRecoveryAsk();
}

static void scanDeposits(bsx::BSXModule &m) NO_THREAD_SAFETY_ANALYSIS;

static void scanDeposits(bsx::BSXModule &m)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    m.checkDepositScans(m.getTime());
    m.checkViewKeyDepositScans(m.getTime());
}

static void setKV(bsx::BSXModule &m, const char *key, int64_t value) NO_THREAD_SAFETY_ANALYSIS;

static void setKV(bsx::BSXModule &m, const char *key, int64_t value)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    munit_assert_int(0, ==, value ? m.setKVInt(key, value) : m.deleteKVInt(key));
    m.closeDB();
}

static bool answered(bsx::BSXModule &m) NO_THREAD_SAFETY_ANALYSIS;

static bool answered(bsx::BSXModule &m)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    int64_t at{0};
    const int rv = m.getKVInt("swap_recovery_answered", at);
    m.closeDB();
    return rv == 0;
}

MunitResult test_recovery_asks_after_a_restore(const MunitParameter params[], void *data)
{
    bsx::BSXModule app;
    start(app, "app", 0x5a);
    const Accepted s = acceptedSwap(app);
    AskModule m;
    start(m, "ask", 0x5a, true, false);
    m.m_bridge_enabled = true;

    connect(m, 100);
    munit_assert_int(m.m_asked, ==, 0);

    // Restored: asked once a connection, and only once its deposit scans are done
    setKV(m, "restore_birthday", 1793664000);
    connect(m, 200);
    munit_assert_int(m.m_asked, ==, 0);
    scanDeposits(m);
    connect(m, 200);
    munit_assert_int(m.m_asked, ==, 1);
    connect(m, 200);
    munit_assert_int(m.m_asked, ==, 1);

    // Half an answer is asked again on the next connection; the whole one ends the asking
    munit_assert_int(0, ==, deliver(m, recoveryEntry(s, 2, 0)));
    munit_assert_false(answered(m));
    connect(m, 300);
    munit_assert_int(m.m_asked, ==, 2);
    deliver(m, recoveryEntry(s, 2, 1));
    munit_assert_true(answered(m));
    connect(m, 400);
    munit_assert_int(m.m_asked, ==, 2);

    setKV(m, "swap_recovery_answered", 0);
    munit_assert_int(0, ==, deliver(m, recoveryEntry(s, 0)));
    munit_assert_true(answered(m));

    m.m_bridge_enabled = false;
    m.m_bridge->m_state = 0;
    app.finalise();
    m.finalise();
    return MUNIT_OK;
}

MunitResult test_recovery_asks_after_a_host_restore(const MunitParameter params[],
                                                    void *data) NO_THREAD_SAFETY_ANALYSIS
{
    AskModule m;
    start(m, "host_restore", 0x5b, true, false, "2026-11-01");
    m.m_bridge_enabled = true;
    connect(m, 100);
    munit_assert_int(m.m_asked, ==, 0);
    scanDeposits(m);
    connect(m, 200);
    munit_assert_int(m.m_asked, ==, 1);
    m.m_bridge_enabled = false;
    m.m_bridge->m_state = 0;
    m.finalise();

    // A later start with another birthday keeps where the scans began
    AskModule again;
    start(again, "host_restore", 0x5b, false, false, "2026-11-10");
    int64_t birthday{0};
    {
        BSX_SCOPED_LOCK lock(again.m_mtx_db);
        munit_assert_int(0, ==, again.openDB());
        munit_assert_int(0, ==, again.getKVInt("restore_birthday", birthday));
        again.closeDB();
    }
    munit_assert_int64(birthday, ==, 1793491200);
    again.finalise();
    return MUNIT_OK;
}

MunitResult test_recovery_skipped_scans_and_asks_nothing(const MunitParameter params[],
                                                         void *data) NO_THREAD_SAFETY_ANALYSIS
{
    // initialise loads only config.json's coins, and records the skip for those
    const std::string coins =
        R"({"chain":"regtest","client":"test","coins":{"ltc":{"enabled":true},"btc":{"enabled":true}}})";
    AskModule scanned;
    start(scanned, "skip_recovery_control", 0x5c, true, false, "2026-11-01", false, coins);
    std::map<int64_t, uint32_t> pending;
    {
        BSX_SCOPED_LOCK lock(scanned.m_mtx_db);
        scanned.checkDepositScans(scanned.getTime());
    }
    munit_assert_int(0, ==, scanned.depositScanPending(pending, LTC));
    scanned.finalise();

    AskModule m;
    start(m, "skip_recovery", 0x5d, true, false, "2026-11-01", true, coins);
    m.m_bridge_enabled = true;
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        m.checkDepositScans(m.getTime());
    }
    for (int coin : {LTC, BTC}) {
        munit_assert_int(2, ==, m.depositScanPending(pending, coin));
    }
    scanDeposits(m);
    munit_assert(answered(m));
    connect(m, 100);
    munit_assert_int(m.m_asked, ==, 0);
    m.m_bridge_enabled = false;
    m.m_bridge->m_state = 0;
    m.finalise();
    return MUNIT_OK;
}

static bool hasWork(bsx::BSXModule &m)
{
    bool has_work{false};
    munit_assert_int(0, ==, m.hasActiveSwaps(has_work));
    return has_work;
}

static nlohmann::json recoveryInfo(bsx::BSXModule &m)
{
    nlohmann::json ji;
    munit_assert_int(0, ==, m.getInfo(ji));
    return ji.value("swap_recovery", nlohmann::json());
}

MunitResult test_a_pending_recovery_keeps_the_app_active(const MunitParameter params[],
                                                         void *data) NO_THREAD_SAFETY_ANALYSIS
{
    const std::string coins =
        R"({"chain":"regtest","client":"test","coins":{"ltc":{"enabled":true},"btc":{"enabled":true}}})";
    bsx::BSXModule app;
    start(app, "app", 0x5a);
    const Accepted s = acceptedSwap(app);

    bsx::BSXModule m;
    start(m, "pending_recovery", 0x5a, true, false, "", false, coins);
    munit_assert_false(hasWork(m));
    munit_assert_true(recoveryInfo(m).is_null());

    setKV(m, "restore_birthday", 1793664000);
    munit_assert_true(hasWork(m));
    munit_assert_int(recoveryInfo(m).value("count", -1), ==, 0);
    setKV(m, "swap_recovery_answered", m.getTime());
    munit_assert_false(hasWork(m));
    munit_assert_true(recoveryInfo(m).is_null());

    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        m.checkDepositScans(m.getTime());
    }
    std::map<int64_t, uint32_t> pending;
    munit_assert_int(0, ==, m.depositScanPending(pending, LTC));
    m.m_running.store(true);
    munit_assert_true(hasWork(m));
    m.m_running.store(false);
    munit_assert_false(hasWork(m));

    munit_assert_int(0, ==, deliver(m, recoveryEntry(s)));
    munit_assert_size(queuedRecoveries(m), ==, 1);
    munit_assert_true(hasWork(m));
    munit_assert_int(recoveryInfo(m).value("count", -1), ==, 1);

    app.finalise();
    m.finalise();
    return MUNIT_OK;
}

static void expireAt(bsx::BSXModule &m, int64_t now) NO_THREAD_SAFETY_ANALYSIS;

static void expireAt(bsx::BSXModule &m, int64_t now)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.expireSwapData(now));
}

MunitResult test_a_queued_recovery_holds_off_expiry(const MunitParameter params[],
                                                    void *data) NO_THREAD_SAFETY_ANALYSIS
{
    bsx::BSXModule m;
    start(m, "later", 0x5c);
    const int64_t now = m.getTime();
    const bsx::RequestId request_id(28, 0x61);
    bsx::npb::SwapSetup setup;
    setup.swap_request_id = request_id;
    std::vector<unsigned char> setup_payload{bsx::npb::GLUE_SWAP_SETUP};
    munit_assert_int(0, ==, setup.to_bytes(setup_payload, true));
    const std::vector<unsigned char> setup_msg_id(28, 0x62);
    std::vector<unsigned char> swap_id;
    munit_assert_int(0, ==,
                     bsx::npb::payloadId(swap_id, bsx::npb::GLUE_SWAP_SETUP, setup_msg_id,
                                         setup_payload.data() + 1, setup_payload.size() - 1));
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.openDB());
        std::vector<unsigned char> stored_id(request_id);
        bsx::db::SwapRequestData request;
        request.m_protocol_version = MBSX_PROTOCOL_VERSION;
        request.m_created_at = now - 7200;
        request.m_request_id = stored_id.data();
        request.m_state = bsx::SwapRequestStates::ACCEPT_SENT;
        bsx::npb::SwapRequest sr;
        sr.coin_type_from = LTC;
        sr.coin_type_to = BTC;
        sr.expire_at = now - 3600;
        int64_t rowid;
        munit_assert_int(0, ==, m.saveSwapRequest(rowid, request, sr, {}));
        bsx::SwapInfo swap_info;
        swap_info.m_swap_id = swap_id;
        swap_info.m_request_id = request_id;
        swap_info.m_coin_from = LTC;
        swap_info.m_coin_to = BTC;
        swap_info.m_state = bsx::SwapStates::RECEIVED;
        swap_info.m_expire_at = now - 3600;
        munit_assert_int(0, ==, m.saveSwapInfo(rowid, swap_info));
        bsx::Action recovery;
        recovery.m_linked_type = bsx::Concepts::SWAP_REQUEST;
        recovery.m_linked_id = request_id;
        recovery.m_created_at = now;
        recovery.m_trigger_at = now;
        recovery.m_action_type = bsx::ActionTypes::RECOVER_SWAP;
        munit_assert_int(0, ==, m.saveAction(rowid, recovery));
        munit_assert_int(0, ==, m.closeDB());
    }
    auto states = [&]() {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.openDB());
        std::vector<bsx::SwapRequestInfo> requests;
        munit_assert_int(0, ==, m.getSwapRequestList(requests, &request_id));
        munit_assert_size(requests.size(), ==, 1);
        bsx::SwapInfo swap_info;
        std::vector<std::string> fields = {"state"};
        munit_assert_int(0, ==, m.loadSwapInfo(swap_info, swap_id, &fields));
        munit_assert_int(0, ==, m.closeDB());
        return std::pair{requests[0].m_state, swap_info.m_state};
    };

    expireAt(m, now);
    munit_assert_int(states().first, ==, bsx::SwapRequestStates::ACCEPT_SENT);
    munit_assert_int(states().second, ==, bsx::SwapStates::RECEIVED);

    bsx::BSXModule::RecoveredSwap recovered;
    recovered.m_glue_messages.emplace_back(setup_msg_id, setup_payload);
    std::vector<unsigned char> pending_id;
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_false(m.recoveredSignPending(pending_id, recovered));
        recovered.m_sign_payload = {bsx::npb::GLUE_SWAP_SIGN};
        munit_assert_true(m.recoveredSignPending(pending_id, recovered));
    }
    munit_assert(pending_id == swap_id);

    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.openDB());
        munit_assert_int(
            0, ==,
            m.removeActions({bsx::FilterData("action_type", (int)bsx::ActionTypes::RECOVER_SWAP)}));
        munit_assert_int(0, ==, m.closeDB());
    }
    expireAt(m, now);
    munit_assert_int(states().first, ==, bsx::SwapRequestStates::EXPIRED);
    munit_assert_int(states().second, ==, bsx::SwapStates::EXPIRED);
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_false(m.recoveredSignPending(pending_id, recovered));
    }

    m.finalise();
    return MUNIT_OK;
}

MunitResult test_an_unsigned_swap_ends_with_its_request(const MunitParameter params[],
                                                        void *data) NO_THREAD_SAFETY_ANALYSIS
{
    bsx::BSXModule m;
    start(m, "unsigned", 0x5d);
    const int64_t now = m.getTime();
    auto save = [&](unsigned char id, int swap_state) {
        const bsx::RequestId request_id(28, id);
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.openDB());
        std::vector<unsigned char> stored_id(request_id);
        bsx::db::SwapRequestData request;
        request.m_protocol_version = MBSX_PROTOCOL_VERSION;
        request.m_created_at = now - 600;
        request.m_request_id = stored_id.data();
        request.m_state = bsx::SwapRequestStates::ACCEPT_SENT;
        bsx::npb::SwapRequest sr;
        sr.coin_type_from = LTC;
        sr.coin_type_to = BTC;
        sr.expire_at = now;
        int64_t rowid;
        munit_assert_int(0, ==, m.saveSwapRequest(rowid, request, sr, {}));
        bsx::SwapInfo swap_info;
        swap_info.m_swap_id.assign(28, id + 1);
        swap_info.m_request_id = request_id;
        swap_info.m_coin_from = LTC;
        swap_info.m_coin_to = BTC;
        swap_info.m_initiating = true;
        swap_info.m_state = swap_state;
        swap_info.m_expire_at = now + 1200;
        munit_assert_int(0, ==, m.saveSwapInfo(rowid, swap_info));
        munit_assert_int(0, ==, m.closeDB());
        return swap_info.m_swap_id;
    };
    auto states = [&](unsigned char id) {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.openDB());
        const bsx::RequestId request_id(28, id);
        std::vector<bsx::SwapRequestInfo> requests;
        munit_assert_int(0, ==, m.getSwapRequestList(requests, &request_id));
        munit_assert_size(requests.size(), ==, 1);
        bsx::SwapInfo swap_info;
        std::vector<std::string> fields = {"state"};
        munit_assert_int(
            0, ==, m.loadSwapInfo(swap_info, std::vector<unsigned char>(28, id + 1), &fields));
        munit_assert_int(0, ==, m.closeDB());
        return std::pair{requests[0].m_state, swap_info.m_state};
    };
    auto reported_expiry = [&](const std::vector<unsigned char> &swap_id) {
        nlohmann::json si;
        munit_assert_int(0, ==, m.getSwapInfo(si, swap_id));
        return si["expire_at"].get<std::string>();
    };
    const auto unsigned_swap = save(0x71, bsx::SwapStates::RECEIVED);
    const auto awaiting = save(0x73, bsx::SwapStates::AWAITING_LOCK_SIGS);
    munit_assert(reported_expiry(unsigned_swap) == bsx::unix_to_iso(now));
    munit_assert(reported_expiry(awaiting) == bsx::unix_to_iso(now + 1200));

    expireAt(m, now - 1);
    munit_assert_int(states(0x71).first, ==, bsx::SwapRequestStates::ACCEPT_SENT);
    munit_assert_int(states(0x71).second, ==, bsx::SwapStates::RECEIVED);

    expireAt(m, now);
    munit_assert_int(states(0x71).first, ==, bsx::SwapRequestStates::EXPIRED);
    munit_assert_int(states(0x71).second, ==, bsx::SwapStates::EXPIRED);
    munit_assert_int(states(0x73).first, ==, bsx::SwapRequestStates::ACCEPT_SENT);
    munit_assert_int(states(0x73).second, ==, bsx::SwapStates::AWAITING_LOCK_SIGS);

    expireAt(m, now + 1199);
    munit_assert_int(states(0x73).second, ==, bsx::SwapStates::AWAITING_LOCK_SIGS);
    expireAt(m, now + 1200);
    munit_assert_int(states(0x73).first, ==, bsx::SwapRequestStates::ACCEPT_SENT);
    munit_assert_int(states(0x73).second, ==, bsx::SwapStates::TIMEDOUT);

    m.finalise();
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"test_a_queued_recovery_holds_off_expiry", test_a_queued_recovery_holds_off_expiry,
     NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_an_unsigned_swap_ends_with_its_request",
     test_an_unsigned_swap_ends_with_its_request, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_a_pending_recovery_keeps_the_app_active",
     test_a_pending_recovery_keeps_the_app_active, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_recovery_asks_after_a_restore", test_recovery_asks_after_a_restore, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_recovery_skipped_scans_and_asks_nothing",
     test_recovery_skipped_scans_and_asks_nothing, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_recovery_asks_after_a_host_restore", test_recovery_asks_after_a_host_restore,
     NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_recovery_holds_lock_b", test_recovery_holds_lock_b, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_recovery_backfills_below_the_anchor", test_recovery_backfills_below_the_anchor,
     NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_recovery_backfills_to_the_chain_start",
     test_recovery_backfills_to_the_chain_start, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_recovery_backfills_part_below_the_anchor",
     test_recovery_backfills_part_below_the_anchor, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_recovered_pay_in_below_the_anchor_is_counted",
     test_recovered_pay_in_below_the_anchor_is_counted, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_a_request_sends_and_keeps_its_limits", test_a_request_sends_and_keeps_its_limits,
     NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_recovery_rebuilds_the_accepted_offer", test_recovery_rebuilds_the_accepted_offer,
     NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_recovery_rebuilds_an_offer_at_another_version",
     test_recovery_rebuilds_an_offer_at_another_version, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_recovery_refuses_a_request_below_the_minimum_version",
     test_recovery_refuses_a_request_below_the_minimum_version, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"test_recovery_refuses_what_the_app_never_sent",
     test_recovery_refuses_what_the_app_never_sent, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_recovery_height_search", test_recovery_height_search, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"test_recovery_start_height_from_headers", test_recovery_start_height_from_headers,
     NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_recovery_tests() { return tests; }
