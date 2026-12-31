/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "glue_config.h"
#include "munit.h"

#include "BSXContext.h"
#include "BSXModule.h"
#include "coins/types.h"
#include "coins/xmr/xmr.h"
#include "fake_http_server.h"
#include "util/str.h"
#include "util/tinyformat.h"
#include "wallet/native_wallet.h"
#include "wallet/xmr/chain.h"

#include "common/base58.h"
#include "crypto/crypto.h"
#include "crypto/hash.h"
#include "crypto/util.h"
#include "messages_npb.h"
#include "ringct/rctOps.h"
#include "version.h"
#include "xmr_fake_chain.h"
#include "xmr_swap_helpers.h"
#include "xmr_wallet_helpers.h"

#include "wallet/xmr/account_wallet.h"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <thread>

namespace {

int initialiseWith(bsx::BSXModule &m, const std::string &dir, const std::string &config)
{
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    std::ofstream f(dir + "/config.json");
    f << config;
    f.close();
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::REGTEST);
    m.m_bridge_enabled = false;
    writeGlueKey(dir);
    return m.initialise(/* start_thread */ false);
}

} // namespace

MunitResult test_xmr_daemon_trust_anchors(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_xmr_anchors";
    bsx::BSXModule m;
    munit_assert_int(
        0, ==,
        initialiseWith(m, dir,
                       "{\"chain\":\"regtest\",\"client\":\"test\","
                       "\"coins\":{\"xmr\":{\"enabled\":true,\"monerod\":[{\"url\":"
                       "\"https://127.0.0.1:1\",\"verify_certs_mode\":\"strict\"}]}}}"));
    munit_assert_int(0, ==, m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
        auto *xmr_chain = dynamic_cast<bsx::xmr::Chain *>(&chain);
        munit_assert_not_null(xmr_chain);
        munit_assert_size(xmr_chain->daemons().size(), ==, 1);
        munit_assert_false(xmr_chain->daemons().front()->tlsOptions().ca_pem.empty());
        return 0;
    }));
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_xmr_module_config(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_xmr_config";
    {
        bsx::BSXModule m;
        munit_assert_int(0, ==,
                         initialiseWith(m, dir,
                                        "{\"chain\":\"regtest\",\"client\":\"test\","
                                        "\"coins\":{\"xmr\":{\"enabled\":true,"
                                        "\"monerod\":[{\"url\":\"http://127.0.0.1:1\"},{\"url\":"
                                        "\"http://127.0.0.1:2\",\"disabled\":true}]}}}"));
        auto c_i = m.ci(bsx::Coins::XMR);
        munit_assert_not_null(c_i.get());
        munit_assert_true(c_i->viewKeyChain());
        nlohmann::json info;
        munit_assert_int(0, ==, m.getInfo(info));
        munit_assert_int(info["coins"]["XMR"]["daemons"].get<int>(), ==, 1);
        munit_assert_int(info["coins"]["XMR"]["chain_height"].get<int>(), ==, -1);
        m.finalise();
    }
    {
        bsx::BSXModule m;
        munit_assert_int(0, ==,
                         initialiseWith(m, dir,
                                        "{\"chain\":\"regtest\",\"client\":\"test\","
                                        "\"coins\":{\"xmr\":{\"enabled\":true,"
                                        "\"monerod\":[]}}}"));
        nlohmann::json info;
        munit_assert_int(0, ==, m.getInfo(info));
        munit_assert_false(info["coins"]["XMR"].contains("daemons"));
        m.finalise();
    }
    {
        bsx::BSXModule m;
        munit_assert_int(0, !=,
                         initialiseWith(m, dir,
                                        "{\"chain\":\"regtest\",\"client\":\"test\","
                                        "\"coins\":{\"xmr\":{\"enabled\":true,"
                                        "\"monerod\":[{\"url\":\"https://127.0.0.1:1\","
                                        "\"verify_certs_mode\":\"nonsense\"}]}}}"));
        m.finalise();
    }
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

// No module thread runs, so nothing contends for the private locks
static int sendHandshake(bsx::BSXModule &m,
                         const std::vector<unsigned char> &coins) NO_THREAD_SAFETY_ANALYSIS;

static int sendHandshake(bsx::BSXModule &m, const std::vector<unsigned char> &coins)
{
    bsx::npb::Handshake handshake;
    handshake.version = MBSX_PROTOCOL_VERSION;
    handshake.chain = bsx::ChainParams::REGTEST;
    handshake.coins = coins;
    std::vector<unsigned char> msg{bsx::npb::GLUE_HANDSHAKE};
    munit_assert(0 == handshake.to_bytes(msg, true));
    return m.processHandshake(std::vector<unsigned char>(28, 0x01), msg);
}

static int sendBlockHeader(bsx::BSXModule &m,
                           const std::vector<unsigned char> &msg) NO_THREAD_SAFETY_ANALYSIS;

static int sendBlockHeader(bsx::BSXModule &m, const std::vector<unsigned char> &msg)
{
    return m.processBlockHeader(std::vector<unsigned char>(28, 0x01), msg);
}

MunitResult test_xmr_module_handshake(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_xmr_handshake";
    bsx::BSXModule m;
    munit_assert_int(0, ==,
                     initialiseWith(m, dir,
                                    "{\"chain\":\"regtest\",\"client\":\"test\","
                                    "\"coins\":{\"part\":{\"enabled\":true},"
                                    "\"xmr\":{\"enabled\":true,\"monerod\":[{\"url\":"
                                    "\"http://127.0.0.1:1\"}]}}}"));
    bsx::npb::Handshake msg;
    munit_assert_int(0, ==, m.initHandshake(msg));
    munit_assert_size(msg.coins.size(), ==, 2);
    const std::set<unsigned char> listed(msg.coins.begin(), msg.coins.end());
    munit_assert_true(listed == std::set<unsigned char>({bsx::Coins::PART, bsx::Coins::XMR}));

    std::vector<unsigned char> coins{(unsigned char)bsx::Coins::XMR, 0x05};
    coins.resize(coins.size() + 32 + 200, 0);
    munit_assert_int(0, !=, sendHandshake(m, coins));
    munit_assert_int(0, ==, sendHandshake(m, {}));
    munit_assert_false(m.ci(bsx::Coins::XMR)->m_bridge_supported);
    coins.resize(2 + 31, 0x07);
    munit_assert_int(0, !=, sendHandshake(m, coins));
    coins.push_back(0x07);
    munit_assert_int(0, ==, sendHandshake(m, coins));
    munit_assert_true(m.ci(bsx::Coins::XMR)->m_bridge_supported);
    int anchor_state = -1;
    uint64_t anchor_height = 0;
    munit_assert_int(0, ==, m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
        anchor_state = chain.anchorState();
        anchor_height = chain.anchorHeight();
        return 0;
    }));
    munit_assert_int(anchor_state, ==, bsx::ViewKeyAnchorStates::PENDING);
    munit_assert_uint64(anchor_height, ==, 5);

    bsx::npb::BlockHeader header;
    header.coin_type = bsx::Coins::XMR;
    header.block_hash.assign(32, 0x01);
    header.block_height = 5;
    header.block_header.assign(80, 0);
    std::vector<unsigned char> header_msg{bsx::npb::GLUE_BLOCK_HEADER};
    munit_assert(0 == header.to_bytes(header_msg, true));
    munit_assert_int(0, !=, sendBlockHeader(m, header_msg));
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

struct FakeMonerod {
    std::atomic<uint64_t> block_weight{1000};
    std::atomic<size_t> headers{10};
    std::atomic<bool> broken{false};
    std::atomic<bool> broken_backlog{false};
    std::atomic<int> refused{0};

    std::string answer(const Received &request)
    {
        const nlohmann::json body = nlohmann::json::parse(request.body, nullptr, false);
        const std::string method = body.is_object() ? body.value("method", "") : "";
        if (broken || (broken_backlog && method == "get_txpool_backlog")) {
            ++refused;
            return reply("", 500);
        }
        if (method == "get_info") {
            return reply(rpcResult({{"height", 100},
                                    {"block_weight_limit", 600000},
                                    {"top_block_hash", std::string(64, 'a')},
                                    {"status", "OK"}}));
        }
        if (method == "get_fee_estimate") {
            return reply(rpcResult({{"fees", {20000, 80000, 320000, 4000000}},
                                    {"quantization_mask", 10000},
                                    {"status", "OK"}}));
        }
        if (method == "get_txpool_backlog") {
            return reply(rpcResult({{"status", "OK"}}));
        }
        if (method == "get_block_headers_range") {
            const uint64_t start = body["params"].value("start_height", (uint64_t)0);
            const uint64_t end = body["params"].value("end_height", (uint64_t)0);
            if (start > end || end >= 100) {
                return reply(
                    nlohmann::json({{"jsonrpc", "2.0"},
                                    {"id", "0"},
                                    {"error", {{"code", -2}, {"message", "Invalid end height"}}}})
                        .dump());
            }
            nlohmann::json list = nlohmann::json::array();
            for (uint64_t h = start; h <= end && list.size() < headers; ++h) {
                list.push_back({{"height", h}, {"block_weight", block_weight.load()}});
            }
            return reply(rpcResult({{"headers", list}, {"status", "OK"}}));
        }
        return reply(rpcResult({{"status", "Failed"}}));
    }
};

int64_t nowSeconds()
{
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

uint32_t awaitTier(bsx::xmr::Chain &chain, uint32_t expected, uint64_t &base_fee)
{
    uint32_t tier = 0;
    uint64_t mask = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < deadline) {
        chain.update(nowSeconds());
        if (0 == chain.feeRate(tier, base_fee, mask) && chain.chainHeight() == 99) {
            munit_assert_uint64(mask, ==, 10000);
            if (tier == expected) {
                return tier;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return tier;
}

void awaitRefusal(bsx::xmr::Chain &chain, FakeMonerod &fake)
{
    const int before = fake.refused;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (fake.refused == before && std::chrono::steady_clock::now() < deadline) {
        chain.update(nowSeconds());
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    munit_assert_int(fake.refused.load(), >, before);
    for (int i = 0; i < 40; ++i) {
        chain.update(nowSeconds());
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
}

MunitResult test_xmr_chain_fee_tier(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    FakeMonerod down, nine, up;
    down.broken = true;
    nine.headers = 9;
    FakeHttpServer down_server([&](const Received &r) { return down.answer(r); });
    FakeHttpServer nine_server([&](const Received &r) { return nine.answer(r); });
    FakeHttpServer up_server([&](const Received &r) { return up.answer(r); });
    int next_id = 1;
    auto daemon = [&](const FakeHttpServer &server) {
        auto d = std::make_shared<bsx::xmr::DaemonClient>();
        munit_assert_int(0, ==, d->initialise(server.url(), next_id++));
        return d;
    };
    uint64_t base_fee = 0;
    auto run = [&](std::vector<std::shared_ptr<bsx::xmr::DaemonClient>> daemons,
                   uint32_t expected) {
        bsx::xmr::Chain chain(ci, daemons);
        chain.m_info_retry_seconds = 0;
        munit_assert_int64(chain.chainHeight(), ==, -1);
        munit_assert_int(0, ==, chain.start());
        const uint32_t tier = awaitTier(chain, expected, base_fee);
        chain.stop();
        return tier;
    };

    up.block_weight = 250000;
    nine.block_weight = 250000;
    FakeMonerod second_up;
    second_up.block_weight = 250000;
    FakeHttpServer second_up_server([&](const Received &r) { return second_up.answer(r); });
    munit_assert_uint32(run({daemon(down_server), daemon(up_server), daemon(second_up_server)}, 2),
                        ==, 2);
    munit_assert_uint64(base_fee, ==, 80000);
    munit_assert_uint32(run({daemon(nine_server), daemon(up_server)}, 2), ==, 2);
    munit_assert_uint32(run({daemon(nine_server)}, 1), ==, 1);
    up.block_weight = 1000;
    munit_assert_uint32(run({daemon(up_server)}, 1), ==, 1);
    munit_assert_uint64(base_fee, ==, 20000);

    FakeMonerod flaky;
    flaky.block_weight = 250000;
    FakeHttpServer flaky_server([&](const Received &r) { return flaky.answer(r); });
    bsx::xmr::Chain chain(ci, {daemon(flaky_server)});
    chain.m_info_refresh_seconds = 0;
    chain.m_info_retry_seconds = 0;
    munit_assert_int(0, ==, chain.start());
    munit_assert_uint32(awaitTier(chain, 2, base_fee), ==, 2);
    uint32_t tier = 0;
    uint64_t mask = 0;
    flaky.broken_backlog = true;
    awaitRefusal(chain, flaky);
    munit_assert_int(0, ==, chain.feeRate(tier, base_fee, mask));
    munit_assert_uint32(tier, ==, 1);
    flaky.broken = true;
    awaitRefusal(chain, flaky);
    munit_assert_int(0, ==, chain.feeRate(tier, base_fee, mask));
    munit_assert_uint64(base_fee, ==, 20000);
    munit_assert_int64(chain.chainHeight(), ==, 99);
    chain.stop();

    bsx::xmr::Chain empty(ci, {});
    munit_assert_int(0, !=, empty.start());
    return MUNIT_OK;
}

MunitResult test_xmr_module_swap_keys(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_xmr_keys";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {"http://127.0.0.1:1"});
    bsx::ExtKey main_key(m);
    unsigned char seed[32], serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.encodeV(serialised));
    munit_assert_int(0, ==, m.setMainExtkey(serialised));
    auto ci = m.ci(bsx::Coins::XMR);

    int ground = 0;
    std::vector<std::vector<unsigned char>> seen;
    for (int key_no = 1; key_no <= 8; ++key_no) {
        const auto path = bsx::BSXModule::swapKeyPath(1793000000, 3, key_no);
        bsx::secure_bytes key, again;
        std::vector<unsigned char> pubkey, pubkey_again, expected_pubkey;
        munit_assert_int(0, ==, m.getWalletlessSwapKey(key, pubkey, bsx::Coins::XMR, path));
        munit_assert_int(0, ==, m.getWalletlessSwapKey(again, pubkey_again, bsx::Coins::XMR, path));
        munit_assert_true(key == again && pubkey == pubkey_again);
        munit_assert_int(0, ==, ci->getPubkey(expected_pubkey, key));
        munit_assert_true(pubkey == expected_pubkey);

        // bsx's grind: the first nonce child below the path that is a valid ed25519 scalar
        bsx::ExtKey base(m);
        munit_assert_int(0, ==, main_key.derivePath(base, strprintf("44h/%uh/0h", ci->slip44())));
        for (const uint32_t child_no : path) {
            munit_assert_int(0, ==, base.derive(base, child_no));
        }
        uint32_t nonce = 1;
        bsx::ExtKey child(m);
        for (;; ++nonce) {
            munit_assert_int(0, ==, base.derive(child, nonce));
            if (bsx::xmr::Interface::verifyKey(std::span(child.key(), 32))) {
                break;
            }
        }
        munit_assert_memory_equal(32, key.data(), child.key());
        ground += nonce > 1;
        seen.push_back(pubkey);
    }
    munit_assert_int(ground, >, 0);
    std::sort(seen.begin(), seen.end());
    munit_assert_true(std::adjacent_find(seen.begin(), seen.end()) == seen.end());

    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static void storeXmrFeeRule(bsx::BSXModule &m, const std::string &address,
                            const std::string &view_key = "") NO_THREAD_SAFETY_ANALYSIS;

// As the coin's wallets show it
static std::string walletViewKey(const bsx::secure_bytes &view_key)
{
    return bsx::hex_str(std::vector<unsigned char>(view_key.rbegin(), view_key.rend()));
}

static int verifySetup(bsx::BSXModule &m, bsx::SwapInfo &swap_info,
                       const bsx::npb::SwapSetup &setup,
                       const bsx::OfferData &offer) NO_THREAD_SAFETY_ANALYSIS;

static int verifySetup(bsx::BSXModule &m, bsx::SwapInfo &swap_info,
                       const bsx::npb::SwapSetup &setup, const bsx::OfferData &offer)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::string str_error;
    const int rv = m.verifyViewKeySetup(swap_info, setup, offer, str_error);
    munit_assert_int(0, ==, m.closeDB());
    return rv;
}

// The glue binds a private offer's DLEAG the same way
static std::vector<unsigned char> offerBinding(std::string_view role,
                                               const std::vector<unsigned char> &offer_id)
{
    std::vector<unsigned char> preimage(role.begin(), role.end()), msg32(32);
    preimage.insert(preimage.end(), offer_id.begin(), offer_id.end());
    munit_assert_int(0, ==, bsx::sha256(msg32.data(), preimage.data(), preimage.size()));
    return msg32;
}

MunitResult test_xmr_module_view_key_setup(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_xmr_setup";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {"http://127.0.0.1:1"});
    auto ci = m.ci(bsx::Coins::XMR);
    auto ci_ltc = m.ci(bsx::Coins::LTC);

    bsx::SwapInfo leading;
    leading.m_coin_from = bsx::Coins::LTC;
    leading.m_coin_to = bsx::Coins::XMR;
    leading.m_initiating = true;
    leading.m_created_at = 1793000000;
    leading.m_day_key_count = 2;
    bsx::secure_bytes kbsl;
    munit_assert_int(
        0, ==,
        m.getWalletlessSwapKey(kbsl, leading.m_Kbl, bsx::Coins::XMR,
                               bsx::BSXModule::swapKeyPath(1793000000, 2, bsx::KeyTypes::KBSL)));
    const bsx::secure_bytes kbsf = randomXmrKey();
    munit_assert_int(0, ==, ci->getPubkey(leading.m_Kbf, kbsf));
    bsx::OfferData no_fees;
    no_fees.m_kind = bsx::OfferKinds::PRIVATE;
    no_fees.m_offer_id.assign(28, 0x60);
    const std::vector<unsigned char> kbsf_bound =
        offerBinding("proof kbsf owned for swap", no_fees.m_offer_id);
    const std::vector<unsigned char> kbsl_bound =
        offerBinding("proof kbsl owned for swap", no_fees.m_offer_id);
    bsx::npb::SwapSetup setup;
    munit_assert_int(0, ==, ci->proveDLEAG(setup.kbs_dleag, kbsf, kbsf_bound.data()));
    const bsx::secure_bytes kbvf = randomXmrKey();
    setup.kbv.assign(kbvf.begin(), kbvf.end());

    bsx::SwapInfo checked = leading;
    munit_assert_int(0, ==, verifySetup(m, checked, setup, no_fees));
    std::vector<unsigned char> secp_kbsf, secp_kbsl;
    munit_assert_int(0, ==, ci_ltc->getPubkey(secp_kbsf, kbsf));
    munit_assert_int(0, ==, ci_ltc->getPubkey(secp_kbsl, kbsl));
    munit_assert_true(checked.m_Kbf_a == secp_kbsf);
    munit_assert_true(checked.m_Kbl_a == secp_kbsl);
    // The counterparty finds the same pair in the module's own proof
    std::vector<unsigned char> own_proof, own_secp, own_ed;
    munit_assert_int(0, ==, ci->proveDLEAG(own_proof, kbsl, kbsl_bound.data()));
    munit_assert_int(0, ==, ci->dleagPubkeys(own_secp, own_ed, own_proof, kbsl_bound.data()));
    munit_assert_true(own_secp == checked.m_Kbl_a && own_ed == leading.m_Kbl);
    bsx::secure_bytes loaded;
    munit_assert_int(0, ==, m.getKbsl(loaded, leading));
    munit_assert_true(loaded == kbsl);
    bsx::SwapInfo not_ours = leading;
    munit_assert_int(0, ==, ci->getPubkey(not_ours.m_Kbl, randomXmrKey()));
    munit_assert_int(1, ==, m.getKbsl(loaded, not_ours));

    const auto refused =
        [&](const std::function<void(bsx::SwapInfo &, bsx::npb::SwapSetup &, bsx::OfferData &)>
                &change) {
            bsx::SwapInfo swap_info = leading;
            bsx::npb::SwapSetup changed = setup;
            bsx::OfferData offer = no_fees;
            change(swap_info, changed, offer);
            return verifySetup(m, swap_info, changed, offer);
        };
    munit_assert_int(1, ==, refused([&](auto &, auto &s, auto &) {
                         munit_assert_int(
                             0, ==, ci->proveDLEAG(s.kbs_dleag, randomXmrKey(), kbsf_bound.data()));
                     }));
    munit_assert_int(1, ==, refused([](auto &, auto &s, auto &) { s.kbs_dleag[100] ^= 1; }));
    munit_assert_int(1, ==, refused([](auto &, auto &s, auto &) { s.kbs_dleag.resize(500); }));
    // Bound to the follower's role and the offer; a bridged offer's to nothing, as bsx's are
    munit_assert_int(1, ==, refused([&](auto &, auto &s, auto &) {
                         munit_assert_int(0, ==, ci->proveDLEAG(s.kbs_dleag, kbsf, nullptr));
                     }));
    munit_assert_int(1, ==, refused([&](auto &, auto &s, auto &) {
                         munit_assert_int(0, ==,
                                          ci->proveDLEAG(s.kbs_dleag, kbsf, kbsl_bound.data()));
                     }));
    munit_assert_int(1, ==, refused([](auto &, auto &, auto &o) { o.m_offer_id[0] ^= 1; }));
    munit_assert_int(1, ==,
                     refused([](auto &, auto &, auto &o) { o.m_kind = bsx::OfferKinds::BRIDGED; }));
    munit_assert_int(0, ==, refused([&](auto &, auto &s, auto &o) {
                         o.m_kind = bsx::OfferKinds::BRIDGED;
                         munit_assert_int(0, ==, ci->proveDLEAG(s.kbs_dleag, kbsf, nullptr));
                     }));
    munit_assert_int(1, ==, refused([&](auto &si, auto &, auto &) {
                         munit_assert_int(0, ==, ci->getPubkey(si.m_Kbf, randomXmrKey()));
                     }));
    munit_assert_int(1, ==, refused([](auto &, auto &s, auto &) { s.kbv.assign(32, 0xff); }));
    munit_assert_int(1, ==, refused([](auto &, auto &s, auto &) { s.kbv.clear(); }));
    munit_assert_int(1, ==, refused([](auto &si, auto &, auto &) { si.m_initiating = false; }));
    munit_assert_int(1, ==, refused([&](auto &si, auto &, auto &) {
                         munit_assert_int(0, ==, ci->getPubkey(si.m_Kbl, randomXmrKey()));
                     }));
    munit_assert_int(1, ==, refused([](auto &si, auto &, auto &) { si.m_day_key_count = 3; }));
    const auto fee = [](int lock) {
        bsx::npb::FeeOutput output;
        output.payer = bsx::npb::FEE_PARTY_APP;
        output.lock = lock;
        output.coin = bsx::Coins::LTC;
        output.address = "fee";
        output.amount = 1000;
        return output;
    };
    munit_assert_int(2, ==, refused([&](auto &, auto &, auto &o) {
                         munit_assert_int(0, ==,
                                          bsx::npb::packFeeOutputs(o.m_fee_outputs,
                                                                   {fee(bsx::npb::FEE_LOCK_A),
                                                                    fee(bsx::npb::FEE_LOCK_B)}));
                     }));
    munit_assert_int(0, ==, refused([&](auto &, auto &, auto &o) {
                         munit_assert_int(0, ==,
                                          bsx::npb::packFeeOutputs(o.m_fee_outputs,
                                                                   {fee(bsx::npb::FEE_LOCK_A)}));
                     }));

    // A lock tx b fee is checked with the view key the fee rules give its address
    auto &xci = dynamic_cast<bsx::xmr::Interface &>(*ci);
    const TestWallet fee_wallet = testWallet(xci);
    std::string fee_address;
    munit_assert_int(0, ==, xci.encodeAddress(fee_address, fee_wallet.std_dest));
    bsx::npb::FeeOutput xmr_fee = fee(bsx::npb::FEE_LOCK_B);
    xmr_fee.coin = bsx::Coins::XMR;
    xmr_fee.address = fee_address;
    const auto with_xmr_fee = [&](auto &, auto &, auto &o) {
        munit_assert_int(
            0, ==, bsx::npb::packFeeOutputs(o.m_fee_outputs, {fee(bsx::npb::FEE_LOCK_A), xmr_fee}));
    };
    munit_assert_int(2, ==, refused(with_xmr_fee));
    storeXmrFeeRule(m, fee_address);
    munit_assert_int(2, ==, refused(with_xmr_fee));
    storeXmrFeeRule(m, fee_address, walletViewKey(fee_wallet.a));
    munit_assert_int(0, ==, refused(with_xmr_fee));

    // Following: the leader's DLEAG binds Kbl and gives Kbl_a, and Kbf is the module's own kbsf.
    // Lock tx b's fees are the follower's to pay, so it needs no view key for them
    bsx::SwapInfo following = leading;
    following.m_initiating = false;
    following.m_participating = true;
    bsx::secure_bytes own_kbsf;
    munit_assert_int(
        0, ==,
        m.getWalletlessSwapKey(own_kbsf, following.m_Kbf, bsx::Coins::XMR,
                               bsx::BSXModule::swapKeyPath(1793000000, 2, bsx::KeyTypes::KBSF)));
    const bsx::secure_bytes leader_kbsl = randomXmrKey();
    munit_assert_int(0, ==, ci->getPubkey(following.m_Kbl, leader_kbsl));
    bsx::npb::SwapSetup from_leader = setup;
    munit_assert_int(0, ==, ci->proveDLEAG(from_leader.kbs_dleag, leader_kbsl, kbsl_bound.data()));
    bsx::OfferData unkeyed_fee = no_fees;
    std::string other_address;
    munit_assert_int(0, ==, xci.encodeAddress(other_address, testWallet(xci).std_dest));
    xmr_fee.address = other_address;
    with_xmr_fee(following, from_leader, unkeyed_fee);
    bsx::SwapInfo followed = following;
    munit_assert_int(0, ==, verifySetup(m, followed, from_leader, unkeyed_fee));
    std::vector<unsigned char> secp_leader_kbsl, secp_own_kbsf;
    munit_assert_int(0, ==, ci_ltc->getPubkey(secp_leader_kbsl, leader_kbsl));
    munit_assert_int(0, ==, ci_ltc->getPubkey(secp_own_kbsf, own_kbsf));
    munit_assert_true(followed.m_Kbl_a == secp_leader_kbsl);
    munit_assert_true(followed.m_Kbf_a == secp_own_kbsf);
    bsx::SwapInfo leader_view = leading;
    munit_assert_int(2, ==, verifySetup(m, leader_view, setup, unkeyed_fee));
    followed = following;
    munit_assert_int(1, ==, verifySetup(m, followed, setup, unkeyed_fee));
    followed = following;
    munit_assert_int(0, ==, ci->getPubkey(followed.m_Kbf, randomXmrKey()));
    munit_assert_int(1, ==, verifySetup(m, followed, from_leader, unkeyed_fee));
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

// No module thread runs, so nothing contends for the private locks
static void
saveRequestAndOffer(bsx::BSXModule &m, const bsx::OfferData &offer, int coin_from, int coin_to,
                    const std::vector<unsigned char> &script_to) NO_THREAD_SAFETY_ANALYSIS;

static void saveRequestAndOffer(bsx::BSXModule &m, const bsx::OfferData &offer, int coin_from,
                                int coin_to, const std::vector<unsigned char> &script_to)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<unsigned char> request_id(offer.m_request_id);
    bsx::db::SwapRequestData data;
    data.m_protocol_version = 2;
    data.m_created_at = m.getTime();
    data.m_state = bsx::SwapRequestStates::OFFER_RECEIVED;
    data.m_request_id = request_id.data();
    data.m_script_to = script_to;
    bsx::npb::SwapRequest sr;
    sr.expire_at = m.getTime() + 3600;
    sr.coin_type_from = coin_from;
    sr.coin_type_to = coin_to;
    sr.amount_from = 100000000;
    sr.min_amount_to = 1000000000000;
    int64_t rowid;
    munit_assert_int(0, ==, m.saveSwapRequest(rowid, data, sr, {}));
    munit_assert_int(0, ==, m.saveOffer(offer));
    munit_assert_int(0, ==, m.closeDB());
}

static int recordAccept(bsx::BSXModule &m, nlohmann::json &ai, bsx::OfferData &offer,
                        const std::vector<unsigned char> &offer_id) NO_THREAD_SAFETY_ANALYSIS;

static int recordAccept(bsx::BSXModule &m, nlohmann::json &ai, bsx::OfferData &offer,
                        const std::vector<unsigned char> &offer_id)
{
    return m.recordAccept(ai, offer, offer_id);
}

static bsx::OfferData
loadOffer(bsx::BSXModule &m, const std::vector<unsigned char> &offer_id) NO_THREAD_SAFETY_ANALYSIS;

static bsx::OfferData loadOffer(bsx::BSXModule &m, const std::vector<unsigned char> &offer_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    bsx::OfferData offer;
    munit_assert_int(0, ==, m.loadOffer(offer, offer_id));
    munit_assert_int(0, ==, m.closeDB());
    return offer;
}

static void pumpChain(bsx::BSXModule &m, int64_t &now)
{
    // As update() does: the height and fee floor are read from what the chain last published
    m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) NO_THREAD_SAFETY_ANALYSIS {
        chain.update(now++);
        m.publishViewKeyInfo(bsx::Coins::XMR, chain);
        return 0;
    });
}

static int64_t scannedHeight(bsx::BSXModule &m)
{
    int64_t height = -1;
    m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &c) {
        height = dynamic_cast<bsx::xmr::Chain &>(c).scanner().scannedHeight();
        return 0;
    });
    return height;
}

static bool savedScanHeight(bsx::BSXModule &m, const bsx::SwapId &swap_id,
                            int64_t &height) NO_THREAD_SAFETY_ANALYSIS;

static bool savedScanHeight(bsx::BSXModule &m, const bsx::SwapId &swap_id, int64_t &height)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    bsx::SwapInfo swap_info;
    std::vector<std::string> fields = {"lock_b_scan_height"};
    munit_assert_int(0, ==, m.loadSwapInfo(swap_info, swap_id, &fields));
    munit_assert_int(0, ==, m.closeDB());
    height = swap_info.m_lock_b_scan_height;
    return height > 0;
}

static void saveScanHeight(bsx::BSXModule &m, const bsx::SwapId &swap_id,
                           int64_t height) NO_THREAD_SAFETY_ANALYSIS;

static void saveScanHeight(bsx::BSXModule &m, const bsx::SwapId &swap_id, int64_t height)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    munit_assert_int(0, ==,
                     m.updateTableData("swapinfo", {bsx::FieldData("lock_b_scan_height", height)},
                                       {bsx::FilterData("swap_id", swap_id)}));
    munit_assert_int(0, ==, m.closeDB());
}

static void tuneChain(bsx::BSXModule &m)
{
    m.withViewKeyChain(bsx::Coins::XMR, [](bsx::ViewKeyChain &c) {
        auto &chain = dynamic_cast<bsx::xmr::Chain &>(c);
        chain.m_info_refresh_seconds = 1;
        chain.m_info_retry_seconds = 1;
        chain.m_tx_refresh_seconds = 1;
        chain.scanner().m_tip_refresh_seconds = 1;
        chain.scanner().m_agreement_refresh_seconds = 1;
        return 0;
    });
}

MunitResult test_xmr_module_accept(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, 300);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon daemon(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_accept";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {daemon.m_server.url()});
    tuneChain(m);
    auto ci_ltc = m.ci(bsx::Coins::LTC);

    const auto offerFor = [&](unsigned char tag) {
        bsx::OfferData offer;
        offer.m_offer_id.assign(28, tag);
        offer.m_request_id.assign(28, tag + 1);
        offer.m_kind = bsx::OfferKinds::PRIVATE;
        offer.m_coin_from = bsx::Coins::LTC;
        offer.m_coin_to = bsx::Coins::XMR;
        offer.m_amount_from = 100000000;
        offer.m_amount_to = 1500000000000;
        offer.m_expire_at = m.getTime() + 3600;
        return offer;
    };
    const bsx::OfferData buying = offerFor(0x40);
    saveRequestAndOffer(m, buying, bsx::Coins::LTC, bsx::Coins::XMR, user.std_dest);
    nlohmann::json ai;
    bsx::OfferData accepted;
    munit_assert_int(1, ==, recordAccept(m, ai, accepted, buying.m_offer_id));
    munit_assert_true(ai["error"] == "No XMR chain height yet");

    int64_t now = 1000;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (m.viewKeyChainHeight(bsx::Coins::XMR) < 0 &&
           std::chrono::steady_clock::now() < deadline) {
        pumpChain(m, now);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    ai.clear();
    munit_assert_int(0, ==, recordAccept(m, ai, accepted, buying.m_offer_id));
    const auto path = [&](int key_no) {
        return bsx::BSXModule::swapKeyPath(accepted.m_accepted_at, accepted.m_day_key_count,
                                           key_no);
    };
    bsx::secure_bytes kbsl, kbvl;
    std::vector<unsigned char> pk_kbsl, pk_kbvl, secp_kbsl, proof_secp, proof_ed;
    munit_assert_int(
        0, ==, m.getWalletlessSwapKey(kbsl, pk_kbsl, bsx::Coins::XMR, path(bsx::KeyTypes::KBSL)));
    munit_assert_int(
        0, ==, m.getWalletlessSwapKey(kbvl, pk_kbvl, bsx::Coins::XMR, path(bsx::KeyTypes::KBVL)));
    munit_assert_true(accepted.m_pubkey_b == pk_kbsl);
    munit_assert_true(
        std::equal(accepted.m_kbv.begin(), accepted.m_kbv.end(), kbvl.begin(), kbvl.end()));
    munit_assert_int(0, !=, ci.dleagPubkeys(proof_secp, proof_ed, accepted.m_kbs_dleag, nullptr));
    munit_assert_int(
        0, ==,
        ci.dleagPubkeys(proof_secp, proof_ed, accepted.m_kbs_dleag,
                        offerBinding("proof kbsl owned for swap", buying.m_offer_id).data()));
    munit_assert_int(0, ==, ci_ltc->getPubkey(secp_kbsl, kbsl));
    munit_assert_true(proof_ed == pk_kbsl && proof_secp == secp_kbsl);
    munit_assert_true(accepted.m_coin_to_dest == user.std_dest);
    const bsx::OfferData stored = loadOffer(m, buying.m_offer_id);
    munit_assert_true(stored.m_kbv == accepted.m_kbv);
    munit_assert_true(stored.m_kbs_dleag == accepted.m_kbs_dleag);
    munit_assert_true(stored.m_pubkey_b == accepted.m_pubkey_b);

    // Selling XMR the module follows, with its own kbsf and kbvf, and lock tx b's change goes
    // back to the deposit
    const bsx::OfferData selling = offerFor(0x50);
    saveRequestAndOffer(m, selling, bsx::Coins::XMR, bsx::Coins::LTC, {});
    ai.clear();
    bsx::OfferData following;
    munit_assert_int(0, ==, recordAccept(m, ai, following, selling.m_offer_id));
    const auto follow_path = [&](int key_no) {
        return bsx::BSXModule::swapKeyPath(following.m_accepted_at, following.m_day_key_count,
                                           key_no);
    };
    bsx::secure_bytes kbsf, kbvf;
    std::vector<unsigned char> pk_kbsf, pk_kbvf, secp_kbsf;
    munit_assert_int(
        0, ==,
        m.getWalletlessSwapKey(kbsf, pk_kbsf, bsx::Coins::XMR, follow_path(bsx::KeyTypes::KBSF)));
    munit_assert_int(
        0, ==,
        m.getWalletlessSwapKey(kbvf, pk_kbvf, bsx::Coins::XMR, follow_path(bsx::KeyTypes::KBVF)));
    munit_assert_true(following.m_pubkey_b == pk_kbsf);
    munit_assert_true(
        std::equal(following.m_kbv.begin(), following.m_kbv.end(), kbvf.begin(), kbvf.end()));
    munit_assert_int(
        0, ==,
        ci.dleagPubkeys(proof_secp, proof_ed, following.m_kbs_dleag,
                        offerBinding("proof kbsf owned for swap", selling.m_offer_id).data()));
    munit_assert_int(0, ==, ci_ltc->getPubkey(secp_kbsf, kbsf));
    munit_assert_true(proof_ed == pk_kbsf && proof_secp == secp_kbsf);
    munit_assert_true(following.m_change_script.empty());
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static size_t countEvents(bsx::BSXModule &m, const bsx::SwapId &swap_id,
                          const std::string &prefix) NO_THREAD_SAFETY_ANALYSIS;

static size_t countEvents(bsx::BSXModule &m, const bsx::SwapId &swap_id, const std::string &prefix)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<bsx::Event> events;
    std::vector<bsx::FilterData> filters = {bsx::FilterData("swap_id", swap_id)};
    munit_assert_int(0, ==, m.getEvents(events, filters));
    munit_assert_int(0, ==, m.closeDB());
    return std::count_if(events.begin(), events.end(),
                         [&](const bsx::Event &e) { return e.m_event_msg.rfind(prefix, 0) == 0; });
}

static void
storeXmrFeeRules(bsx::BSXModule &m, const std::vector<std::pair<std::string, std::string>> &fees,
                 int version = bsx::npb::SETTINGS_VERSION_FEE_TX) NO_THREAD_SAFETY_ANALYSIS;

static int lockBFees(bsx::BSXModule &m, bsx::SwapInfo swap_info,
                     const std::vector<bsx::npb::FeeOutput> &fees,
                     std::string &str_error) NO_THREAD_SAFETY_ANALYSIS;

static int lockBFees(bsx::BSXModule &m, bsx::SwapInfo swap_info,
                     const std::vector<bsx::npb::FeeOutput> &fees, std::string &str_error)
{
    bsx::OfferData offer;
    offer.m_offer_id.resize(28);
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(offer.m_offer_id.data(), 28));
    offer.m_request_id = offer.m_offer_id;
    munit_assert_int(0, ==, bsx::npb::packFeeOutputs(offer.m_fee_outputs, fees));
    swap_info.m_offer_id = offer.m_offer_id;
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    munit_assert_int(0, ==, m.saveOffer(offer));
    const int rv = m.lockBFeeError(str_error, swap_info);
    munit_assert_int(0, ==, m.closeDB());
    return rv;
}

MunitResult test_xmr_module_lock_b(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t amount_to = 1500000000000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_lock_b";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()});
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            checkViewKeyLocks(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    munit_assert_true(pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11; }));
    LeadingSwap s = saveLeadingSwap(m, ci, base + 11, amount_to, user.std_dest);
    const bsx::SwapId &swap_id = s.info.m_swap_id;

    bsx::xmr::Tx held = sendTx({toDest(s.lock_dest, amount_to)}, false);
    held.unlock_time = base + 100;
    fake->addBlock({held});
    munit_assert_true(pump(
        [&] { return countEvents(m, swap_id, "Lock tx b was paid with an unlock time") == 1; }));
    bsx::SwapTx lock_b;
    munit_assert_false(loadSwapTx(lock_b, m, swap_id, bsx::TxTypes::B_LOCK));

    const TestWallet fee_wallet = testWallet(ci);
    const bsx::xmr::Tx paid =
        sendTx({toDest(s.lock_dest, amount_to), toDest(fee_wallet.std_dest, 3000000000),
                toDest(fee_wallet.sub_dest, 2000000000)},
               false);
    fake->addBlock({paid});
    munit_assert_true(pump([&] { return loadSwapTx(lock_b, m, swap_id, bsx::TxTypes::B_LOCK); }));
    munit_assert_int(lock_b.m_state, ==, bsx::TxStates::IN_CHAIN);
    const std::array<unsigned char, 32> paid_txid = txidOf(ci, paid);
    munit_assert_memory_equal(32, lock_b.m_txid.data(), paid_txid.data());
    munit_assert_int64(lock_b.m_block_height, ==, base + 13);
    munit_assert_int(loadSwap(m, swap_id).m_state, ==, bsx::SwapStates::SCRIPT_COIN_LOCKED);
    // Two deep, with time for the daemons to agree, still holds the release
    fake->addBlock();
    munit_assert_true(pump([&] { return scannedHeight(m) == (int64_t)base + 14; }));
    for (int step = 0; step < 300; ++step) {
        pumpChain(m, now);
        checkViewKeyLocks(m);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    munit_assert_int(loadSwap(m, swap_id).m_state, ==, bsx::SwapStates::SCRIPT_COIN_LOCKED);
    fake->addBlock();
    munit_assert_true(pump(
        [&] { return loadSwap(m, swap_id).m_state == bsx::SwapStates::NOSCRIPT_COIN_LOCKED; }));
    munit_assert_true(loadSwapTx(lock_b, m, swap_id, bsx::TxTypes::B_LOCK));
    munit_assert_int(lock_b.m_state, ==, bsx::TxStates::CONFIRMED);
    munit_assert_int64(lock_b.m_txout_value, ==, amount_to);
    munit_assert_true(hasAction(m, swap_id, bsx::ActionTypes::SEND_LOCK_TXA_RELEASE));
    munit_assert_size(countEvents(m, swap_id, "Lock tx b was paid with an unlock time"), ==, 1);

    // The release checks lock tx b's fee outputs in the tx the scan kept, by the view keys the
    // fee rules give their addresses
    std::string fee_std, fee_sub, str_error;
    munit_assert_int(0, ==, ci.encodeAddress(fee_std, fee_wallet.std_dest));
    munit_assert_int(0, ==, ci.encodeAddress(fee_sub, fee_wallet.sub_dest));
    const auto lock_b_fee = [](const std::string &address, int64_t amount) {
        bsx::npb::FeeOutput output;
        output.payer = bsx::npb::FEE_PARTY_PROVIDER;
        output.lock = bsx::npb::FEE_LOCK_B;
        output.coin = bsx::Coins::XMR;
        output.address = address;
        output.amount = amount;
        return output;
    };
    const std::vector<bsx::npb::FeeOutput> both = {lock_b_fee(fee_std, 3000000000),
                                                   lock_b_fee(fee_sub, 2000000000)};
    const std::string view_key = walletViewKey(fee_wallet.a);
    munit_assert_int(0, ==, lockBFees(m, s.info, {}, str_error));
    munit_assert_int(1, ==, lockBFees(m, s.info, both, str_error));
    munit_assert_true(str_error == "No view key for fee address " + fee_std);
    storeXmrFeeRules(m, {{fee_std, view_key}, {fee_sub, view_key}});
    munit_assert_int(0, ==, lockBFees(m, s.info, both, str_error));
    munit_assert_int(1, ==, lockBFees(m, s.info, {lock_b_fee(fee_std, 3000000001)}, str_error));
    munit_assert_string_equal(str_error.c_str(),
                              "Lock tx b: Missing fee output 0, value 3000000001");
    munit_assert_int(
        1, ==,
        lockBFees(m, s.info, {both[0], both[1], lock_b_fee(fee_std, 3000000000)}, str_error));
    munit_assert_string_equal(str_error.c_str(),
                              "Lock tx b: Missing fee output 2, value 3000000000");
    storeXmrFeeRules(m, {{fee_std, walletViewKey(user.a)}, {fee_sub, view_key}});
    munit_assert_int(1, ==, lockBFees(m, s.info, both, str_error));
    munit_assert_string_equal(str_error.c_str(),
                              "Lock tx b: Fee output 0's view key isn't its address's");
    storeXmrFeeRules(m, {{fee_std, view_key}, {fee_sub, walletViewKey(user.a)}});
    munit_assert_int(1, ==, lockBFees(m, s.info, both, str_error));
    munit_assert_string_equal(str_error.c_str(),
                              "Lock tx b: Fee output 1's view key isn't its address's");
    // Layout 4 rules give the app no view keys, so it leaves lock tx b's fees to the glue
    storeXmrFeeRules(m, {{fee_std, ""}, {fee_sub, ""}}, bsx::npb::SETTINGS_VERSION_REFERRERS);
    munit_assert_int(0, ==, lockBFees(m, s.info, both, str_error));
    munit_assert_int(0, ==, lockBFees(m, s.info, {lock_b_fee(fee_std, 3000000001)}, str_error));

    bsx::Action action = recoverKbsf(m, s, bsx::SwapStates::NOSCRIPT_COIN_LOCK_RELEASED,
                                     bsx::ActionTypes::SEND_LOCK_TXB_SPEND_TX);
    for (int i = 0; i < 8; ++i) {
        fake->addBlock();
    }
    // Recorded once the daemon has it, before it answers
    fake->m_hold_sends = true;
    bsx::SwapTx spend;
    const size_t sent_before = fake->sent().size();
    munit_assert_true(pump([&] {
        m.sendSwapLockBSpendTx(action);
        return loadSwapTx(spend, m, swap_id, bsx::TxTypes::B_LOCK_SPEND) &&
               spend.m_state == bsx::TxStates::PUBLISHING;
    }));
    munit_assert_size(fake->sent().size(), ==, sent_before);
    fake->m_refuse_sends = true;
    fake->m_hold_sends = false;
    munit_assert_true(pump([&] {
        m.sendSwapLockBSpendTx(action);
        return countEvents(m, swap_id, "Lock tx b sweep refused: ") > 0;
    }));
    munit_assert_true(loadSwapTx(spend, m, swap_id, bsx::TxTypes::B_LOCK_SPEND));
    munit_assert_int(spend.m_state, ==, bsx::TxStates::PUBLISHING);
    const std::vector<unsigned char> built = spend.m_tx_data;
    for (int i = 0; i < 5; ++i) {
        m.sendSwapLockBSpendTx(action);
        for (int step = 0; step < 20; ++step) {
            pumpChain(m, now);
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
    }
    munit_assert_size(fake->sent().size(), ==, 0);
    munit_assert_size(countEvents(m, swap_id, "Lock tx b sweep refused: "), ==, 1);

    fake->m_refuse_sends = false;
    munit_assert_true(pump([&] {
        m.sendSwapLockBSpendTx(action);
        return loadSwap(m, swap_id).m_state == bsx::SwapStates::NOSCRIPT_TX_REDEEMED;
    }));
    munit_assert_true(loadSwapTx(spend, m, swap_id, bsx::TxTypes::B_LOCK_SPEND));
    munit_assert_int(spend.m_state, ==, bsx::TxStates::PUBLISHED);
    munit_assert_true(spend.m_tx_data == built);
    fake->mineSent();
    fake->addBlock();
    fake->addBlock();
    int rv = 0;
    munit_assert_true(pump([&] {
        rv = m.sendSwapLockBSpendTx(action);
        return rv == bsx::ReturnTypes::REMOVE;
    }));
    munit_assert_int(loadSwap(m, swap_id).m_state, ==, bsx::SwapStates::COMPLETED);
    munit_assert_true(loadSwapTx(spend, m, swap_id, bsx::TxTypes::B_LOCK_SPEND));
    munit_assert_int(spend.m_state, ==, bsx::TxStates::CONFIRMED);
    munit_assert_int(spend.m_block_height, >, 0);
    nlohmann::json si;
    munit_assert_int(0, ==, m.getSwapInfo(si, swap_id, false));
    bool listed = false;
    for (const auto &txn : si["txns"]) {
        if (txn["type"] == "Lock B Spend") {
            listed = true;
            munit_assert_int64(txn["confirms"].get<int64_t>(), >=,
                               txn["confirms_needed"].get<int64_t>());
        }
    }
    munit_assert_true(listed);
    for (const auto &sent : fake->sent()) {
        munit_assert_true(sent == built);
    }
    bsx::xmr::Tx tx;
    munit_assert_int(0, ==, ci.parseTx(tx, built));
    std::vector<bsx::xmr::OwnedOutput> owned;
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, user.a, user.spend_pubkeys));
    munit_assert_size(owned.size(), ==, 1);
    munit_assert_uint64(owned[0].amount + tx.fee, ==, (uint64_t)amount_to);
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

// Waiting on its own scan, build and send, the module tries a claim again within seconds
MunitResult test_xmr_module_claim_waits(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t amount_to = 1500000000000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_claim_waits";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()});
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            checkViewKeyLocks(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    munit_assert_true(pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11; }));
    LeadingSwap s = saveLeadingSwap(m, ci, base + 11, amount_to, user.std_dest);
    const bsx::SwapId &swap_id = s.info.m_swap_id;
    fake->addBlock({sendTx({toDest(s.lock_dest, amount_to)}, false)});
    for (int i = 0; i < 11; ++i) {
        fake->addBlock();
    }
    munit_assert_true(pump([&] {
        return loadSwap(m, swap_id).m_state == bsx::SwapStates::NOSCRIPT_COIN_LOCKED &&
               scannedHeight(m) == (int64_t)base + 23;
    }));

    // Resent now and then, a tx no daemon answers for ends the quick tries all the same
    const bool answered = munit_parameters_get(params, "answered") == std::string("yes");
    fake->m_hold_sends = !answered;
    bsx::Action action = recoverKbsf(m, s, bsx::SwapStates::NOSCRIPT_COIN_LOCK_RELEASED,
                                     bsx::ActionTypes::SEND_LOCK_TXB_SPEND_TX);
    // One try, and what the module does until the next. Returns the seconds between them
    const auto tryOnce = [&] {
        const int64_t at = m.getTime();
        munit_assert_int(m.sendSwapLockBSpendTx(action), ==, bsx::ReturnTypes::SUCCESS);
        for (int step = 0; step < (answered ? 50 : 10); ++step) {
            pumpChain(m, now);
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        const int64_t wait = action.m_trigger_at - at;
        m.m_time->m_offset += wait;
        return wait;
    };
    int64_t waited{0};
    int tries{0};
    while (!answered && tryOnce() <= 30) {
        munit_assert_int(++tries, <=, 80);
    }
    if (!answered) {
        munit_assert_int(tries, >=, 60);
        fake->m_hold_sends = false;
        m.finalise();
        std::filesystem::remove_all(dir);
        return MUNIT_OK;
    }
    while (loadSwap(m, swap_id).m_state != bsx::SwapStates::NOSCRIPT_TX_REDEEMED) {
        munit_assert_int(++tries, <=, 10);
        const int64_t wait = tryOnce();
        waited += loadSwap(m, swap_id).m_state == bsx::SwapStates::NOSCRIPT_TX_REDEEMED ? 0 : wait;
    }
    munit_assert_int64(waited, <=, 30);
    // Only blocks are waited for now
    munit_assert_int64(tryOnce(), >, 30);
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static std::vector<bsx::SwapTx> lockBSpends(bsx::BSXModule &m,
                                            const bsx::SwapId &swap_id) NO_THREAD_SAFETY_ANALYSIS;

static std::vector<bsx::SwapTx> lockBSpends(bsx::BSXModule &m, const bsx::SwapId &swap_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<bsx::SwapTx> rows;
    munit_assert_int(
        0, ==,
        m.listSwapTxs(rows, {bsx::FilterData("swap_id", swap_id),
                             bsx::FilterData("tx_type", int(bsx::TxTypes::B_LOCK_SPEND))}));
    munit_assert_int(0, ==, m.closeDB());
    return rows;
}

MunitResult test_xmr_module_lock_b_sweep_rebuilt(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t amount_to = 1500000000000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_sweep_rebuilt";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()});
    tuneChain(m);
    int64_t now = 1000;
    size_t steps = 0;
    const auto pump = [&](const std::function<bool()> &done, bool mine) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            checkViewKeyLocks(m);
            if (done()) {
                return true;
            }
            if (mine && ++steps % 20 == 0) {
                fake->addBlock();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    munit_assert_true(
        pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11; }, false));
    LeadingSwap s = saveLeadingSwap(m, ci, base + 11, amount_to, user.std_dest);
    const bsx::SwapId &swap_id = s.info.m_swap_id;
    // Lock tx b, and a dust output on its address that no sweep takes
    fake->addBlock(
        {sendTx({toDest(s.lock_dest, amount_to)}, false), sendTx({toDest(s.lock_dest, 1)}, false)});
    bsx::SwapTx lock_b;
    munit_assert_true(
        pump([&] { return loadSwapTx(lock_b, m, swap_id, bsx::TxTypes::B_LOCK); }, false));
    bsx::Action action = recoverKbsf(m, s, bsx::SwapStates::NOSCRIPT_COIN_LOCK_RELEASED,
                                     bsx::ActionTypes::SEND_LOCK_TXB_SPEND_TX);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }

    // Every daemon refuses it, as it would ring members a daemon lied about
    fake->m_refuse_sends = true;
    munit_assert_true(pump(
        [&] {
            m.sendSwapLockBSpendTx(action);
            return lockBSpends(m, swap_id).size() == 1;
        },
        false));
    const bsx::SwapTx unusable = lockBSpends(m, swap_id)[0];
    bsx::SwapTx sweep_row;
    munit_assert_true(loadSwapTx(sweep_row, m, swap_id, bsx::TxTypes::B_LOCK_SPEND));
    const std::vector<unsigned char> unusable_data = sweep_row.m_tx_data;

    // Missing with lock tx b unspent, at two checks a confirmation depth apart: another is built
    munit_assert_true(pump(
        [&] {
            m.sendSwapLockBSpendTx(action);
            return lockBSpends(m, swap_id).size() == 2;
        },
        true));
    munit_assert_size(countEvents(m, swap_id, "Lock tx b sweep missing from the daemons"), ==, 1);
    for (const auto &row : lockBSpends(m, swap_id)) {
        if (row.m_txid == unusable.m_txid) {
            munit_assert_int(row.m_state, ==, bsx::TxStates::PUBLISHING);
        }
    }

    // The first is mined after all: lock tx b's output is spent, though the dust isn't
    bsx::xmr::Tx mined;
    munit_assert_int(0, ==, ci.parseTx(mined, unusable_data));
    fake->addBlock({mined});
    int rv = 0;
    munit_assert_true(pump(
        [&] {
            rv = m.sendSwapLockBSpendTx(action);
            return rv == bsx::ReturnTypes::REMOVE;
        },
        true));
    munit_assert_int(loadSwap(m, swap_id).m_state, ==, bsx::SwapStates::COMPLETED);
    munit_assert_size(lockBSpends(m, swap_id).size(), ==, 2);
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static int recoverFromMercy(bsx::BSXModule &m, const bsx::SwapTx &stx) NO_THREAD_SAFETY_ANALYSIS;

static int recoverFromMercy(bsx::BSXModule &m, const bsx::SwapTx &stx)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    const int rv = m.recoverSwapLockBFromMercy(stx);
    munit_assert_int(0, ==, m.closeDB());
    return rv;
}

static void saveLockB(bsx::BSXModule &m, const bsx::SwapId &swap_id,
                      int state = bsx::TxStates::CONFIRMED) NO_THREAD_SAFETY_ANALYSIS;

static void saveLockB(bsx::BSXModule &m, const bsx::SwapId &swap_id, int state)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    bsx::SwapTx stx;
    stx.m_swap_id = swap_id;
    stx.m_coin_type = bsx::Coins::XMR;
    stx.m_tx_type = bsx::TxTypes::B_LOCK;
    stx.m_state = state;
    stx.m_txid.assign(32, 0x77);
    int64_t rowid;
    munit_assert_int(0, ==, m.saveSwapTx(rowid, stx));
    munit_assert_int(0, ==, m.closeDB());
}

static bsx::secure_bytes loadKbsf(bsx::BSXModule &m,
                                  const bsx::SwapId &swap_id) NO_THREAD_SAFETY_ANALYSIS;

static bsx::secure_bytes loadKbsf(bsx::BSXModule &m, const bsx::SwapId &swap_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<unsigned char> sealed;
    bsx::secure_bytes kbsf;
    munit_assert_int(0, ==, m.loadSwapKey(sealed, swap_id, bsx::KeyTypes::KBSF));
    munit_assert_int(0, ==, m.unsealSwapKey(kbsf, sealed, swap_id, bsx::KeyTypes::KBSF));
    munit_assert_int(0, ==, m.closeDB());
    return kbsf;
}

MunitResult test_xmr_module_lock_b_scan_resumes(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t amount_to = 1500000000000;
    constexpr int64_t margin = bsx::BSXModule::VIEW_KEY_SCAN_RESUME_MARGIN;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon only(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_scan_resumes";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {only.m_server.url()});
    unsigned char seed[32], extkey[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
    bsx::ExtKey main_key(m);
    munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.encodeV(extkey));
    munit_assert_int(0, ==, m.setMainExtkey(extkey));
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](bsx::BSXModule &module, const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(module, now);
            checkViewKeyLocks(module);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    munit_assert_true(pump(m, [&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11; }));
    LeadingSwap s = saveLeadingSwap(m, ci, base + 11, amount_to, user.std_dest);
    const bsx::SwapId &swap_id = s.info.m_swap_id;

    uint64_t tip = base + 11;
    while (tip < base + 41) {
        tip = fake->addBlock();
    }
    int64_t resume = 0;
    munit_assert_true(pump(m, [&] {
        return scannedHeight(m) == (int64_t)tip && savedScanHeight(m, swap_id, resume) &&
               resume == (int64_t)tip - margin;
    }));
    m.finalise();

    // Started again, the scan picks up below where it got to, not at the setup height
    fake->m_get_block_requests = 0;
    bsx::BSXModule restarted;
    restarted.setDataDir(dir);
    restarted.setDataChainType(bsx::ChainParams::REGTEST);
    restarted.m_bridge_enabled = false;
    munit_assert_int(0, ==, restarted.setMainExtkey(extkey));
    munit_assert_int(0, ==, restarted.initialise(/* start_thread */ false));
    tuneChain(restarted);
    munit_assert_true(pump(restarted, [&] { return scannedHeight(restarted) == (int64_t)tip; }));
    munit_assert_uint64(fake->m_get_block_requests, <=, tip + 1 - (uint64_t)resume);

    const bsx::xmr::Tx paid = sendTx({toDest(s.lock_dest, amount_to)}, false);
    fake->addBlock({paid});
    bsx::SwapTx lock_b;
    munit_assert_true(pump(
        restarted, [&] { return loadSwapTx(lock_b, restarted, swap_id, bsx::TxTypes::B_LOCK); }));
    // Found, the lock ends the scan, so its saved height stops moving
    int64_t kept = 0;
    savedScanHeight(restarted, swap_id, kept);
    for (int i = 0; i < 3; ++i) {
        tip = fake->addBlock();
    }
    munit_assert_true(pump(restarted, [&] { return scannedHeight(restarted) == (int64_t)tip; }));
    savedScanHeight(restarted, swap_id, resume);
    munit_assert_int64(resume, ==, kept);
    restarted.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_xmr_module_mercy(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const std::string dir = "/tmp/mbsx_unittests_xmr_mercy";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {"http://127.0.0.1:1"});
    auto ci_ltc = m.ci(bsx::Coins::LTC);
    LeadingSwap s = saveLeadingSwap(m, ci, 100, 1500000000000, testWallet(ci).std_dest);
    const bsx::SwapId &swap_id = s.info.m_swap_id;
    const auto mercy = [&](std::span<const unsigned char> keyshare) {
        auto tx = ci_ltc->getTransaction();
        auto txin = tx->makeInput();
        auto prevout = ci_ltc->getOutpoint();
        memset(prevout->txid_data(), 0x55, 32);
        munit_assert_int(0, ==, txin->setPrevout(prevout.get()));
        tx->m_vin.push_back(std::move(txin));
        auto txout = tx->makeOutput();
        txout->setValue(0);
        std::vector<unsigned char> script = {0x6a, 0x04, 'X', 'B', 'S', 'W', 0x20};
        script.insert(script.end(), keyshare.begin(), keyshare.end());
        *txout->script() = script;
        tx->m_vout.push_back(std::move(txout));
        bsx::SwapTx stx;
        stx.m_swap_id = swap_id;
        stx.m_coin_type = bsx::Coins::LTC;
        stx.m_tx_type = bsx::TxTypes::MERCY;
        munit_assert_int(0, <, tx->to_bytes(stx.m_tx_data));
        return stx;
    };

    munit_assert_int(2, ==, recoverFromMercy(m, mercy(s.kbsf)));
    saveLockB(m, swap_id);
    munit_assert_int(2, ==, recoverFromMercy(m, mercy(randomXmrKey())));
    munit_assert_false(hasAction(m, swap_id, bsx::ActionTypes::SEND_LOCK_TXB_REFUND_TX));
    munit_assert_int(0, ==, recoverFromMercy(m, mercy(s.kbsf)));
    munit_assert_true(loadKbsf(m, swap_id) == s.kbsf);
    munit_assert_true(hasAction(m, swap_id, bsx::ActionTypes::SEND_LOCK_TXB_REFUND_TX));
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static int lockASpendSeen(bsx::BSXModule &m, const bsx::SwapTx &stx) NO_THREAD_SAFETY_ANALYSIS;

static int lockASpendSeen(bsx::BSXModule &m, const bsx::SwapTx &stx)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    return m.swapLockASpendTxSeen(stx);
}

static void resaveSwap(bsx::BSXModule &m, const bsx::SwapInfo &swap_info) NO_THREAD_SAFETY_ANALYSIS;

static void resaveSwap(bsx::BSXModule &m, const bsx::SwapInfo &swap_info)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    int64_t rowid;
    munit_assert_int(0, ==, m.saveSwapInfo(rowid, swap_info));
    munit_assert_int(0, ==, m.closeDB());
}

static std::vector<unsigned char>
lockASpendTx(bsx::CoinInterface &ci_ltc, const std::vector<unsigned char> &sig, bool with_witness)
{
    auto tx = ci_ltc.getTransaction();
    auto txin = tx->makeInput();
    auto prevout = ci_ltc.getOutpoint();
    memset(prevout->txid_data(), 0x66, 32);
    munit_assert_int(0, ==, txin->setPrevout(prevout.get()));
    if (with_witness) {
        munit_assert_int(0, ==, txin->setWitnessData({{}, sig, {0x01}, {0x02}}));
    }
    tx->m_vin.push_back(std::move(txin));
    auto txout = tx->makeOutput();
    txout->setValue(1000);
    *txout->script() = std::vector<unsigned char>(22, 0x01);
    tx->m_vout.push_back(std::move(txout));
    std::vector<unsigned char> tx_data;
    munit_assert_int(0, <, tx->to_bytes(tx_data));
    return tx_data;
}

MunitResult test_xmr_module_kbsf_recovered(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const std::string dir = "/tmp/mbsx_unittests_xmr_kbsf";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {"http://127.0.0.1:1"});
    auto ci_ltc = m.ci(bsx::Coins::LTC);
    LeadingSwap s = saveLeadingSwap(m, ci, 100, 1500000000000, testWallet(ci).std_dest);

    // As the setup and signing leave it: otves_l encrypts the leader's sig to kbsf's secp256k1 key
    const bsx::secure_bytes kal = randomXmrKey();
    unsigned char hash[32];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(hash, sizeof(hash)));
    munit_assert_int(0, ==, ci_ltc->getPubkey(s.info.m_Kbf_a, s.kbsf));
    munit_assert_int(
        0, ==,
        m.signTxOtVES(s.info.m_lock_tx_spend_a_otves_l, hash, kal.data(), s.info.m_Kbf_a.data()));
    resaveSwap(m, s.info);

    // The follower's lock A spend carries the decrypted sig
    std::vector<unsigned char> sig;
    munit_assert_int(0, ==, m.decryptOtVES(sig, s.kbsf.data(), s.info.m_lock_tx_spend_a_otves_l));
    sig.push_back(0x01);
    bsx::SwapTx stx;
    stx.m_swap_id = s.info.m_swap_id;
    stx.m_coin_type = bsx::Coins::LTC;
    stx.m_tx_type = bsx::TxTypes::A_LOCK_SPEND;
    stx.m_tx_data = lockASpendTx(*ci_ltc, sig, true);

    munit_assert_int(0, ==, lockASpendSeen(m, stx));
    munit_assert_true(loadKbsf(m, s.info.m_swap_id) == s.kbsf);
    munit_assert_int(loadSwap(m, s.info.m_swap_id).m_state, ==,
                     bsx::SwapStates::NOSCRIPT_COIN_LOCK_RELEASED);
    munit_assert_true(hasAction(m, s.info.m_swap_id, bsx::ActionTypes::SEND_LOCK_TXB_SPEND_TX));
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

// No module thread runs, so nothing contends for the private m_mtx_swap_state
static int watchedSpendSeen(bsx::BSXModule &m, const bsx::WatchedTxn &watched,
                            const std::vector<unsigned char> &tx_data,
                            bool &saved) NO_THREAD_SAFETY_ANALYSIS;

static int watchedSpendSeen(bsx::BSXModule &m, const bsx::WatchedTxn &watched,
                            const std::vector<unsigned char> &tx_data, bool &saved)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    const nlohmann::json jdata = {{"txid", bsx::hex_str(watched.m_txid)},
                                  {"hex", bsx::hex_str(tx_data)}};
    const int rv = m.updateWatchedTx(watched, jdata);
    munit_assert_int(0, ==, m.openDB());
    bsx::SwapTx swap_tx;
    saved = 0 == m.loadSwapTx(swap_tx, {bsx::FilterData("txid", watched.m_txid)});
    m.closeDB();
    return rv;
}

MunitResult test_xmr_module_kbsf_retried_after_a_stripped_spend(const MunitParameter params[],
                                                                void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const std::string dir = "/tmp/mbsx_unittests_xmr_kbsf_stripped";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {"http://127.0.0.1:1"});
    auto ci_ltc = m.ci(bsx::Coins::LTC);
    LeadingSwap s = saveLeadingSwap(m, ci, 100, 1500000000000, testWallet(ci).std_dest);
    const bsx::secure_bytes kal = randomXmrKey();
    unsigned char hash[32];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(hash, sizeof(hash)));
    munit_assert_int(0, ==, ci_ltc->getPubkey(s.info.m_Kbf_a, s.kbsf));
    munit_assert_int(
        0, ==,
        m.signTxOtVES(s.info.m_lock_tx_spend_a_otves_l, hash, kal.data(), s.info.m_Kbf_a.data()));
    resaveSwap(m, s.info);
    std::vector<unsigned char> sig;
    munit_assert_int(0, ==, m.decryptOtVES(sig, s.kbsf.data(), s.info.m_lock_tx_spend_a_otves_l));
    sig.push_back(0x01);

    auto full = lockASpendTx(*ci_ltc, sig, true);
    auto stripped = lockASpendTx(*ci_ltc, sig, false);
    bsx::WatchedTxn watched;
    watched.m_swap_id = s.info.m_swap_id;
    watched.m_coin_type = bsx::Coins::LTC;
    watched.m_tx_type = bsx::TxTypes::A_LOCK_SPEND;
    munit_assert_int(0, ==, ci_ltc->getTxid(watched.m_txid, full));
    std::vector<unsigned char> stripped_txid;
    munit_assert_int(0, ==, ci_ltc->getTxid(stripped_txid, stripped));
    munit_assert_true(stripped_txid == watched.m_txid);

    // The txid doesn't cover the witness, so the stripped copy matches and is retried
    const int state_before = loadSwap(m, s.info.m_swap_id).m_state;
    bool saved{true};
    munit_assert_int(bsx::ReturnTypes::RETRY, ==, watchedSpendSeen(m, watched, stripped, saved));
    munit_assert_false(saved);
    munit_assert_int(loadSwap(m, s.info.m_swap_id).m_state, ==, state_before);

    watchedSpendSeen(m, watched, full, saved);
    munit_assert_true(saved);
    munit_assert_true(loadKbsf(m, s.info.m_swap_id) == s.kbsf);
    munit_assert_int(loadSwap(m, s.info.m_swap_id).m_state, ==,
                     bsx::SwapStates::NOSCRIPT_COIN_LOCK_RELEASED);
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

// initialiseXmrModule's setup again, on the data a finalised module left
static void reopenXmrModule(bsx::BSXModule &m, const std::string &dir)
{
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::REGTEST);
    m.m_bridge_enabled = false;
    writeGlueKey(dir);
    munit_assert_int(0, ==, m.initialise(/* start_thread */ false));
}

static bool hasXmrCache(bsx::BSXModule &m) NO_THREAD_SAFETY_ANALYSIS;

static bool hasXmrCache(bsx::BSXModule &m)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::map<int, std::vector<unsigned char>> caches;
    munit_assert_int(0, ==, m.loadChainCaches(caches));
    munit_assert_int(0, ==, m.closeDB());
    return caches.count(bsx::Coins::XMR) == 1 && !caches[bsx::Coins::XMR].empty();
}

static int lockState(bsx::BSXModule &m, int64_t id)
{
    int state = -1;
    m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
        state = chain.lockStatus(id).m_state;
        return 0;
    });
    return state;
}

MunitResult test_xmr_module_chain_cache(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    const TestWallet first_lock = testWallet(ci), second_lock = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr uint64_t amount = 1500000000000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    payLock(*fake, ci, first_lock, amount);
    FakeDaemon daemon(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_chain_cache";
    int64_t now = 1000;
    const auto sweep = [&](bsx::BSXModule &m, int64_t id, const TestWallet &lock, uint64_t start) {
        tuneChain(m);
        m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
            chain.watchLock(id, lockOf(lock, start, amount));
            return 0;
        });
        const auto pump = [&](const std::function<bool()> &done) {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
            while (std::chrono::steady_clock::now() < deadline) {
                pumpChain(m, now);
                if (done()) {
                    return true;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            return false;
        };
        munit_assert_true(
            pump([&] { return lockState(m, id) == bsx::ViewKeyLockStates::CONFIRMED; }));
        int rv = -1;
        m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
            rv = chain.startLockSweep(id, lock.b, user.std_dest);
            return 0;
        });
        munit_assert_int(0, ==, rv);
        munit_assert_true(pump([&] {
            int state = -1;
            m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
                state = chain.sweep(id).m_state;
                return 0;
            });
            return state == bsx::ViewKeySweepStates::BUILT;
        }));
    };

    {
        bsx::BSXModule m;
        initialiseXmrModule(m, dir, {daemon.m_server.url()});
        sweep(m, 1, first_lock, base);
        munit_assert_true(fake->distributionFroms() == std::vector<uint64_t>{0});
        munit_assert_false(hasXmrCache(m));
        m.m_running = true;
        m.update();
        m.m_running = false;
        munit_assert_true(hasXmrCache(m));
        m.finalise();
    }

    // Restarted, the chain fetches only the tail above what it kept
    const uint64_t cached_tip = base + 13;
    payLock(*fake, ci, second_lock, amount);
    bsx::BSXModule m;
    reopenXmrModule(m, dir);
    sweep(m, 2, second_lock, base + 14);
    munit_assert_uint64(fake->distributionFroms().back(), ==, cached_tip - 720 + 1);
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static int64_t viewKeyIdOf(bsx::BSXModule &m, const bsx::SwapId &swap_id) NO_THREAD_SAFETY_ANALYSIS;

// No module thread runs, so nothing contends for the private m_mtx_swap_state
static int64_t viewKeyIdOf(bsx::BSXModule &m, const bsx::SwapId &swap_id)
{
    return m.viewKeyId(swap_id);
}

MunitResult test_xmr_module_deactivate_forgets_lock(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t amount_to = 1500000000000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon daemon(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_deactivate";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {daemon.m_server.url()});
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    munit_assert_true(pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11; }));
    LeadingSwap s = saveLeadingSwap(m, ci, base + 11, amount_to, user.std_dest);
    const int64_t id = viewKeyIdOf(m, s.info.m_swap_id);
    munit_assert_int64(id, !=, 0);
    fake->addBlock({sendTx({toDest(s.lock_dest, amount_to)}, false)});
    munit_assert_true(pump([&] { return lockState(m, id) == bsx::ViewKeyLockStates::CONFIRMING; }));

    saveScanHeight(m, s.info.m_swap_id, base + 12);

    munit_assert_int(0, ==, m.deactivateSwap(s.info.m_swap_id));
    munit_assert_int64(viewKeyIdOf(m, s.info.m_swap_id), ==, 0);
    munit_assert_int(lockState(m, id), ==, bsx::ViewKeyLockStates::SCANNING);
    int64_t height;
    munit_assert_true(savedScanHeight(m, s.info.m_swap_id, height));
    munit_assert_int64(height, ==, base + 12);
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static bool lockBMissing(bsx::BSXModule &m, const bsx::SwapInfo &info) NO_THREAD_SAFETY_ANALYSIS;

static bool lockBMissing(bsx::BSXModule &m, const bsx::SwapInfo &info)
{
    munit_assert_int(0, ==, m.openDB());
    const bool missing = m.lockBMissing(info);
    munit_assert_int(0, ==, m.closeDB());
    return missing;
}

MunitResult test_xmr_module_lock_b_missing(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t amount_to = 1500000000000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon daemon(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_lock_b_missing";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {daemon.m_server.url()});
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    munit_assert_true(pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11; }));
    LeadingSwap s = saveLeadingSwap(m, ci, base + 11, amount_to, user.std_dest);
    const int64_t id = viewKeyIdOf(m, s.info.m_swap_id);
    munit_assert_int(lockState(m, id), ==, bsx::ViewKeyLockStates::SCANNING);
    munit_assert_false(lockBMissing(m, s.info));
    munit_assert_true(pump([&] { return lockState(m, id) == bsx::ViewKeyLockStates::MISSING; }));
    munit_assert_true(lockBMissing(m, s.info));

    // Seen by the scan, not recorded as a row yet
    fake->addBlock({sendTx({toDest(s.lock_dest, amount_to)}, false)});
    munit_assert_true(pump([&] { return lockState(m, id) == bsx::ViewKeyLockStates::CONFIRMING; }));
    munit_assert_false(lockBMissing(m, s.info));

    munit_assert_int(0, ==, m.deactivateSwap(s.info.m_swap_id));
    munit_assert_false(lockBMissing(m, s.info));
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static int64_t depositViewKeyOf(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id)
    NO_THREAD_SAFETY_ANALYSIS;

static int64_t depositViewKeyOf(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id)
{
    int64_t view_key_id{0};
    munit_assert_int(0, ==, m.depositViewKeyId(view_key_id, deposit_id));
    return view_key_id;
}

static bool depositWatched(bsx::BSXModule &m,
                           const std::vector<unsigned char> &deposit_id) NO_THREAD_SAFETY_ANALYSIS;

static bool depositWatched(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id)
{
    return m.depositHasWatch(deposit_id);
}

static void storeXmrFeeRule(bsx::BSXModule &m, const std::string &address,
                            const std::string &view_key)
{
    storeXmrFeeRules(m, {{address, view_key}});
}

static void storeXmrFeeRules(bsx::BSXModule &m,
                             const std::vector<std::pair<std::string, std::string>> &fees,
                             int version)
{
    bsx::npb::FeeRule rule;
    rule.coin_a = bsx::Coins::XMR;
    rule.payer = {bsx::npb::FEE_PARTY_APP};
    for (const auto &[address, view_key] : fees) {
        bsx::npb::FeeSpec fee;
        fee.coin = bsx::Coins::XMR;
        fee.bps = 50;
        fee.desc = "test";
        fee.address = address;
        fee.view_key = view_key;
        rule.fees.push_back(fee);
    }
    bsx::npb::ServerSettings settings;
    settings.version = version;
    munit_assert_int(0, ==,
                     bsx::npb::ServerSettings::packFeeRules(settings.fee_rules, {rule}, version));
    std::vector<unsigned char> bytes;
    settings.to_bytes(bytes);
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    munit_assert_int(0, ==, m.storeServerSettings(bytes));
    munit_assert_int(0, ==, m.closeDB());
}

static std::vector<bsx::SwapFeeOutput> xmrFeeOutputs(bsx::BSXModule &m, int coin_to,
                                                     int64_t amount) NO_THREAD_SAFETY_ANALYSIS;

static std::vector<bsx::SwapFeeOutput> xmrFeeOutputs(bsx::BSXModule &m, int coin_to, int64_t amount)
{
    std::vector<bsx::SwapFeeOutput> fee_outputs;
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    munit_assert_int(0, ==, m.getSwapFeeOutputs(fee_outputs, bsx::Coins::XMR, coin_to, amount));
    munit_assert_int(0, ==, m.closeDB());
    return fee_outputs;
}

static uint64_t xmrFeeEstimate(bsx::BSXModule &m, size_t n_inputs, size_t n_outputs)
{
    uint64_t fee{0};
    munit_assert_int(0, ==, m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
        return chain.estimateFee(fee, n_inputs, n_outputs);
    }));
    return fee;
}

static bool xmrFeeReady(bsx::BSXModule &m)
{
    uint64_t fee{0};
    return 0 == m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
        return chain.estimateFee(fee, 1, 2);
    });
}

static bsx::xmr::OwnedOutput paidTo(bsx::xmr::Interface &ci, const TestWallet &w,
                                    const std::vector<unsigned char> &tx_data, uint64_t &fee)
{
    bsx::xmr::Tx tx;
    munit_assert_int(0, ==, ci.parseTx(tx, tx_data));
    std::vector<bsx::xmr::OwnedOutput> owned;
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, w.a, w.spend_pubkeys));
    munit_assert_size(owned.size(), ==, 1);
    fee = tx.fee;
    return owned[0];
}

MunitResult test_xmr_module_skips_onion_without_proxy(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, 20000, 200000);
    FakeDaemon first(fake), second(fake);
    const auto daemons = [&](const std::vector<std::string> &urls) {
        bsx::BSXModule m;
        initialiseXmrModule(m, "/tmp/mbsx_unittests_xmr_onion", urls);
        size_t needed = 0;
        m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
            needed = dynamic_cast<bsx::xmr::Chain &>(chain).scanner().agreementsNeeded();
            return 0;
        });
        m.finalise();
        return needed;
    };
    munit_assert_size(daemons({first.m_server.url(), second.m_server.url()}), ==, 2);
    munit_assert_size(daemons({first.m_server.url(), "http://exampleonionaddress.onion:18081"}), ==,
                      1);
    return MUNIT_OK;
}

MunitResult test_xmr_module_daemon_login(const MunitParameter params[], void *data)
{
    FakeHttpServer server([](const Received &) {
        return std::string("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nWWW-authenticate: "
                           "Digest qop=\"auth\",algorithm=MD5,realm=\"monero-rpc\",nonce=\"n\"\r\n"
                           "\r\n");
    });
    const auto chainWith = [&](const nlohmann::json &daemons,
                               const std::function<void(bsx::BSXModule &)> &use) {
        bsx::BSXModule m;
        initialiseXmrModule(m, "/tmp/mbsx_unittests_xmr_login", {}, {{"monerod", daemons}});
        use(m);
        m.finalise();
    };
    const nlohmann::json good = {
        {"url", server.url()}, {"username", "operator"}, {"password", "secret"}};
    chainWith(nlohmann::json::array({good}), [&](bsx::BSXModule &m) {
        bool sent = false;
        int64_t now = 1000;
        for (int i = 0; i < 1000 && !sent; ++i) {
            pumpChain(m, now);
            for (const auto &request : server.received()) {
                const auto it = request.headers.find("authorization");
                sent = sent || (it != request.headers.end() &&
                                it->second.find("username=\"operator\"") != std::string::npos);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        munit_assert_true(sent);
    });
    const nlohmann::json bad = {{"url", "http://127.0.0.1:1"}, {"username", "a\"b"}};
    chainWith(nlohmann::json::array({bad, good}), [&](bsx::BSXModule &m) {
        m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
            munit_assert_size(dynamic_cast<bsx::xmr::Chain &>(chain).scanner().agreementsNeeded(),
                              ==, 1);
            return 0;
        });
    });
    return MUNIT_OK;
}

static bool savedDepositScanHeight(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id,
                                   int64_t &height) NO_THREAD_SAFETY_ANALYSIS;

MunitResult test_xmr_module_deposit(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t amount_from = 1000000000000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_deposit";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()});
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            depositPass(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    const auto mine = [&](int blocks) {
        for (int i = 0; i < blocks; ++i) {
            fake->addBlock();
        }
    };

    const bsx::DepositOptions options = xmrDepositOptions(m, ci, user.std_dest, amount_from);

    nlohmann::json jr;
    munit_assert_int(1, ==, m.createDeposit(jr, options));
    munit_assert_true(jr["error"] == "No XMR chain height yet");
    munit_assert_true(
        pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11 && xmrFeeReady(m); }));

    jr = nlohmann::json::object();
    munit_assert_int(0, ==, m.createDeposit(jr, options));
    std::vector<unsigned char> deposit_id, other_id;
    munit_assert_int(0, ==, bsx::decode_hex(deposit_id, jr["deposit_id"].get<std::string>()));
    bsx::DepositInfo deposit = loadDeposit(m, deposit_id);
    std::vector<unsigned char> address_dest;
    munit_assert_int(0, ==, ci.getScriptForAddress(address_dest, jr["address"].get<std::string>()));
    munit_assert_true(address_dest == deposit.m_script);
    munit_assert_int(deposit.m_state, ==, bsx::DepositStates::WAITING);
    munit_assert_int(deposit.m_created_height, ==, (int)base + 11);
    munit_assert_int64(deposit.m_amount_due, >, amount_from);
    jr = nlohmann::json::object();
    munit_assert_int(0, ==, m.createDeposit(jr, options));
    munit_assert_int(0, ==, bsx::decode_hex(other_id, jr["deposit_id"].get<std::string>()));
    munit_assert_false(other_id == deposit_id);
    munit_assert_false(loadDeposit(m, other_id).m_script == deposit.m_script);

    const uint64_t paid_height =
        fake->addBlock({sendTx({toDest(deposit.m_script, (uint64_t)deposit.m_amount_due)}, false)});
    munit_assert_true(
        pump([&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::SEEN; }));
    const int64_t watch_id = depositViewKeyOf(m, deposit_id);
    std::vector<bsx::ViewKeyOutput> found;
    m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
        found = chain.outputs(watch_id);
        return 0;
    });
    munit_assert_size(found.size(), ==, 1);
    munit_assert_false(found[0].m_spendable);
    bsx::ViewKeySpend transfer;
    transfer.m_source = watch_id;
    transfer.m_inputs = {{found[0].m_txid, found[0].m_index}};
    transfer.m_spend_key = depositKeys(m, deposit).first;
    transfer.m_dest = miner.std_dest;
    transfer.m_amount = (uint64_t)amount_from;
    constexpr int64_t transfer_id = 999999;
    m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
        munit_assert_int(1, ==, chain.startSpend(transfer_id, transfer));
        return 0;
    });
    mine(8);
    for (int step = 0; step < 300; ++step) {
        pumpChain(m, now);
        depositPass(m);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    munit_assert_int(loadDeposit(m, deposit_id).m_state, ==, bsx::DepositStates::SEEN);
    const auto listed = [&] {
        nlohmann::json jr;
        munit_assert_int(0, ==, m.listDeposits(jr));
        for (const auto &entry : jr["deposits"]) {
            if (entry["deposit_id"] == bsx::hex_str(deposit_id)) {
                return entry;
            }
        }
        munit_error("deposit not listed");
        return nlohmann::json();
    };
    munit_assert_true(pump([&] { return listed().value("confirms", 0) == 9; }));
    munit_assert_int(listed()["confirms_needed"].get<int>(), ==, 10);
    mine(1);
    munit_assert_true(
        pump([&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::RECEIVED; }));
    munit_assert_false(listed().contains("confirms"));
    deposit = loadDeposit(m, deposit_id);
    munit_assert_int64(deposit.m_received, ==, deposit.m_amount_due);

    // What's due pays lock tx b: amount_from in one transfer
    bsx::ViewKeySweep built;
    munit_assert_true(pump([&] {
        m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
            chain.startSpend(transfer_id, transfer);
            built = chain.sweep(transfer_id);
            return 0;
        });
        return built.m_state == bsx::ViewKeySweepStates::BUILT;
    }));
    uint64_t fee{0};
    munit_assert_uint64(paidTo(ci, miner, built.m_tx_data, fee).amount, ==, (uint64_t)amount_from);
    munit_assert_uint64(fee, <=, (uint64_t)(deposit.m_amount_due - amount_from));

    // A failed sweep is built again only after a minute
    fake->m_spent_key_images = true;
    const size_t fetched = fake->distributionFroms().size();
    jr = nlohmann::json::object();
    munit_assert_int(0, ==, m.cancelDeposit(jr, deposit_id));
    munit_assert_true(pump([&] { return fake->distributionFroms().size() == fetched + 1; }));
    for (int step = 0; step < 300; ++step) {
        pumpChain(m, now);
        depositPass(m);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    munit_assert_size(fake->distributionFroms().size(), ==, fetched + 1);
    munit_assert_int(loadDeposit(m, deposit_id).m_state, ==, bsx::DepositStates::RECEIVED);
    fake->m_spent_key_images = false;
    m.m_time->m_offset += 60;
    munit_assert_true(
        pump([&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::SWEEPING; }));
    munit_assert_size(fake->distributionFroms().size(), ==, fetched + 2);
    deposit = loadDeposit(m, deposit_id);
    munit_assert_true(pump([&] { return !fake->sent().empty(); }));
    for (const auto &sent : fake->sent()) {
        munit_assert_true(sent == deposit.m_sweep_tx);
    }
    munit_assert_uint64(paidTo(ci, user, deposit.m_sweep_tx, fee).amount + fee, ==,
                        (uint64_t)deposit.m_amount_due);
    fake->mineSent();
    mine(1);
    for (int step = 0; step < 300; ++step) {
        pumpChain(m, now);
        depositPass(m);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    munit_assert_int(loadDeposit(m, deposit_id).m_state, ==, bsx::DepositStates::SWEEPING);
    mine(1);
    munit_assert_true(
        pump([&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::SWEPT; }));

    // Swept and confirmed, its outputs no longer hold back where a restart scans from
    constexpr int64_t margin = bsx::BSXModule::VIEW_KEY_SCAN_RESUME_MARGIN;
    int64_t resume = 0;
    mine(margin + 1);
    munit_assert_true(pump([&] {
        return savedDepositScanHeight(m, deposit_id, resume) && resume > (int64_t)paid_height;
    }));

    // Paid after it closed: swept back alone
    constexpr uint64_t late = 200000000000;
    const uint64_t late_height = fake->addBlock({sendTx({toDest(deposit.m_script, late)}, false)});
    mine(10);
    munit_assert_true(
        pump([&] { return loadDeposit(m, deposit_id).m_sweep_txid != deposit.m_sweep_txid; }));
    const bsx::DepositInfo swept_late = loadDeposit(m, deposit_id);
    munit_assert_int(swept_late.m_state, ==, bsx::DepositStates::SWEEPING);
    munit_assert_true(savedDepositScanHeight(m, deposit_id, resume));
    munit_assert_int64(resume, <, (int64_t)late_height);
    bsx::xmr::Tx late_sweep;
    munit_assert_int(0, ==, ci.parseTx(late_sweep, swept_late.m_sweep_tx));
    munit_assert_size(late_sweep.inputs.size(), ==, 1);
    munit_assert_uint64(paidTo(ci, user, swept_late.m_sweep_tx, fee).amount + fee, ==, late);
    fake->mineSent();
    mine(2);
    munit_assert_true(
        pump([&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::SWEPT; }));
    mine(margin + 1);
    munit_assert_true(pump([&] {
        return savedDepositScanHeight(m, deposit_id, resume) && resume > (int64_t)late_height;
    }));

    // Spendable, but less than its own sweep would cost
    uint64_t one_input_fee{0};
    m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
        return chain.estimateFee(one_input_fee, 1, 2);
    });
    const size_t sent_before = fake->sent().size();
    const size_t fetched_before = fake->distributionFroms().size();
    const uint64_t dust_height =
        fake->addBlock({sendTx({toDest(deposit.m_script, one_input_fee * 3 / 4)}, false)});
    mine(10);
    munit_assert_true(pump([&] {
        bool spendable{false};
        m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
            for (const auto &output : chain.outputs(watch_id)) {
                spendable |= output.m_amount == one_input_fee * 3 / 4 && output.m_spendable;
            }
            return 0;
        });
        return spendable;
    }));
    for (int step = 0; step < 300; ++step) {
        pumpChain(m, now);
        depositPass(m);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    munit_assert_true(loadDeposit(m, deposit_id).m_sweep_txid == swept_late.m_sweep_txid);
    munit_assert_size(fake->sent().size(), ==, sent_before);
    munit_assert_size(fake->distributionFroms().size(), ==, fetched_before);
    munit_assert_true(savedDepositScanHeight(m, deposit_id, resume));
    munit_assert_int64(resume, <, (int64_t)dust_height);

    // Past the late window the chain stops watching it
    m.m_time->m_offset +=
        bsx::BSXModule::DEPOSIT_VALID_SECONDS + bsx::BSXModule::DEPOSIT_LATE_SECONDS;
    depositPass(m);
    m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
        munit_assert_size(chain.outputs(watch_id).size(), ==, 0);
        return 0;
    });

    // A fee the server charges on XMR is priced in, its output part of lock tx b's fee
    std::string fee_address;
    munit_assert_int(0, ==, ci.encodeAddress(fee_address, miner.std_dest));
    storeXmrFeeRule(m, fee_address);
    jr = nlohmann::json::object();
    munit_assert_int(0, ==, m.createDeposit(jr, options));
    std::vector<unsigned char> charged_id;
    munit_assert_int(0, ==, bsx::decode_hex(charged_id, jr["deposit_id"].get<std::string>()));
    const std::vector<bsx::SwapFeeOutput> fee_outputs =
        xmrFeeOutputs(m, options.m_coin_to, amount_from);
    munit_assert_size(fee_outputs.size(), ==, 1);
    munit_assert_true(fee_outputs[0].m_script == miner.std_dest);
    munit_assert_int64(fee_outputs[0].m_value, >, 0);
    const uint64_t with_fee_output = xmrFeeEstimate(m, 1, 3);
    munit_assert_uint64(with_fee_output, >, xmrFeeEstimate(m, 1, 2));
    munit_assert_int64(loadDeposit(m, charged_id).m_amount_due, ==,
                       amount_from + fee_outputs[0].m_value + 2 * (int64_t)with_fee_output);
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static void depositScans(bsx::BSXModule &m) NO_THREAD_SAFETY_ANALYSIS;

static void depositScans(bsx::BSXModule &m)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    m.checkDepositScans(m.getTime());
    m.checkViewKeyDepositScans(m.getTime());
}

static int64_t depositUnconfirmedOf(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id)
    NO_THREAD_SAFETY_ANALYSIS;

static int64_t depositUnconfirmedOf(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id)
{
    return m.depositUnconfirmed(deposit_id);
}

static bool depositScanRunning(bsx::BSXModule &m) NO_THREAD_SAFETY_ANALYSIS;

static bool depositScanRunning(bsx::BSXModule &m)
{
    std::map<int64_t, uint32_t> pending;
    return 0 == m.depositScanPending(pending, bsx::Coins::XMR);
}

struct DepositKey {
    std::vector<unsigned char> key_id, spend_pubkey, script;
};

static DepositKey depositKey(bsx::BSXModule &m, uint32_t index)
{
    DepositKey k;
    munit_assert_int(
        0, ==, m.viewKeyDepositKey(k.key_id, k.spend_pubkey, k.script, bsx::Coins::XMR, index));
    return k;
}

static int walletKeyPath(std::vector<uint32_t> &path, bsx::BSXModule &m,
                         const std::vector<unsigned char> &key_id) NO_THREAD_SAFETY_ANALYSIS;

static int walletKeyPath(std::vector<uint32_t> &path, bsx::BSXModule &m,
                         const std::vector<unsigned char> &key_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    int purpose{0};
    const int rv = m.loadWalletKey(path, purpose, bsx::Coins::XMR, key_id);
    munit_assert_int(0, ==, m.closeDB());
    munit_assert(rv != 0 || purpose == bsx::BaseWallet::BIP44_PURPOSE);
    return rv;
}

MunitResult test_xmr_module_deposit_scan(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    constexpr uint64_t base = 20000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_deposit_scan";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()});
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            depositScans(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    munit_assert_true(pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11; }));

    const auto pay = [&](uint32_t index) {
        fake->addBlock({sendTx({toDest(depositKey(m, index).script, 100000000000)}, false)});
    };
    // Below the height the scan is given, where it doesn't look
    pay(30);
    const uint64_t from_height = base + 13;
    pay(3);
    pay(22);
    for (int i = 0; i < 3; ++i) {
        fake->addBlock();
    }
    munit_assert_true(pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 17; }));

    munit_assert_int(3, ==, m.rescanDepositChain(bsx::Coins::XMR));
    munit_assert_int(0, ==, m.rescanDepositChain(bsx::Coins::XMR, from_height));
    munit_assert_int(2, ==, m.rescanDepositChain(bsx::Coins::XMR, from_height));
    const bsx::DepositOptions options = xmrDepositOptions(m, ci, user.std_dest, 1000000000000);
    depositScans(m);
    nlohmann::json jr;
    munit_assert_int(1, ==, m.createDeposit(jr, options));
    munit_assert_true(jr["error"] == "The deposit chain is still being scanned");

    munit_assert_true(pump([&] { return !depositScanRunning(m); }));
    std::vector<uint32_t> path;
    for (uint32_t index : {3u, 22u}) {
        munit_assert_int(0, ==, walletKeyPath(path, m, depositKey(m, index).key_id));
        munit_assert_true(
            path == std::vector<uint32_t>({bsx::NativeWallet::DEPOSIT_KEY_PATH_MARKER, index}));
    }
    for (uint32_t index : {2u, 23u, 30u}) {
        munit_assert_int(2, ==, walletKeyPath(path, m, depositKey(m, index).key_id));
    }
    jr = nlohmann::json::object();
    munit_assert_int(0, ==, m.createDeposit(jr, options));
    std::vector<unsigned char> deposit_id;
    munit_assert_int(0, ==, bsx::decode_hex(deposit_id, jr["deposit_id"].get<std::string>()));
    munit_assert_true(deposit_id == depositKey(m, 23).key_id);

    // A reorg moved the coin two blocks below the height its deposit is made at
    pay(24);
    for (int i = 0; i < 2; ++i) {
        fake->addBlock();
    }
    munit_assert_true(
        pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 20 && xmrFeeReady(m); }));
    jr = nlohmann::json::object();
    munit_assert_int(0, ==, m.createDeposit(jr, options));
    munit_assert_int(0, ==, bsx::decode_hex(deposit_id, jr["deposit_id"].get<std::string>()));
    munit_assert_true(deposit_id == depositKey(m, 24).key_id);
    munit_assert_int(loadDeposit(m, deposit_id).m_created_height, ==, (int)base + 20);
    const int64_t watch_id = depositViewKeyOf(m, deposit_id);
    munit_assert_true(pump([&] {
        size_t found{0};
        m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
            found = chain.outputs(watch_id).size();
            return 0;
        });
        return found == 1;
    }));
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_xmr_chain_height_by_date(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci);
    constexpr uint64_t base = 100000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    fake->m_serve_below_base = true;
    FakeDaemon daemon(fake);
    bsx::xmr::Chain chain(ci, {daemon.m_client});
    int64_t now = 1000;
    const auto search = [&](int64_t target) {
        chain.startHeightSearch(1, (uint64_t)target);
        bsx::ViewKeyHeightSearch found;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            chain.update(now++);
            found = chain.heightSearch(1);
            if (found.m_state != bsx::ViewKeySearchStates::SEARCHING) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        chain.forget(1);
        return found;
    };
    const auto time_at = [&](uint64_t height) {
        return (int64_t)testBlock(miner, height, {}).timestamp;
    };
    const auto midnight_of = [](int64_t time) {
        int64_t midnight{0};
        munit_assert_int(0, ==,
                         bsx::iso_date_to_unix(midnight, bsx::unix_to_iso_date((time_t)time)));
        return midnight;
    };

    // Never after the date's first block, and no further below it than two days or the last range
    const int64_t target = midnight_of(time_at(60000));
    bsx::ViewKeyHeightSearch found = search(target);
    munit_assert_int(found.m_state, ==, bsx::ViewKeySearchStates::FOUND);
    munit_assert_int64(time_at(found.m_height), <, target);
    munit_assert_int64(time_at(found.m_height + 2 * 24 * 30), >=, target);

    found = search(midnight_of(time_at(0)));
    munit_assert_int(found.m_state, ==, bsx::ViewKeySearchStates::FOUND);
    munit_assert_uint64(found.m_height, ==, 0);

    found = search(midnight_of(time_at(base + 11)) + 24 * 60 * 60);
    munit_assert_int(found.m_state, ==, bsx::ViewKeySearchStates::FAILED);

    fake->m_serve_below_base = false;
    found = search(target);
    munit_assert_int(found.m_state, ==, bsx::ViewKeySearchStates::FAILED);
    return MUNIT_OK;
}

MunitResult test_xmr_module_restore_scan(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, 0);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_restore_scan";
    const int64_t first_block_time = (int64_t)testBlock(miner, 0, {}).timestamp;
    const std::string birthday = bsx::unix_to_iso_date((time_t)first_block_time);
    std::string refund;
    munit_assert_int(0, ==, ci.encodeAddress(refund, user.std_dest));
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()},
                        nlohmann::json::object(), birthday, {{bsx::Coins::XMR, refund}});
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            depositScans(m);
            depositPass(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    const auto pay = [&](uint32_t index) {
        fake->addBlock({sendTx({toDest(depositKey(m, index).script, 100000000000)}, false)});
    };
    const auto rows = [&](uint32_t index) {
        const std::vector<unsigned char> deposit_id = depositKey(m, index).key_id;
        std::vector<bsx::DepositInfo> deposits;
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.openDB());
        munit_assert_int(0, ==,
                         m.loadDeposits(deposits, {bsx::FilterData("deposit_id", deposit_id)}));
        munit_assert_int(0, ==, m.closeDB());
        return deposits.size();
    };
    pay(3);
    pay(22);

    // Outputs the daemon reports spent are left out, so an index with only those isn't recovered
    fake->m_spent_key_images = true;
    munit_assert_true(pump([&] { return !depositScanRunning(m); }));
    std::vector<uint32_t> path;
    for (uint32_t index : {3u, 22u}) {
        munit_assert_int(0, ==, walletKeyPath(path, m, depositKey(m, index).key_id));
        munit_assert_size(rows(index), ==, 0);
    }
    fake->m_spent_key_images = false;

    munit_assert_int(3, ==, m.rescanDepositChain(bsx::Coins::XMR));
    munit_assert_int(4, ==, m.rescanDepositChain(bsx::Coins::XMR, -1, "2023-02-30"));
    munit_assert_int(
        4, ==,
        m.rescanDepositChain(bsx::Coins::XMR, -1, bsx::unix_to_iso_date(m.getTime() + 2 * 86400)));
    pay(5);
    const std::string after_tip = bsx::unix_to_iso_date((time_t)(first_block_time + 86400));
    munit_assert_int(0, ==, m.rescanDepositChain(bsx::Coins::XMR, -1, after_tip));
    munit_assert_true(pump([&] { return !depositScanRunning(m); }));
    munit_assert_int(2, ==, walletKeyPath(path, m, depositKey(m, 5).key_id));
    munit_assert_int(0, ==, m.rescanDepositChain(bsx::Coins::XMR, -1, birthday));
    munit_assert_true(pump([&] { return !depositScanRunning(m); }));
    munit_assert_int(0, ==, walletKeyPath(path, m, depositKey(m, 5).key_id));

    // Unspent, each comes back paused, refunding to the restore address, and shows what it holds
    for (uint32_t index : {3u, 5u, 22u}) {
        const std::vector<unsigned char> deposit_id = depositKey(m, index).key_id;
        munit_assert_true(
            pump([&] { return depositUnconfirmedOf(m, deposit_id) == 100000000000; }));
        const bsx::DepositInfo recovered = loadDeposit(m, deposit_id);
        munit_assert_int(recovered.m_state, ==, bsx::DepositStates::RECOVERED);
        munit_assert_true(recovered.m_refund_address == refund);
        munit_assert_true(recovered.m_spent_outpoints.empty());
    }
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

struct ProofEntry {
    crypto::hash txid;
    uint64_t index_in_tx{0};
    crypto::public_key shared_secret;
    crypto::key_image key_image;
    crypto::signature shared_secret_sig;
    crypto::signature key_image_sig;
};

struct ReadProof {
    std::vector<ProofEntry> entries;
    crypto::public_key spend_pubkey;
    crypto::signature signature;
};

static uint64_t readVarint(const std::string &data, size_t &at)
{
    uint64_t v = 0;
    for (int shift = 0; shift < 64; shift += 7) {
        munit_assert_size(at, <, data.size());
        const unsigned char c = data[at++];
        v |= (uint64_t)(c & 0x7f) << shift;
        if (!(c & 0x80)) {
            return v;
        }
    }
    munit_error("varint too long");
    return 0;
}

template <class T> static void readPod(T &v, const std::string &data, size_t &at)
{
    munit_assert_size(at + sizeof(T), <=, data.size());
    memcpy(&v, data.data() + at, sizeof(T));
    at += sizeof(T);
}

// As wallet2's check_reserve_proof reads a V2 proof
static ReadProof readProof(const std::vector<unsigned char> &bytes)
{
    const std::string proof(bytes.begin(), bytes.end());
    munit_assert_true(proof.rfind("ReserveProofV2", 0) == 0);
    std::string data;
    munit_assert_true(tools::base58::decode(proof.substr(14), data));
    ReadProof read;
    size_t at = 0;
    read.entries.resize(readVarint(data, at));
    for (auto &entry : read.entries) {
        munit_assert_uint64(readVarint(data, at), ==, 0);
        readPod(entry.txid, data, at);
        entry.index_in_tx = readVarint(data, at);
        readPod(entry.shared_secret, data, at);
        readPod(entry.key_image, data, at);
        readPod(entry.shared_secret_sig, data, at);
        readPod(entry.key_image_sig, data, at);
    }
    munit_assert_uint64(readVarint(data, at), ==, 1);
    munit_assert_uint64(readVarint(data, at), ==, 2);
    readPod(read.spend_pubkey, data, at);
    readPod(read.signature, data, at);
    munit_assert_size(at, ==, data.size());
    return read;
}

static crypto::hash proofPrefixHash(const bsx::npb::SwapRequest &sr,
                                    const std::vector<unsigned char> &server_pubkey,
                                    const std::vector<unsigned char> &app_pkh,
                                    const std::vector<unsigned char> &address_dest,
                                    const ReadProof &read)
{
    unsigned char commitment[32];
    munit_assert_int(0, ==, sr.ownershipCommitment(commitment, server_pubkey, app_pkh));
    std::string prefix = bsx::hex_str(commitment, 32);
    prefix.append((const char *)address_dest.data() + 1, 64);
    for (const auto &entry : read.entries) {
        prefix.append((const char *)&entry.key_image, 32);
    }
    crypto::hash hash;
    crypto::cn_fast_hash(prefix.data(), prefix.size(), hash);
    return hash;
}

static bool savedDepositScanHeight(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id,
                                   int64_t &height) NO_THREAD_SAFETY_ANALYSIS;

static bool savedDepositScanHeight(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id,
                                   int64_t &height)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<bsx::DepositInfo> rows;
    munit_assert_int(0, ==, m.loadDeposits(rows, {bsx::FilterData("deposit_id", deposit_id)}));
    munit_assert_int(0, ==, m.closeDB());
    munit_assert_size(rows.size(), ==, 1);
    height = rows[0].m_scan_height;
    return height > 0;
}

static int claimRecovered(bsx::BSXModule &m, const bsx::npb::SwapRequest &sr,
                          const std::vector<unsigned char> &request_id,
                          const std::vector<unsigned char> &script_to,
                          int64_t pay_in_height) NO_THREAD_SAFETY_ANALYSIS;

static int claimRecovered(bsx::BSXModule &m, const bsx::npb::SwapRequest &sr,
                          const std::vector<unsigned char> &request_id,
                          const std::vector<unsigned char> &script_to, int64_t pay_in_height)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    const int rv = m.claimRecoveredDeposit(sr, request_id, {}, script_to, pay_in_height);
    munit_assert_int(0, ==, m.closeDB());
    return rv;
}

MunitResult test_xmr_module_claim_spent_deposit(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, 0);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_claim_spent_deposit";
    const int64_t first_block_time = (int64_t)testBlock(miner, 0, {}).timestamp;
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()},
                        nlohmann::json::object(), bsx::unix_to_iso_date((time_t)first_block_time));
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            depositScans(m);
            depositPass(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    const auto address_of = [&](uint32_t index) {
        std::string address;
        munit_assert_int(0, ==, ci.getAddressForScript(address, depositKey(m, index).script));
        return std::vector<unsigned char>(address.begin(), address.end());
    };
    const auto rows = [&](uint32_t index) {
        std::vector<bsx::DepositInfo> deposits;
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.openDB());
        munit_assert_int(
            0, ==,
            m.loadDeposits(deposits, {bsx::FilterData("deposit_id", depositKey(m, index).key_id)}));
        munit_assert_int(0, ==, m.closeDB());
        return deposits;
    };
    auto ci_ltc = m.ci(bsx::Coins::LTC);
    std::vector<unsigned char> script_to;
    munit_assert_int(
        0, ==, ci_ltc->getScriptForPubkeyHash(script_to, std::vector<unsigned char>(20, 0x11)));
    bsx::npb::SwapRequest sr;
    sr.coin_type_from = bsx::Coins::XMR;
    sr.coin_type_to = bsx::Coins::LTC;
    sr.min_amount_to = 1000;
    const std::vector<unsigned char> request_id(28, 0x44);
    const auto claim = [&](uint32_t index, int64_t pay_in_height) {
        sr.address_from = address_of(index);
        return claimRecovered(m, sr, request_id, script_to, pay_in_height);
    };

    fake->addBlock({sendTx({toDest(depositKey(m, 3).script, 100000000000)}, false)});
    fake->m_spent_key_images = true;
    munit_assert_true(pump([&] { return !depositScanRunning(m); }));
    fake->m_spent_key_images = false;
    munit_assert_size(rows(3).size(), ==, 0);

    munit_assert_int(0, ==, claim(3, 15));
    const auto claimed = rows(3);
    munit_assert_size(claimed.size(), ==, 1);
    munit_assert_int(claimed[0].m_state, ==, bsx::DepositStates::REQUESTED);
    munit_assert_true(claimed[0].m_request_id == request_id);
    munit_assert_int(claimed[0].m_created_height, ==, 15);
    munit_assert_true(claimed[0].m_refund_address.empty());
    // The scan found its output spent, so the re-created deposit doesn't list it as available
    munit_assert_size(claimed[0].m_spent_outpoints.size(), >, 0);

    munit_assert_int(0, ==, claim(40, 15));
    munit_assert_size(rows(40).size(), ==, 0);

    munit_assert_int(0, ==, m.rescanDepositChain(bsx::Coins::XMR, 1));
    munit_assert_int(bsx::ReturnTypes::RETRY, ==, claim(41, 15));
    munit_assert_size(rows(41).size(), ==, 0);

    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_xmr_module_deposit_scan_resumes(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t margin = bsx::BSXModule::VIEW_KEY_SCAN_RESUME_MARGIN;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon only(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_deposit_scan_resumes";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {only.m_server.url()});
    unsigned char seed[32], extkey[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
    bsx::ExtKey main_key(m);
    munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.encodeV(extkey));
    munit_assert_int(0, ==, m.setMainExtkey(extkey));
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](bsx::BSXModule &module, const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(module, now);
            depositPass(module);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    const auto start = [&](bsx::BSXModule &module) {
        module.setDataDir(dir);
        module.setDataChainType(bsx::ChainParams::REGTEST);
        module.m_bridge_enabled = false;
        munit_assert_int(0, ==, module.setMainExtkey(extkey));
        munit_assert_int(0, ==, module.initialise(/* start_thread */ false));
        tuneChain(module);
    };
    const auto found = [&](bsx::BSXModule &module, const std::vector<unsigned char> &deposit_id) {
        const int64_t watch_id = depositViewKeyOf(module, deposit_id);
        size_t count{0};
        module.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
            count = chain.outputs(watch_id).size();
            return 0;
        });
        return count;
    };
    munit_assert_true(pump(
        m, [&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11 && xmrFeeReady(m); }));
    const auto create = [&] {
        nlohmann::json jr;
        munit_assert_int(
            0, ==, m.createDeposit(jr, xmrDepositOptions(m, ci, user.std_dest, 1000000000000)));
        std::vector<unsigned char> deposit_id;
        munit_assert_int(0, ==, bsx::decode_hex(deposit_id, jr["deposit_id"].get<std::string>()));
        return deposit_id;
    };
    const std::vector<unsigned char> paid_id = create(), cancelled_id = create();

    uint64_t tip = base + 11;
    while (tip < base + 41) {
        tip = fake->addBlock();
    }
    int64_t resume = 0;
    munit_assert_true(pump(m, [&] {
        return scannedHeight(m) == (int64_t)tip && savedDepositScanHeight(m, paid_id, resume) &&
               resume == (int64_t)tip - margin;
    }));
    m.finalise();

    // Started again, the scan picks up below where it got to, not at the deposits' creation
    fake->m_get_block_requests = 0;
    bsx::BSXModule restarted;
    start(restarted);
    munit_assert_true(pump(restarted, [&] { return scannedHeight(restarted) == (int64_t)tip; }));
    munit_assert_uint64(fake->m_get_block_requests, <=, tip + 1 - (uint64_t)resume);

    // A paid deposit's height stays below its payment, which only the scan holds
    const bsx::DepositInfo deposit = loadDeposit(restarted, paid_id);
    const uint64_t paid_height =
        fake->addBlock({sendTx({toDest(deposit.m_script, (uint64_t)deposit.m_amount_due)}, false)});
    for (int i = 0; i < 12; ++i) {
        tip = fake->addBlock();
    }
    int64_t unpaid_resume = 0;
    munit_assert_true(pump(restarted, [&] {
        return scannedHeight(restarted) == (int64_t)tip && found(restarted, paid_id) == 1 &&
               savedDepositScanHeight(restarted, cancelled_id, unpaid_resume) &&
               unpaid_resume == (int64_t)tip - margin;
    }));
    munit_assert_true(savedDepositScanHeight(restarted, paid_id, resume));
    munit_assert_int64(resume, <, (int64_t)paid_height);
    restarted.finalise();

    bsx::BSXModule again;
    start(again);
    munit_assert_true(pump(again, [&] { return found(again, paid_id) == 1; }));

    // An ended deposit's watch stops moving its saved height
    nlohmann::json jr;
    munit_assert_int(0, ==, again.cancelDeposit(jr, cancelled_id));
    again.m_time->m_offset +=
        bsx::BSXModule::DEPOSIT_VALID_SECONDS + bsx::BSXModule::DEPOSIT_LATE_SECONDS;
    munit_assert_true(pump(again, [&] { return !depositWatched(again, cancelled_id); }));
    int64_t kept = 0;
    savedDepositScanHeight(again, cancelled_id, kept);
    for (int i = 0; i < 3; ++i) {
        tip = fake->addBlock();
    }
    munit_assert_true(pump(again, [&] { return scannedHeight(again) == (int64_t)tip; }));
    savedDepositScanHeight(again, cancelled_id, unpaid_resume);
    munit_assert_int64(unpaid_resume, ==, kept);
    again.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_xmr_module_reserve_proof(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    constexpr uint64_t base = 20000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_reserve_proof";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()});
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            depositPass(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    munit_assert_true(
        pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11 && xmrFeeReady(m); }));
    nlohmann::json jr;
    munit_assert_int(0, ==,
                     m.createDeposit(jr, xmrDepositOptions(m, ci, user.std_dest, 1000000000000)));
    std::vector<unsigned char> deposit_id;
    munit_assert_int(0, ==, bsx::decode_hex(deposit_id, jr["deposit_id"].get<std::string>()));
    bsx::DepositInfo deposit = loadDeposit(m, deposit_id);
    const uint64_t half = (uint64_t)deposit.m_amount_due / 2;
    std::vector<bsx::xmr::Tx> paid = {
        sendTx({toDest(deposit.m_script, half)}, false),
        sendTx({toDest(deposit.m_script, (uint64_t)deposit.m_amount_due - half)}, false)};
    // A payer can add a small-order point to R: eight times it still finds the output
    munit_assert_int(paid[1].extra[0], ==, 0x01);
    rct::key tx_pubkey, order_two;
    memcpy(tx_pubkey.bytes, paid[1].extra.data() + 1, 32);
    std::vector<unsigned char> order_two_bytes;
    munit_assert_int(0, ==, bsx::decode_hex(order_two_bytes, "ec" + std::string(60, 'f') + "7f"));
    memcpy(order_two.bytes, order_two_bytes.data(), 32);
    tx_pubkey = rct::addKeys(tx_pubkey, order_two);
    memcpy(paid[1].extra.data() + 1, tx_pubkey.bytes, 32);
    fake->addBlock({paid[0]});
    fake->addBlock({paid[1]});
    for (int i = 0; i < 10; ++i) {
        fake->addBlock();
    }
    munit_assert_true(
        pump([&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::RECEIVED; }));
    deposit = loadDeposit(m, deposit_id);
    const int64_t watch_id = depositViewKeyOf(m, deposit_id);
    std::vector<bsx::DepositUtxo> confirmed;
    m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
        for (const auto &output : chain.outputs(watch_id)) {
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

    // The request keeps back lock tx b's fee: a transfer of what it asks for builds from both
    bsx::SwapOptions options;
    int64_t total{0};
    munit_assert_int(0, ==, m.viewKeyDepositRequest(options, total, deposit, confirmed));
    munit_assert_int64(total, ==, deposit.m_amount_due);
    munit_assert_true(options.m_spend_all);
    munit_assert_size(options.m_deposit_outputs.size(), ==, 2);
    bsx::ViewKeySpend transfer;
    transfer.m_source = watch_id;
    transfer.m_inputs = options.m_deposit_outputs;
    transfer.m_spend_key = depositKeys(m, deposit).first;
    transfer.m_dest = miner.std_dest;
    transfer.m_amount = (uint64_t)options.m_amount_from;
    constexpr int64_t transfer_id = 999999;
    bsx::ViewKeySweep built;
    munit_assert_true(pump([&] {
        m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
            chain.startSpend(transfer_id, transfer);
            built = chain.sweep(transfer_id);
            return 0;
        });
        return built.m_state == bsx::ViewKeySweepStates::BUILT;
    }));

    bsx::npb::SwapRequest sr;
    sr.protocol_version = MBSX_PROTOCOL_VERSION;
    std::vector<unsigned char> app_pkh;
    munit_assert_int(0, ==, m.getIdentityPkh(app_pkh));
    sr.coin_type_from = bsx::Coins::XMR;
    sr.coin_type_to = bsx::Coins::LTC;
    sr.amount_from = options.m_amount_from;
    sr.min_amount_to = options.m_amount_to;
    sr.expire_at = 1800003600;
    sr.spend_all = 1;
    sr.fee_rate_from = options.m_fee_rate_from;
    std::string str_error;
    munit_assert_int(0, ==, m.proveViewKeyRequest(sr, options, str_error));
    munit_assert_true(std::string(sr.address_from.begin(), sr.address_from.end()) ==
                      jr["address"].get<std::string>());
    const ReadProof read = readProof(sr.ownership_proof);
    munit_assert_size(read.entries.size(), ==, 2);
    const std::vector<unsigned char> &address = deposit.m_script;
    munit_assert_memory_equal(32, read.spend_pubkey.data, address.data() + 1);
    const crypto::hash prefix_hash =
        proofPrefixHash(sr, m.m_settings.m_bridge_pubkey, app_pkh, address, read);
    munit_assert_true(crypto::check_signature(prefix_hash, read.spend_pubkey, read.signature));
    // and to the app: another's commitment doesn't verify
    const std::vector<unsigned char> other_pkh(20, 0x62);
    munit_assert_false(crypto::check_signature(
        proofPrefixHash(sr, m.m_settings.m_bridge_pubkey, other_pkh, address, read),
        read.spend_pubkey, read.signature));

    const bsx::secure_bytes view_key = depositKeys(m, deposit).second;
    crypto::public_key view_pubkey;
    memcpy(view_pubkey.data, address.data() + 33, 32);
    bsx::xmr::Tx spend;
    munit_assert_int(0, ==, ci.parseTx(spend, built.m_tx_data));
    for (size_t i = 0; i < 2; ++i) {
        const ProofEntry &entry = read.entries[i];
        munit_assert_memory_equal(32, entry.txid.data, options.m_deposit_outputs[i].first.data());
        munit_assert_uint64(entry.index_in_tx, ==, options.m_deposit_outputs[i].second);
        const bsx::xmr::Tx &tx =
            paid[0 == memcmp(entry.txid.data, txidOf(ci, paid[0]).data(), 32) ? 0 : 1];
        crypto::public_key output_key;
        memcpy(output_key.data, tx.outputs[entry.index_in_tx].key.data(), 32);
        const crypto::public_key *pubs[] = {&output_key};
        munit_assert_true(crypto::check_ring_signature(prefix_hash, entry.key_image, pubs, 1,
                                                       &entry.key_image_sig));
        std::vector<bsx::xmr::OwnedOutput> owned;
        munit_assert_int(0, ==,
                         ci.findOwnedOutputs(owned, tx, view_key,
                                             {std::vector<unsigned char>(address.begin() + 1,
                                                                         address.begin() + 33)}));
        munit_assert_size(owned.size(), ==, 1);
        crypto::public_key tx_pubkey;
        memcpy(tx_pubkey.data, owned[0].tx_pubkey.data(), 32);
        munit_assert_true(crypto::check_tx_proof(
            prefix_hash, view_pubkey, crypto::pubkey_clear_torsion(tx_pubkey), std::nullopt,
            entry.shared_secret, entry.shared_secret_sig, 2));
        crypto::key_derivation derivation;
        crypto::public_key spend_pubkey;
        munit_assert_true(
            crypto::generate_key_derivation(entry.shared_secret, rct::rct2sk(rct::I), derivation));
        munit_assert_true(crypto::derive_subaddress_public_key(output_key, derivation,
                                                               entry.index_in_tx, spend_pubkey));
        munit_assert_memory_equal(32, spend_pubkey.data, read.spend_pubkey.data);
        // What a spend of the output reveals
        munit_assert_true(
            std::any_of(spend.inputs.begin(), spend.inputs.end(), [&](const bsx::xmr::TxInput &in) {
                return 0 == memcmp(in.key_image.data(), &entry.key_image, 32);
            }));
    }

    // Bound to the request: another amount's commitment doesn't verify
    bsx::npb::SwapRequest other = sr;
    other.amount_from += 1;
    munit_assert_false(crypto::check_signature(
        proofPrefixHash(other, m.m_settings.m_bridge_pubkey, app_pkh, address, read),
        read.spend_pubkey, read.signature));

    // A fee the server charges on XMR is kept back for lock tx b to pay, which then builds
    std::string fee_address;
    munit_assert_int(0, ==, ci.encodeAddress(fee_address, miner.std_dest));
    storeXmrFeeRule(m, fee_address);
    bsx::SwapOptions charged;
    munit_assert_int(0, ==, m.viewKeyDepositRequest(charged, total, deposit, confirmed));
    const int64_t lock_fee = 2 * (int64_t)xmrFeeEstimate(m, 2, 3);
    const auto spent = [&](int64_t amount) {
        int64_t sum = amount + lock_fee;
        for (const auto &fee_output : xmrFeeOutputs(m, charged.m_coin_to, amount)) {
            sum += fee_output.m_value;
        }
        return sum;
    };
    munit_assert_int64(charged.m_amount_from, <, options.m_amount_from);
    munit_assert_int64(spent(charged.m_amount_from), <=, total);
    munit_assert_int64(spent(charged.m_amount_from + 1), >, total);
    const std::vector<bsx::SwapFeeOutput> charged_fees =
        xmrFeeOutputs(m, charged.m_coin_to, charged.m_amount_from);
    munit_assert_size(charged_fees.size(), ==, 1);
    transfer.m_amount = (uint64_t)charged.m_amount_from;
    transfer.m_outputs = {{charged_fees[0].m_script, (uint64_t)charged_fees[0].m_value}};
    munit_assert_true(pump([&] {
        m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
            chain.startSpend(transfer_id + 1, transfer);
            built = chain.sweep(transfer_id + 1);
            return 0;
        });
        return built.m_state == bsx::ViewKeySweepStates::BUILT;
    }));
    m.finalise();
    std::filesystem::remove_all(dir);

    // crz's style: no address and no proof
    const std::string unproven_dir = "/tmp/mbsx_unittests_xmr_unproven";
    bsx::BSXModule unproven;
    initialiseXmrModule(unproven, unproven_dir, {first.m_server.url()}, {{"reserve_proof", false}});
    bsx::npb::SwapRequest bare = sr;
    munit_assert_int(0, ==, unproven.proveViewKeyRequest(bare, options, str_error));
    munit_assert_true(bare.address_from.empty());
    munit_assert_true(bare.ownership_proof.empty());
    unproven.finalise();
    std::filesystem::remove_all(unproven_dir);
    return MUNIT_OK;
}

static int lockARefundSpendSeen(bsx::BSXModule &m,
                                const bsx::SwapTx &stx) NO_THREAD_SAFETY_ANALYSIS;

static int lockARefundSpendSeen(bsx::BSXModule &m, const bsx::SwapTx &stx)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    return m.swapLockARefundSpendTxSeen(stx);
}

static int lockARefundSpendConfirmed(bsx::BSXModule &m,
                                     const bsx::SwapTx &stx) NO_THREAD_SAFETY_ANALYSIS;

static int lockARefundSpendConfirmed(bsx::BSXModule &m, const bsx::SwapTx &stx)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    const int rv = m.swapLockARefundSpendTxConfirmed(stx);
    munit_assert_int(0, ==, m.closeDB());
    return rv;
}

static bsx::secure_bytes loadSealed(bsx::BSXModule &m, const bsx::SwapId &swap_id,
                                    int key_type) NO_THREAD_SAFETY_ANALYSIS;

static bsx::secure_bytes loadSealed(bsx::BSXModule &m, const bsx::SwapId &swap_id, int key_type)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<unsigned char> sealed;
    bsx::secure_bytes key;
    munit_assert_int(0, ==, m.loadSwapKey(sealed, swap_id, key_type));
    munit_assert_int(0, ==, m.unsealSwapKey(key, sealed, swap_id, key_type));
    munit_assert_int(0, ==, m.closeDB());
    return key;
}

static int kbsfOf(bsx::secure_bytes &kbsf, bsx::BSXModule &m,
                  const bsx::SwapInfo &swap_info) NO_THREAD_SAFETY_ANALYSIS;

static int kbsfOf(bsx::secure_bytes &kbsf, bsx::BSXModule &m, const bsx::SwapInfo &swap_info)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    return m.getKbsf(kbsf, swap_info);
}

static uint64_t ownedBy(bsx::xmr::Interface &ci, const bsx::xmr::Tx &tx,
                        const bsx::secure_bytes &view_key, const std::vector<unsigned char> &dest)
{
    std::vector<bsx::xmr::OwnedOutput> owned;
    munit_assert_int(
        0, ==,
        ci.findOwnedOutputs(owned, tx, view_key,
                            {std::vector<unsigned char>(dest.begin() + 1, dest.begin() + 33)}));
    munit_assert_size(owned.size(), ==, 1);
    return owned[0].amount;
}

// The leader's lock A refund spend, its witness carrying the follower's decrypted signature
static bsx::SwapTx lockARefundSpend(bsx::BSXModule &m, const FollowingSwap &s)
{
    bsx::SwapInfo refunded = s.info;
    const bsx::secure_bytes kal = randomXmrKey();
    unsigned char hash[32];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(hash, sizeof(hash)));
    munit_assert_int(0, ==,
                     m.signTxOtVES(refunded.m_lock_tx_refund_spend_a_otves_f, hash, kal.data(),
                                   refunded.m_Kbl_a.data()));
    bsx::SwapInfo stored = loadSwap(m, s.info.m_swap_id);
    stored.m_lock_tx_refund_spend_a_otves_f = refunded.m_lock_tx_refund_spend_a_otves_f;
    resaveSwap(m, stored);
    std::vector<unsigned char> sig;
    munit_assert_int(0, ==,
                     m.decryptOtVES(sig, s.kbsl.data(), refunded.m_lock_tx_refund_spend_a_otves_f));
    sig.push_back(0x01);
    auto ci_ltc = m.ci(bsx::Coins::LTC);
    auto spend_tx = ci_ltc->getTransaction();
    auto txin = spend_tx->makeInput();
    auto prevout = ci_ltc->getOutpoint();
    memset(prevout->txid_data(), 0x67, 32);
    munit_assert_int(0, ==, txin->setPrevout(prevout.get()));
    munit_assert_int(0, ==, txin->setWitnessData({{}, {0x01}, sig, {0x02}}));
    spend_tx->m_vin.push_back(std::move(txin));
    auto txout = spend_tx->makeOutput();
    txout->setValue(1000);
    *txout->script() = std::vector<unsigned char>(22, 0x01);
    spend_tx->m_vout.push_back(std::move(txout));
    bsx::SwapTx refund_spend;
    refund_spend.m_swap_id = s.info.m_swap_id;
    refund_spend.m_coin_type = bsx::Coins::LTC;
    refund_spend.m_tx_type = bsx::TxTypes::A_LOCK_REFUND_SPEND;
    munit_assert_int(0, <, spend_tx->to_bytes(refund_spend.m_tx_data));
    return refund_spend;
}

MunitResult test_xmr_module_follower(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci), fee_wallet = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t amount_to = 1000000000000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_follower";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()});
    SyncedChainA chain_a(m);
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            depositPass(m);
            checkViewKeyLocks(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    const auto mine = [&](int blocks) {
        for (int i = 0; i < blocks; ++i) {
            fake->addBlock();
        }
    };
    munit_assert_true(
        pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11 && xmrFeeReady(m); }));

    // A deposit paid what it asks: the swap's amount, the server's fee and lock tx b's fee
    std::string fee_address;
    munit_assert_int(0, ==, ci.encodeAddress(fee_address, fee_wallet.std_dest));
    storeXmrFeeRule(m, fee_address);
    nlohmann::json jr;
    munit_assert_int(0, ==,
                     m.createDeposit(jr, xmrDepositOptions(m, ci, user.std_dest, amount_to)));
    std::vector<unsigned char> deposit_id;
    munit_assert_int(0, ==, bsx::decode_hex(deposit_id, jr["deposit_id"].get<std::string>()));
    const bsx::DepositInfo deposit = loadDeposit(m, deposit_id);
    const std::vector<bsx::SwapFeeOutput> fee_outputs =
        xmrFeeOutputs(m, bsx::Coins::LTC, amount_to);
    munit_assert_size(fee_outputs.size(), ==, 1);
    fake->addBlock({sendTx({toDest(deposit.m_script, (uint64_t)deposit.m_amount_due)}, false)});
    mine(10);
    munit_assert_true(
        pump([&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::RECEIVED; }));
    const bsx::RequestId request_id(28, 0x5a);
    depositRequested(m, deposit_id, request_id);
    bsx::npb::FeeOutput lock_b_fee;
    lock_b_fee.payer = bsx::npb::FEE_PARTY_APP;
    lock_b_fee.lock = bsx::npb::FEE_LOCK_B;
    lock_b_fee.coin = bsx::Coins::XMR;
    lock_b_fee.address = fee_address;
    lock_b_fee.amount = fee_outputs[0].m_value;
    const FollowingSwap s =
        saveFollowingSwap(m, ci, chain_a, base + 22, amount_to, request_id, {lock_b_fee});
    const bsx::SwapId &swap_id = s.info.m_swap_id;
    // The release and mercy sign with the module's own kbsf, walletless
    bsx::secure_bytes kbsf;
    std::vector<unsigned char> pk_kbsf;
    munit_assert_int(0, ==, kbsfOf(kbsf, m, s.info));
    munit_assert_int(0, ==, ci.getPubkey(pk_kbsf, kbsf));
    munit_assert_true(pk_kbsf == s.info.m_Kbf);
    bsx::SwapInfo not_ours = s.info;
    munit_assert_int(0, ==, ci.getPubkey(not_ours.m_Kbf, randomXmrKey()));
    munit_assert_int(1, ==, kbsfOf(kbsf, m, not_ours));
    // Watched from the swap's activation, before lock tx b is sent
    munit_assert_int64(viewKeyIdOf(m, swap_id), !=, 0);

    // Lock tx b pays the lock, the server's fee and change to the deposit, from its spendable
    // outputs: one paid a block ago waits
    fake->addBlock({sendTx({toDest(deposit.m_script, 5000000000)}, false)});
    int64_t deposit_watch{0};
    munit_assert_int(0, ==, depositViewKeyIdOf(m, deposit_watch, deposit_id));
    munit_assert_true(pump([&] {
        size_t found{0};
        m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
            found = chain.outputs(deposit_watch).size();
            return 0;
        });
        return found == 2;
    }));
    bsx::Action action = savedAction(m, swap_id, bsx::ActionTypes::SEND_LOCK_TXB);
    bsx::SwapTx lock_b;
    // Built and sent with only seconds between the module's own steps
    int64_t waited{0};
    for (int tries = 1;; ++tries) {
        munit_assert_int(tries, <=, 10);
        const int64_t at = m.getTime();
        munit_assert_int(m.sendSwapLockBTx(action), ==, bsx::ReturnTypes::SUCCESS);
        if (loadSwapTx(lock_b, m, swap_id, bsx::TxTypes::B_LOCK) &&
            lock_b.m_state == bsx::TxStates::PUBLISHED) {
            break;
        }
        waited += action.m_trigger_at - at;
        m.m_time->m_offset += action.m_trigger_at - at;
        for (int step = 0; step < 50; ++step) {
            pumpChain(m, now);
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
    }
    munit_assert_int64(waited, <=, 30);
    const std::vector<unsigned char> sent = lock_b.m_tx_data;
    munit_assert_size(fake->sent().size(), >, 0);
    munit_assert_true(fake->sent()[0] == sent);
    bsx::xmr::Tx tx;
    std::vector<unsigned char> txid;
    munit_assert_int(0, ==, ci.parseTx(tx, sent, &txid));
    munit_assert_true(txid == lock_b.m_txid);
    munit_assert_size(tx.outputs.size(), ==, 3);
    munit_assert_uint64(ownedBy(ci, tx, s.lock_view_key, s.lock_dest), ==, (uint64_t)amount_to);
    munit_assert_uint64(ownedBy(ci, tx, fee_wallet.a, fee_wallet.std_dest), ==,
                        (uint64_t)fee_outputs[0].m_value);
    const auto deposit_keys = depositKeys(m, deposit);
    const uint64_t change = ownedBy(ci, tx, deposit_keys.second, deposit.m_script);
    munit_assert_uint64(change + tx.fee + amount_to + fee_outputs[0].m_value, ==,
                        (uint64_t)deposit.m_amount_due);
    munit_assert_size(loadDeposit(m, deposit_id).m_spent_outpoints.size(), >, 0);

    // In a block its row keeps the whole tx, and the send stops
    fake->mineSent();
    munit_assert_true(pump([&] {
        return loadSwapTx(lock_b, m, swap_id, bsx::TxTypes::B_LOCK) &&
               lock_b.m_state == bsx::TxStates::IN_CHAIN;
    }));
    munit_assert_true(lock_b.m_tx_data == sent);
    munit_assert_int(m.sendSwapLockBTx(action), ==, bsx::ReturnTypes::REMOVE);
    mine(2);
    munit_assert_true(pump(
        [&] { return loadSwap(m, swap_id).m_state == bsx::SwapStates::NOSCRIPT_COIN_LOCKED; }));
    munit_assert_false(hasAction(m, swap_id, bsx::ActionTypes::SEND_LOCK_TXA_RELEASE));
    munit_assert_true(
        pump([&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::SPENT; }));

    // The leader's lock A refund spend reveals kbsl, and lock tx b goes back to the refund address
    const bsx::SwapTx refund_spend = lockARefundSpend(m, s);
    munit_assert_int(0, ==, lockARefundSpendSeen(m, refund_spend));
    munit_assert_true(loadSealed(m, swap_id, bsx::KeyTypes::KBSL) == s.kbsl);
    munit_assert_true(hasAction(m, swap_id, bsx::ActionTypes::SEND_LOCK_TXB_REFUND_TX));

    mine(8);
    bsx::Action refund = savedAction(m, swap_id, bsx::ActionTypes::SEND_LOCK_TXB_REFUND_TX);
    bsx::SwapTx refund_tx;
    munit_assert_true(pump([&] {
        m.sendSwapLockBRefundTx(refund);
        return loadSwapTx(refund_tx, m, swap_id, bsx::TxTypes::B_LOCK_REFUND) &&
               refund_tx.m_state == bsx::TxStates::PUBLISHED;
    }));
    bsx::xmr::Tx swept;
    munit_assert_int(0, ==, ci.parseTx(swept, refund_tx.m_tx_data));
    munit_assert_uint64(ownedBy(ci, swept, user.a, user.std_dest) + swept.fee, ==,
                        (uint64_t)amount_to);

    // Ending the swap forgets lock tx b's build, kept apart under an id of its own
    const int64_t lock_id = viewKeyIdOf(m, swap_id);
    std::vector<int64_t> builds;
    m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
        for (int64_t id = 1; id < 64; ++id) {
            if (id != lock_id && id != deposit_watch &&
                chain.sweep(id).m_state == bsx::ViewKeySweepStates::BUILT &&
                chain.txStatus(id).m_accepted) {
                builds.push_back(id);
            }
        }
        return 0;
    });
    munit_assert_size(builds.size(), ==, 1);
    munit_assert_int(0, ==, m.deactivateSwap(swap_id));
    m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
        munit_assert_int(chain.sweep(builds[0]).m_state, ==, bsx::ViewKeySweepStates::NONE);
        munit_assert_false(chain.txStatus(builds[0]).m_accepted);
        return 0;
    });
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static void markRecovered(bsx::BSXModule &m, const bsx::SwapId &swap_id) NO_THREAD_SAFETY_ANALYSIS;

static void markRecovered(bsx::BSXModule &m, const bsx::SwapId &swap_id)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    munit_assert_int(0, ==, m.logEvent(swap_id, bsx::EventLogTypes::SWAP_RECOVERED));
    m.closeDB();
}

MunitResult test_xmr_module_follower_recovered(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci), fee_wallet = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t amount_to = 1000000000000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_follower_recovered";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()});
    SyncedChainA chain_a(m);
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            depositPass(m);
            checkViewKeyLocks(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    munit_assert_true(
        pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11 && xmrFeeReady(m); }));

    std::string fee_address;
    munit_assert_int(0, ==, ci.encodeAddress(fee_address, fee_wallet.std_dest));
    storeXmrFeeRule(m, fee_address);
    nlohmann::json jr;
    munit_assert_int(0, ==,
                     m.createDeposit(jr, xmrDepositOptions(m, ci, user.std_dest, amount_to)));
    std::vector<unsigned char> deposit_id;
    munit_assert_int(0, ==, bsx::decode_hex(deposit_id, jr["deposit_id"].get<std::string>()));
    const bsx::DepositInfo deposit = loadDeposit(m, deposit_id);
    const std::vector<bsx::SwapFeeOutput> fee_outputs =
        xmrFeeOutputs(m, bsx::Coins::LTC, amount_to);
    munit_assert_size(fee_outputs.size(), ==, 1);
    fake->addBlock({sendTx({toDest(deposit.m_script, (uint64_t)deposit.m_amount_due)}, false)});
    for (int i = 0; i < 10; ++i) {
        fake->addBlock();
    }
    munit_assert_true(
        pump([&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::RECEIVED; }));
    const bsx::RequestId request_id(28, 0x5b);
    depositRequested(m, deposit_id, request_id);
    bsx::npb::FeeOutput lock_b_fee;
    lock_b_fee.payer = bsx::npb::FEE_PARTY_APP;
    lock_b_fee.lock = bsx::npb::FEE_LOCK_B;
    lock_b_fee.coin = bsx::Coins::XMR;
    lock_b_fee.address = fee_address;
    lock_b_fee.amount = fee_outputs[0].m_value;
    const FollowingSwap s =
        saveFollowingSwap(m, ci, chain_a, base + 22, amount_to, request_id, {lock_b_fee});
    const bsx::SwapId &swap_id = s.info.m_swap_id;
    markRecovered(m, swap_id);

    // No lock in any block, but the deposit's coins spent, as by a lock tx b still in the pool
    fake->m_spent_key_images = true;
    bsx::Action action = savedAction(m, swap_id, bsx::ActionTypes::SEND_LOCK_TXB);
    munit_assert_true(pump([&] { return m.sendSwapLockBTx(action) == bsx::ReturnTypes::REMOVE; }));
    bsx::SwapTx lock_b;
    munit_assert_false(loadSwapTx(lock_b, m, swap_id, bsx::TxTypes::B_LOCK));
    munit_assert_size(fake->sent().size(), ==, 0);

    // Nothing spent either: the app before the restore never sent one, so this app does
    fake->m_spent_key_images = false;
    munit_assert_true(pump([&] {
        m.sendSwapLockBTx(action);
        return loadSwapTx(lock_b, m, swap_id, bsx::TxTypes::B_LOCK) &&
               lock_b.m_state == bsx::TxStates::PUBLISHED;
    }));
    munit_assert_size(fake->sent().size(), >, 0);
    for (const auto &submitted : fake->sent()) {
        munit_assert_true(submitted == lock_b.m_tx_data);
    }

    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_xmr_module_follower_nothing_locked(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t amount_to = 1000000000000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon only(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_nothing_locked";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {only.m_server.url()});
    SyncedChainA chain_a(m);
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            depositPass(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    munit_assert_true(
        pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11 && xmrFeeReady(m); }));
    // Lock A confirmed, then the leader's lock A refund tx, all before lock tx b was built
    const auto prerefund = [&](unsigned char tag) {
        nlohmann::json jr;
        munit_assert_int(0, ==,
                         m.createDeposit(jr, xmrDepositOptions(m, ci, user.std_dest, amount_to)));
        std::vector<unsigned char> deposit_id;
        munit_assert_int(0, ==, bsx::decode_hex(deposit_id, jr["deposit_id"].get<std::string>()));
        const bsx::DepositInfo deposit = loadDeposit(m, deposit_id);
        fake->addBlock({sendTx({toDest(deposit.m_script, (uint64_t)deposit.m_amount_due)}, false)});
        for (int i = 0; i < 10; ++i) {
            fake->addBlock();
        }
        munit_assert_true(pump(
            [&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::RECEIVED; }));
        const bsx::RequestId request_id(28, tag);
        depositRequested(m, deposit_id, request_id);
        const FollowingSwap s =
            saveFollowingSwap(m, ci, chain_a, (uint64_t)m.viewKeyChainHeight(bsx::Coins::XMR),
                              amount_to, request_id, {});
        bsx::SwapInfo refunding = loadSwap(m, s.info.m_swap_id);
        refunding.m_state = bsx::SwapStates::SCRIPT_COIN_LOCK_PREREFUND;
        resaveSwap(m, refunding);
        return s;
    };

    // No lock tx b to refund: the refund spend queues nothing, and its confirmation ends the swap
    const FollowingSwap unbuilt = prerefund(0x6e);
    const bsx::SwapId &unbuilt_id = unbuilt.info.m_swap_id;
    const bsx::SwapTx unbuilt_spend = lockARefundSpend(m, unbuilt);
    munit_assert_int(0, ==, lockARefundSpendSeen(m, unbuilt_spend));
    munit_assert_false(hasAction(m, unbuilt_id, bsx::ActionTypes::SEND_LOCK_TXB_REFUND_TX));
    munit_assert_int(0, ==, lockARefundSpendConfirmed(m, unbuilt_spend));
    munit_assert_int(loadSwap(m, unbuilt_id).m_state, ==,
                     bsx::SwapStates::FAILED_NOTHING_TO_RECOVER);
    munit_assert_true(hasAction(m, unbuilt_id, bsx::ActionTypes::DEACTIVATE_SWAP));

    // Nor a lock tx b that was only signed ahead
    const FollowingSwap held = prerefund(0x6d);
    const bsx::SwapId &held_id = held.info.m_swap_id;
    saveLockB(m, held_id, bsx::TxStates::CREATED);
    const bsx::SwapTx held_spend = lockARefundSpend(m, held);
    munit_assert_int(0, ==, lockARefundSpendSeen(m, held_spend));
    munit_assert_false(hasAction(m, held_id, bsx::ActionTypes::SEND_LOCK_TXB_REFUND_TX));
    munit_assert_int(0, ==, lockARefundSpendConfirmed(m, held_spend));
    munit_assert_int(loadSwap(m, held_id).m_state, ==, bsx::SwapStates::FAILED_NOTHING_TO_RECOVER);

    // A restored swap's lock tx b may be the app's before the restore, so it refunds and stays
    const FollowingSwap restored = prerefund(0x6f);
    const bsx::SwapId &restored_id = restored.info.m_swap_id;
    markRecovered(m, restored_id);
    const bsx::SwapTx restored_spend = lockARefundSpend(m, restored);
    munit_assert_int(0, ==, lockARefundSpendSeen(m, restored_spend));
    munit_assert_true(loadSealed(m, restored_id, bsx::KeyTypes::KBSL) == restored.kbsl);
    munit_assert_true(hasAction(m, restored_id, bsx::ActionTypes::SEND_LOCK_TXB_REFUND_TX));
    munit_assert_int(0, ==, lockARefundSpendConfirmed(m, restored_spend));
    munit_assert_int(loadSwap(m, restored_id).m_state, ==,
                     bsx::SwapStates::SCRIPT_COIN_LOCK_PREREFUND);
    munit_assert_false(hasAction(m, restored_id, bsx::ActionTypes::DEACTIVATE_SWAP));

    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_xmr_module_follower_unmined_lock(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t amount_to = 1000000000000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon only(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_unmined_lock";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {only.m_server.url()});
    SyncedChainA chain_a(m);
    // A main key to start again with, as the host sets it before initialise
    unsigned char seed[32], extkey[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
    bsx::ExtKey main_key(m);
    munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.encodeV(extkey));
    munit_assert_int(0, ==, m.setMainExtkey(extkey));
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            depositPass(m);
            checkViewKeyLocks(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    munit_assert_true(
        pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11 && xmrFeeReady(m); }));
    nlohmann::json jr;
    munit_assert_int(0, ==,
                     m.createDeposit(jr, xmrDepositOptions(m, ci, user.std_dest, amount_to)));
    std::vector<unsigned char> deposit_id;
    munit_assert_int(0, ==, bsx::decode_hex(deposit_id, jr["deposit_id"].get<std::string>()));
    const bsx::DepositInfo deposit = loadDeposit(m, deposit_id);
    fake->addBlock({sendTx({toDest(deposit.m_script, (uint64_t)deposit.m_amount_due)}, false)});
    for (int i = 0; i < 10; ++i) {
        fake->addBlock();
    }
    munit_assert_true(
        pump([&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::RECEIVED; }));
    const bsx::RequestId request_id(28, 0x6b);
    depositRequested(m, deposit_id, request_id);
    const FollowingSwap s = saveFollowingSwap(m, ci, chain_a, base + 22, amount_to, request_id, {});
    const bsx::SwapId &swap_id = s.info.m_swap_id;

    // Lock tx b is built from the deposit's outputs, and the daemon refuses it
    fake->m_refuse_sends = true;
    bsx::Action action = savedAction(m, swap_id, bsx::ActionTypes::SEND_LOCK_TXB);
    bsx::SwapTx lock_b;
    munit_assert_true(pump([&] {
        m.sendSwapLockBTx(action);
        return countEvents(m, swap_id, "Lock tx b refused: ") > 0;
    }));
    munit_assert_true(loadSwapTx(lock_b, m, swap_id, bsx::TxTypes::B_LOCK));
    munit_assert_int(lock_b.m_state, ==, bsx::TxStates::PUBLISHING);
    munit_assert_size(loadDeposit(m, deposit_id).m_spent_outpoints.size(), >, 0);

    // The swap ends with it in no block, so after a restart, with no outputs polled before it,
    // the deposit's outputs are swept back
    fake->m_refuse_sends = false;
    bsx::SwapInfo ended = loadSwap(m, swap_id);
    ended.m_state = bsx::SwapStates::FAILED_REFUNDED;
    resaveSwap(m, ended);
    m.finalise();
    bsx::BSXModule restarted;
    restarted.setDataDir(dir);
    restarted.setDataChainType(bsx::ChainParams::REGTEST);
    restarted.m_bridge_enabled = false;
    munit_assert_int(0, ==, restarted.setMainExtkey(extkey));
    munit_assert_int(0, ==, restarted.initialise(/* start_thread */ false));
    tuneChain(restarted);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (loadDeposit(restarted, deposit_id).m_state != bsx::DepositStates::SWEEPING &&
           std::chrono::steady_clock::now() < deadline) {
        pumpChain(restarted, now);
        depositPass(restarted);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    const bsx::DepositInfo sweeping = loadDeposit(restarted, deposit_id);
    munit_assert_int(sweeping.m_state, ==, bsx::DepositStates::SWEEPING);
    bsx::xmr::Tx lock_tx, sweep_tx;
    munit_assert_int(0, ==, ci.parseTx(lock_tx, lock_b.m_tx_data));
    munit_assert_int(0, ==, ci.parseTx(sweep_tx, sweeping.m_sweep_tx));
    munit_assert_size(sweep_tx.inputs.size(), ==, lock_tx.inputs.size());
    for (size_t i = 0; i < sweep_tx.inputs.size(); ++i) {
        munit_assert_memory_equal(32, sweep_tx.inputs[i].key_image.data(),
                                  lock_tx.inputs[i].key_image.data());
    }
    munit_assert_uint64(ownedBy(ci, sweep_tx, user.a, user.std_dest) + sweep_tx.fee, ==,
                        (uint64_t)deposit.m_amount_due);
    restarted.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_xmr_module_follower_lock_b_from_daemons(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t amount_to = 1000000000000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon only(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_lock_b_from_daemons";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {only.m_server.url()});
    SyncedChainA chain_a(m);
    unsigned char seed[32], extkey[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
    bsx::ExtKey main_key(m);
    munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.encodeV(extkey));
    munit_assert_int(0, ==, m.setMainExtkey(extkey));
    tuneChain(m);
    int64_t now = 1000;
    // No view-key watch pass, so lock tx b is known only by the daemons' check of its txid
    const auto pump = [&](bsx::BSXModule &module, const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(module, now);
            depositPass(module);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    munit_assert_true(pump(
        m, [&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11 && xmrFeeReady(m); }));
    struct Requested {
        std::vector<unsigned char> deposit_id;
        FollowingSwap swap;
    };
    const auto requested = [&](unsigned char tag) {
        nlohmann::json jr;
        munit_assert_int(0, ==,
                         m.createDeposit(jr, xmrDepositOptions(m, ci, user.std_dest, amount_to)));
        Requested r;
        munit_assert_int(0, ==, bsx::decode_hex(r.deposit_id, jr["deposit_id"].get<std::string>()));
        const bsx::DepositInfo deposit = loadDeposit(m, r.deposit_id);
        fake->addBlock({sendTx({toDest(deposit.m_script, (uint64_t)deposit.m_amount_due)}, false)});
        for (int i = 0; i < 10; ++i) {
            fake->addBlock();
        }
        munit_assert_true(pump(m, [&] {
            return loadDeposit(m, r.deposit_id).m_state == bsx::DepositStates::RECEIVED;
        }));
        const bsx::RequestId request_id(28, tag);
        depositRequested(m, r.deposit_id, request_id);
        r.swap = saveFollowingSwap(m, ci, chain_a, (uint64_t)m.viewKeyChainHeight(bsx::Coins::XMR),
                                   amount_to, request_id, {});
        return r;
    };
    const auto published = [&](bsx::BSXModule &module, bsx::Action &action, bsx::SwapTx &lock_b) {
        return pump(module, [&] {
            module.sendSwapLockBTx(action);
            return loadSwapTx(lock_b, module, action.m_linked_id, bsx::TxTypes::B_LOCK) &&
                   lock_b.m_state == bsx::TxStates::PUBLISHED;
        });
    };

    // Confirmed, lock tx b's row takes its block from the daemons and the swap goes on
    const Requested first = requested(0x6b);
    const bsx::SwapId &first_id = first.swap.info.m_swap_id;
    bsx::Action action = savedAction(m, first_id, bsx::ActionTypes::SEND_LOCK_TXB);
    bsx::SwapTx lock_b;
    munit_assert_true(published(m, action, lock_b));
    const uint64_t first_block = fake->mineSent();
    fake->addBlock();
    fake->addBlock();
    munit_assert_true(pump(m, [&] {
        return m.sendSwapLockBTx(action) == bsx::ReturnTypes::REMOVE &&
               loadSwapTx(lock_b, m, first_id, bsx::TxTypes::B_LOCK);
    }));
    munit_assert_int(lock_b.m_state, ==, bsx::TxStates::CONFIRMED);
    munit_assert_int(lock_b.m_block_height, ==, (int)first_block);
    munit_assert_int(loadSwap(m, first_id).m_state, ==, bsx::SwapStates::NOSCRIPT_COIN_LOCKED);

    // Ended with lock tx b in a pool, a restarted swap keeps the outputs until a block has it
    const Requested second = requested(0x6c);
    const bsx::SwapId &second_id = second.swap.info.m_swap_id;
    action = savedAction(m, second_id, bsx::ActionTypes::SEND_LOCK_TXB);
    munit_assert_true(published(m, action, lock_b));
    bsx::SwapInfo ended = loadSwap(m, second_id);
    ended.m_state = bsx::SwapStates::COMPLETED;
    resaveSwap(m, ended);
    m.finalise();
    bsx::BSXModule restarted;
    restarted.setDataDir(dir);
    restarted.setDataChainType(bsx::ChainParams::REGTEST);
    restarted.m_bridge_enabled = false;
    munit_assert_int(0, ==, restarted.setMainExtkey(extkey));
    munit_assert_int(0, ==, restarted.initialise(/* start_thread */ false));
    tuneChain(restarted);
    int64_t deposit_watch{0};
    munit_assert_int(0, ==, depositViewKeyIdOf(restarted, deposit_watch, second.deposit_id));
    munit_assert_true(pump(restarted, [&] {
        bool in_pool{false};
        restarted.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
            in_pool = chain.txStatus(deposit_watch).m_accepted;
            return 0;
        });
        return in_pool;
    }));
    for (int step = 0; step < 50; ++step) {
        pumpChain(restarted, now);
        depositPass(restarted);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    const bsx::DepositInfo waiting = loadDeposit(restarted, second.deposit_id);
    munit_assert_int(waiting.m_state, ==, bsx::DepositStates::REQUESTED);
    munit_assert_size(waiting.m_spent_outpoints.size(), >, 0);

    const uint64_t second_block = fake->mineSent();
    munit_assert_true(pump(restarted, [&] {
        return loadDeposit(restarted, second.deposit_id).m_state == bsx::DepositStates::SPENT;
    }));
    munit_assert_true(loadSwapTx(lock_b, restarted, second_id, bsx::TxTypes::B_LOCK));
    munit_assert_int(lock_b.m_state, ==, bsx::TxStates::IN_CHAIN);
    munit_assert_int(lock_b.m_block_height, ==, (int)second_block);
    restarted.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static void clearRefundAddress(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id)
    NO_THREAD_SAFETY_ANALYSIS;

static void clearRefundAddress(bsx::BSXModule &m, const std::vector<unsigned char> &deposit_id)
{
    bsx::DepositInfo deposit = loadDeposit(m, deposit_id);
    deposit.m_refund_address.clear();
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    munit_assert_int(0, ==, m.updateDeposit(deposit));
    munit_assert_int(0, ==, m.closeDB());
}

static void sweptLockB(bool refund_address)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci), fee_wallet = testWallet(ci);
    constexpr uint64_t base = 20000;
    constexpr int64_t amount_to = 1000000000000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = refund_address ? "/tmp/mbsx_unittests_xmr_swept_lock_b"
                                           : "/tmp/mbsx_unittests_xmr_swept_lock_b_no_refund";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()});
    SyncedChainA chain_a(m);
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            depositPass(m);
            checkViewKeyLocks(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    const auto mine = [&](int blocks) {
        for (int i = 0; i < blocks; ++i) {
            fake->addBlock();
        }
    };
    munit_assert_true(
        pump([&] { return m.viewKeyChainHeight(bsx::Coins::XMR) == base + 11 && xmrFeeReady(m); }));

    std::string fee_address;
    munit_assert_int(0, ==, ci.encodeAddress(fee_address, fee_wallet.std_dest));
    storeXmrFeeRule(m, fee_address);
    nlohmann::json jr;
    munit_assert_int(0, ==,
                     m.createDeposit(jr, xmrDepositOptions(m, ci, user.std_dest, amount_to)));
    std::vector<unsigned char> deposit_id;
    munit_assert_int(0, ==, bsx::decode_hex(deposit_id, jr["deposit_id"].get<std::string>()));
    const bsx::DepositInfo deposit = loadDeposit(m, deposit_id);
    const std::vector<bsx::SwapFeeOutput> fee_outputs =
        xmrFeeOutputs(m, bsx::Coins::LTC, amount_to);
    munit_assert_size(fee_outputs.size(), ==, 1);
    fake->addBlock({sendTx({toDest(deposit.m_script, (uint64_t)deposit.m_amount_due)}, false)});
    mine(10);
    munit_assert_true(
        pump([&] { return loadDeposit(m, deposit_id).m_state == bsx::DepositStates::RECEIVED; }));
    const bsx::RequestId request_id(28, 0x5a);
    depositRequested(m, deposit_id, request_id);
    bsx::npb::FeeOutput lock_b_fee;
    lock_b_fee.payer = bsx::npb::FEE_PARTY_APP;
    lock_b_fee.lock = bsx::npb::FEE_LOCK_B;
    lock_b_fee.coin = bsx::Coins::XMR;
    lock_b_fee.address = fee_address;
    lock_b_fee.amount = fee_outputs[0].m_value;
    const FollowingSwap s =
        saveFollowingSwap(m, ci, chain_a, base + 22, amount_to, request_id, {lock_b_fee});
    const bsx::SwapId &swap_id = s.info.m_swap_id;

    fake->addBlock({sendTx({toDest(deposit.m_script, 5000000000)}, false)});
    int64_t deposit_watch{0};
    munit_assert_int(0, ==, depositViewKeyIdOf(m, deposit_watch, deposit_id));
    munit_assert_true(pump([&] {
        size_t found{0};
        m.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &chain) {
            found = chain.outputs(deposit_watch).size();
            return 0;
        });
        return found == 2;
    }));
    bsx::Action action = savedAction(m, swap_id, bsx::ActionTypes::SEND_LOCK_TXB);
    bsx::SwapTx lock_b;
    munit_assert_true(pump([&] {
        m.sendSwapLockBTx(action);
        return loadSwapTx(lock_b, m, swap_id, bsx::TxTypes::B_LOCK) &&
               lock_b.m_state == bsx::TxStates::PUBLISHED;
    }));
    fake->mineSent();
    munit_assert_true(pump([&] {
        return loadSwapTx(lock_b, m, swap_id, bsx::TxTypes::B_LOCK) &&
               lock_b.m_state == bsx::TxStates::IN_CHAIN;
    }));
    munit_assert_int(m.sendSwapLockBTx(action), ==, bsx::ReturnTypes::REMOVE);
    mine(2);
    munit_assert_true(pump(
        [&] { return loadSwap(m, swap_id).m_state == bsx::SwapStates::NOSCRIPT_COIN_LOCKED; }));

    const bsx::SwapTx refund_spend = lockARefundSpend(m, s);
    munit_assert_int(0, ==, lockARefundSpendSeen(m, refund_spend));
    mine(8);
    bsx::Action refund = savedAction(m, swap_id, bsx::ActionTypes::SEND_LOCK_TXB_REFUND_TX);
    const size_t sent_before = fake->sent().size();
    if (!refund_address) {
        clearRefundAddress(m, deposit_id);
        munit_assert_true(
            pump([&] { return m.sendSwapLockBRefundTx(refund) == bsx::ReturnTypes::RETRY; }));
        munit_assert_int(loadSwap(m, swap_id).m_state, !=, bsx::SwapStates::FAILED_REFUNDED);
    }

    // Swept before the restore: found spent, then again a confirmation depth later, the refund
    // ends the swap without a tx
    const uint64_t asked = fake->m_key_image_requests;
    fake->m_spent_key_images = true;
    munit_assert_true(pump([&] {
        m.sendSwapLockBRefundTx(refund);
        return fake->m_key_image_requests >= asked + 2;
    }));
    int calls{0};
    munit_assert_true(pump([&] {
        munit_assert_int(m.sendSwapLockBRefundTx(refund), !=, bsx::ReturnTypes::REMOVE);
        return ++calls > 30;
    }));
    munit_assert_int(loadSwap(m, swap_id).m_state, !=, bsx::SwapStates::FAILED_REFUNDED);
    mine(std::max(m.ci(bsx::Coins::XMR)->m_blocks_confirmed, 1));
    munit_assert_true(
        pump([&] { return m.sendSwapLockBRefundTx(refund) == bsx::ReturnTypes::REMOVE; }));
    fake->m_spent_key_images = false;
    munit_assert_int(loadSwap(m, swap_id).m_state, ==, bsx::SwapStates::FAILED_REFUNDED);
    bsx::SwapTx refund_tx;
    munit_assert_false(loadSwapTx(refund_tx, m, swap_id, bsx::TxTypes::B_LOCK_REFUND));
    munit_assert_size(fake->sent().size(), ==, sent_before);
}

MunitResult test_xmr_module_swept_lock_b(const MunitParameter params[], void *data)
{
    sweptLockB(true);
    sweptLockB(false);
    return MUNIT_OK;
}

static nlohmann::json savedRestoreScan(bsx::BSXModule &m) NO_THREAD_SAFETY_ANALYSIS;

static nlohmann::json savedRestoreScan(bsx::BSXModule &m)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::string text;
    const int rv = m.getKVString("deposit_scan_state_" + std::to_string(bsx::Coins::XMR), text);
    munit_assert_int(0, ==, m.closeDB());
    return rv == 0 ? nlohmann::json::parse(text) : nlohmann::json();
}

static size_t savedOutputs(const nlohmann::json &state, uint32_t index)
{
    for (const auto &w : state["watches"]) {
        if (w["index"] == index) {
            return nlohmann::json::parse(w["outputs"].get<std::string>())["outputs"].size();
        }
    }
    return 0;
}

MunitResult test_xmr_module_restore_scan_resumes(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, 0);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_restore_scan_resumes";
    const int64_t first_block_time = (int64_t)testBlock(miner, 0, {}).timestamp;
    const std::string birthday = bsx::unix_to_iso_date((time_t)first_block_time);
    std::string refund;
    munit_assert_int(0, ==, ci.encodeAddress(refund, user.std_dest));
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()},
                        nlohmann::json::object(), birthday, {{bsx::Coins::XMR, refund}});
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](bsx::BSXModule &module, const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(module, now);
            depositScans(module);
            depositPass(module);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    const auto start = [&](bsx::BSXModule &module) {
        module.setDataDir(dir);
        module.setDataChainType(bsx::ChainParams::REGTEST);
        module.m_bridge_enabled = false;
        munit_assert_int(0, ==, module.initialise(/* start_thread */ false));
        tuneChain(module);
    };
    const auto pay = [&](uint32_t index) {
        return fake->addBlock({sendTx({toDest(depositKey(m, index).script, 100000000000)}, false)});
    };
    const auto rows = [&](bsx::BSXModule &module, uint32_t index) NO_THREAD_SAFETY_ANALYSIS {
        const std::vector<unsigned char> deposit_id = depositKey(module, index).key_id;
        std::vector<bsx::DepositInfo> deposits;
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert_int(0, ==, module.openDB());
        munit_assert_int(
            0, ==, module.loadDeposits(deposits, {bsx::FilterData("deposit_id", deposit_id)}));
        munit_assert_int(0, ==, module.closeDB());
        return deposits.size();
    };
    // 22 is past the first window, so it's found only once 3 has widened it
    pay(3);
    const uint64_t paid_22 = pay(22);
    uint64_t tip = 0;
    while ((tip = fake->addBlock()) < 230) {
    }

    // Stopped mid-pass, with both payments below the height it resumes at
    constexpr uint64_t stall = 200;
    fake->m_blocks_bin_below = stall;
    nlohmann::json state;
    munit_assert_true(pump(m, [&] {
        state = savedRestoreScan(m);
        return scannedHeight(m) == (int64_t)stall - 1 && state.is_object() &&
               state["resume"].get<int64_t>() >= 100;
    }));
    munit_assert_true(depositScanRunning(m));
    munit_assert_false(state["rescan"].get<bool>());
    munit_assert_size(savedOutputs(state, 3), ==, 1);
    munit_assert_size(savedOutputs(state, 22), ==, 1);
    const int64_t resume = state["resume"];
    m.finalise();

    // Started again, it scans on from the saved height and recovers what it found before
    fake->m_blocks_bin_below = UINT64_MAX;
    fake->m_pruned_get_block_requests = 0;
    bsx::BSXModule restarted;
    start(restarted);
    munit_assert_true(pump(restarted, [&] { return depositScanRunning(restarted); }));
    munit_assert_true(pump(restarted, [&] { return !depositScanRunning(restarted); }));
    munit_assert_uint64(fake->m_pruned_get_block_requests, >, 0);
    // The restore scan's pruned blocks: from the saved height on, and the catch-up to 22's payment
    munit_assert_uint64(fake->m_pruned_get_block_requests, <=,
                        tip + 1 - (uint64_t)resume + paid_22);
    std::vector<uint32_t> path;
    for (uint32_t index : {3u, 22u}) {
        munit_assert_int(0, ==,
                         walletKeyPath(path, restarted, depositKey(restarted, index).key_id));
        munit_assert_size(rows(restarted, index), ==, 1);
    }
    munit_assert_true(savedRestoreScan(restarted).is_null());

    // A Debug rescan resumes too, and the UI sees it running
    fake->m_blocks_bin_below = stall;
    munit_assert_int(0, ==, restarted.rescanDepositChain(bsx::Coins::XMR, 1));
    munit_assert_true(pump(restarted, [&] {
        state = savedRestoreScan(restarted);
        return scannedHeight(restarted) == (int64_t)stall - 1 && state.is_object() &&
               state["resume"].get<int64_t>() >= 100;
    }));
    munit_assert_true(state["rescan"].get<bool>());
    const auto scanInfo = [](bsx::BSXModule &module) {
        nlohmann::json info, scan;
        munit_assert_int(0, ==, module.getInfo(info));
        for (const auto &[ticker, coin] : info["coins"].items()) {
            if (coin.contains("deposit_scan")) {
                scan = coin["deposit_scan"];
            }
        }
        return scan;
    };
    nlohmann::json scan = scanInfo(restarted);
    munit_assert_true(scan["state"] == "scanning");
    munit_assert_true(scan["rescan"].get<bool>());
    munit_assert_int64(scan["from_height"].get<int64_t>(), ==, 1);
    munit_assert_int64(scan["to_height"].get<int64_t>(), ==, (int64_t)tip);
    restarted.finalise();

    // The recovered deposits' own watches scan from their payments, so it's the scan's own state
    // that shows the rescan picked up again
    fake->m_blocks_bin_below = UINT64_MAX;
    bsx::BSXModule again;
    start(again);
    munit_assert_true(pump(again, [&] { return depositScanRunning(again); }));
    scan = scanInfo(again);
    munit_assert_true(scan["rescan"].get<bool>());
    munit_assert_int64(scan["from_height"].get<int64_t>(), ==, 1);
    munit_assert_true(pump(again, [&] { return !depositScanRunning(again); }));
    munit_assert_true(savedRestoreScan(again).is_null());
    return MUNIT_OK;
}

MunitResult test_xmr_module_restore_scan_stops(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, 0);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon daemon(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_restore_scan_stops";
    const std::string birthday = bsx::unix_to_iso_date((time_t)testBlock(miner, 0, {}).timestamp);
    std::string refund;
    munit_assert_int(0, ==, ci.encodeAddress(refund, user.std_dest));
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {daemon.m_server.url()}, nlohmann::json::object(), birthday,
                        {{bsx::Coins::XMR, refund}});
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](bsx::BSXModule &module, const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(module, now);
            depositScans(module);
            depositPass(module);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    const auto pay = [&](uint32_t index) {
        return fake->addBlock({sendTx({toDest(depositKey(m, index).script, 100000000000)}, false)});
    };
    const auto rows = [&](bsx::BSXModule &module, uint32_t index) NO_THREAD_SAFETY_ANALYSIS {
        const std::vector<unsigned char> deposit_id = depositKey(module, index).key_id;
        std::vector<bsx::DepositInfo> deposits;
        BSX_SCOPED_LOCK lock(module.m_mtx_db);
        munit_assert_int(0, ==, module.openDB());
        munit_assert_int(
            0, ==, module.loadDeposits(deposits, {bsx::FilterData("deposit_id", deposit_id)}));
        munit_assert_int(0, ==, module.closeDB());
        return deposits.size();
    };
    const auto xmrInfo = [](bsx::BSXModule &module) {
        nlohmann::json info;
        munit_assert_int(0, ==, module.getInfo(info));
        for (const auto &[ticker, coin] : info["coins"].items()) {
            if (bsx::to_lower(ticker) == "xmr") {
                return coin;
            }
        }
        return nlohmann::json();
    };
    pay(3);
    constexpr uint64_t stall = 200;
    while (fake->addBlock() < stall + 10) {
    }
    pay(5);
    while (fake->addBlock() < 230) {
    }

    fake->m_blocks_bin_below = stall;
    munit_assert_true(pump(m, [&] { return scannedHeight(m) == (int64_t)stall - 1; }));
    munit_assert_true(depositScanRunning(m));
    int64_t stopped_at{0};
    munit_assert_int(3, ==, m.stopDepositScan(stopped_at, bsx::Coins::LTC));
    munit_assert_int(0, ==, m.stopDepositScan(stopped_at, bsx::Coins::XMR));
    munit_assert_int64(stopped_at, ==,
                       (int64_t)stall - 1 - bsx::BSXModule::VIEW_KEY_SCAN_RESUME_MARGIN);
    munit_assert_false(depositScanRunning(m));
    munit_assert_true(savedRestoreScan(m).is_null());
    munit_assert_int(2, ==, m.stopDepositScan(stopped_at, bsx::Coins::XMR));
    nlohmann::json coin = xmrInfo(m);
    munit_assert_false(coin.contains("deposit_scan"));
    munit_assert_int64(coin["deposit_scan_stopped_at"].get<int64_t>(), ==,
                       (int64_t)stall - 1 - bsx::BSXModule::VIEW_KEY_SCAN_RESUME_MARGIN);
    m.finalise();

    // Started again, the stopped scan stays stopped
    fake->m_blocks_bin_below = UINT64_MAX;
    bsx::BSXModule restarted;
    restarted.setDataDir(dir);
    restarted.setDataChainType(bsx::ChainParams::REGTEST);
    restarted.m_bridge_enabled = false;
    munit_assert_int(0, ==, restarted.initialise(/* start_thread */ false));
    tuneChain(restarted);
    for (int i = 0; i < 20; ++i) {
        pumpChain(restarted, now);
        depositScans(restarted);
    }
    munit_assert_false(depositScanRunning(restarted));
    stopped_at = xmrInfo(restarted)["deposit_scan_stopped_at"].get<int64_t>();

    // From the stopped height it finds the later payment, not the one below it
    munit_assert_int(0, ==, restarted.rescanDepositChain(bsx::Coins::XMR, stopped_at));
    munit_assert_false(xmrInfo(restarted).contains("deposit_scan_stopped_at"));
    munit_assert_true(pump(restarted, [&] { return !depositScanRunning(restarted); }));
    munit_assert_size(rows(restarted, 5), ==, 1);
    munit_assert_size(rows(restarted, 3), ==, 0);
    restarted.finalise();
    return MUNIT_OK;
}

MunitResult test_xmr_module_restore_scan_floor(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests_xmr_restore_scan_floor";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    {
        std::ofstream f(dir + "/config.json");
        f << nlohmann::json(
                 {{"chain", "mainnet"},
                  {"client", "test"},
                  {"coins",
                   {{"xmr", {{"enabled", true}, {"monerod", {{{"url", "http://127.0.0.1:1"}}}}}}}}})
                 .dump();
    }
    writeGlueKey(dir);
    bsx::BSXModule m;
    m.setDataDir(dir);
    m.setDataChainType(bsx::ChainParams::MAINNET);
    m.m_bridge_enabled = false;
    bsx::ExtKey main_key(m);
    unsigned char seed[32], serialised[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.encodeV(serialised));
    munit_assert_int(0, ==, m.setMainExtkey(serialised));
    munit_assert_int(0, ==, m.setRestoreBirthday("2024-03-01"));
    munit_assert_int(0, ==, m.initialise(/* start_thread */ false));

    const auto scan = [&] {
        nlohmann::json info;
        munit_assert_int(0, ==, m.getInfo(info));
        for (const auto &[ticker, coin] : info["coins"].items()) {
            if (bsx::to_lower(ticker) == "xmr") {
                return coin.value("deposit_scan", nlohmann::json());
            }
        }
        return nlohmann::json();
    };
    const auto stop = [&] {
        int64_t stopped_at{0};
        munit_assert_int(0, ==, m.stopDepositScan(stopped_at, bsx::Coins::XMR));
        munit_assert_int64(stopped_at, ==, -1);
    };
    depositScans(m);
    munit_assert_true(scan()["from_date"] == "2026-11-18");
    stop();

    munit_assert_int(0, ==, m.rescanDepositChain(bsx::Coins::XMR, -1, "2025-06-01"));
    munit_assert_true(scan()["from_date"] == "2026-11-18");
    stop();

    munit_assert_int(0, ==, m.rescanDepositChain(bsx::Coins::XMR, -1, "2026-12-01"));
    munit_assert_true(scan()["from_date"] == "2026-12-01");
    stop();

    munit_assert_int(0, ==, m.rescanDepositChain(bsx::Coins::XMR, 1234));
    munit_assert_false(scan().contains("from_date"));
    munit_assert_int64(scan()["from_height"].get<int64_t>(), ==, 1234);
    m.finalise();
    return MUNIT_OK;
}

MunitResult test_xmr_module_restore_scan_catches_up(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), user = testWallet(ci);
    auto fake = std::make_shared<FakeChain>(ci, miner, 0);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_restore_scan_catches_up";
    const int64_t first_block_time = (int64_t)testBlock(miner, 0, {}).timestamp;
    const std::string birthday = bsx::unix_to_iso_date((time_t)first_block_time);
    std::string refund;
    munit_assert_int(0, ==, ci.encodeAddress(refund, user.std_dest));
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()},
                        nlohmann::json::object(), birthday, {{bsx::Coins::XMR, refund}});
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            depositScans(m);
            depositPass(m);
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    const auto pay = [&](uint32_t index) {
        fake->addBlock({sendTx({toDest(depositKey(m, index).script, 100000000000)}, false)});
    };
    // 22 is paid before anything in the first window, so only the catch-up can find it
    pay(22);
    fake->addBlock();
    pay(5);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    munit_assert_true(pump([&] { return depositScanRunning(m); }));
    munit_assert_true(pump([&] { return !depositScanRunning(m); }));
    std::vector<uint32_t> path;
    for (uint32_t index : {5u, 22u}) {
        munit_assert_int(0, ==, walletKeyPath(path, m, depositKey(m, index).key_id));
        munit_assert_true(
            path == std::vector<uint32_t>({bsx::NativeWallet::DEPOSIT_KEY_PATH_MARKER, index}));
    }
    munit_assert_int(2, ==, walletKeyPath(path, m, depositKey(m, 23).key_id));
    return MUNIT_OK;
}

static int checkXmrWallets(bsx::BSXModule &m, int64_t now) NO_THREAD_SAFETY_ANALYSIS;

static int checkXmrWallets(bsx::BSXModule &m, int64_t now)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    return m.checkXmrWallets(now);
}

static int64_t xmrStartHeight(bsx::BSXModule &m) NO_THREAD_SAFETY_ANALYSIS;

static int64_t xmrStartHeight(bsx::BSXModule &m)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    const auto it = m.m_xmr_wallets.find(bsx::Coins::XMR);
    return it == m.m_xmr_wallets.end() || !it->second ? -1 : it->second->startHeight();
}

static std::vector<bsx::XmrWalletOutput>
xmrWalletOutputs(bsx::BSXModule &m) NO_THREAD_SAFETY_ANALYSIS;

static std::vector<bsx::XmrWalletOutput> xmrWalletOutputs(bsx::BSXModule &m)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    munit_assert_int(0, ==, m.openDB());
    std::vector<bsx::XmrWalletOutput> outputs;
    munit_assert_int(0, ==, m.loadXmrWalletOutputs(outputs, bsx::Coins::XMR));
    munit_assert_int(0, ==, m.closeDB());
    return outputs;
}

static void setTxWeightTarget(bsx::BSXModule &m, uint64_t target) NO_THREAD_SAFETY_ANALYSIS;

static void setTxWeightTarget(bsx::BSXModule &m, uint64_t target)
{
    BSX_SCOPED_LOCK lock(m.m_mtx_db);
    m.m_xmr_wallets.at(bsx::Coins::XMR)->m_tx_weight_target = target;
}

MunitResult test_xmr_module_wallet_keys(const MunitParameter params[], void *data)
{
    nlohmann::json jr;
    {
        // A host's key, given before initialise, is never stored: no password can export it
        bsx::BSXModule host;
        bsx::ExtKey main_key(host);
        unsigned char seed[32], serialised[bsx::ExtKey::SERIALISED_SIZE];
        munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
        munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
        munit_assert_int(0, ==, main_key.encodeV(serialised));
        munit_assert_int(0, ==, host.setMainExtkey(serialised));
        munit_assert_int(
            0, ==,
            initialiseWith(host, "/tmp/mbsx_unittests_xmr_wallet_keys_given",
                           R"({"chain":"regtest","client":"test","coins":{"xmr":{"enabled":true,)"
                           R"("monerod":[{"url":"http://127.0.0.1:1"}]}}})"));
        munit_assert_int(2, ==, host.getWalletKeys(jr, bsx::Coins::XMR, "a password"));
        munit_assert_true(jr["error"] == "The main key is not stored");
    }
    {
        // The path is for good: every restore derives it again
        bsx::BSXModule host;
        initialiseXmrModule(host, "/tmp/mbsx_unittests_xmr_wallet_keys_host",
                            {"http://127.0.0.1:1"});
        bsx::ExtKey main_key(host), child(host);
        unsigned char seed[32], serialised[bsx::ExtKey::SERIALISED_SIZE];
        munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
        munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
        munit_assert_int(0, ==, main_key.encodeV(serialised));
        munit_assert_int(0, ==, host.setMainExtkey(serialised));
        auto ci = host.ci(bsx::Coins::XMR);
        // 128 on mainnet; regtest keeps each coin's account apart
        munit_assert_uint32(ci->mainnetSlip44(), ==, 128);
        munit_assert_int(
            0, ==, main_key.derivePath(child, strprintf("44h/%uh/0h/9999997h/0h", ci->slip44())));
        bsx::secure_bytes spend, view, spend_0, view_0, spend_1, view_1, deposit_spend,
            deposit_view;
        std::vector<unsigned char> script, script_0, script_1, deposit_script;
        munit_assert_int(0, ==, ci->viewKeyWallet(spend, view, script, std::span(child.key(), 32)));
        munit_assert_int(0, ==,
                         host.viewKeyWalletKeys(spend_0, view_0, script_0, bsx::Coins::XMR, 0));
        munit_assert_true(spend_0 == spend && view_0 == view && script_0 == script);
        munit_assert_int(0, ==,
                         host.viewKeyWalletKeys(spend_1, view_1, script_1, bsx::Coins::XMR, 1));
        munit_assert_true(spend_1 != spend_0 && view_1 != view_0);
        munit_assert_int(0, ==,
                         host.viewKeyDepositWallet(deposit_spend, deposit_view, deposit_script,
                                                   bsx::Coins::XMR, 0));
        munit_assert_true(deposit_spend != spend_0 && deposit_view != view_0);
        // The key in use is not the one stored, so its password vouches for nothing
        munit_assert_int(2, ==,
                         host.getWalletKeys(jr, bsx::Coins::XMR, bsx::BSXModule::SEED_PASSWORD));
    }

    bsx::BSXModule m;
    const bsx::SecureString password = "a password";
    munit_assert_int(0, ==, m.setMainKeyPassword(std::string(password.begin(), password.end())));
    // A restore keeps the stored key in use; the helper's other path swaps in a host's
    initialiseXmrModule(m, "/tmp/mbsx_unittests_xmr_wallet_keys", {"http://127.0.0.1:1"},
                        {{"wallet", {{"type", "account"}}}}, "2026-11-01");
    auto ci = m.ci(bsx::Coins::XMR);
    bsx::secure_bytes spend_0, view_0;
    std::vector<unsigned char> script_0;
    munit_assert_int(0, ==, m.viewKeyWalletKeys(spend_0, view_0, script_0, bsx::Coins::XMR, 0));
    munit_assert_int(3, ==, m.getWalletKeys(jr, bsx::Coins::XMR, "wrong"));
    munit_assert_int(0, ==, m.getWalletKeys(jr, bsx::Coins::XMR, password));
    std::vector<unsigned char> dest;
    munit_assert_int(0, ==, ci->getScriptForAddress(dest, jr["address"].get<std::string>()));
    munit_assert_true(dest == script_0);
    // Monero's own key code takes each exported key to the address's public key
    for (const auto &[name, offset] : {std::pair{"spend_key", 1}, std::pair{"view_key", 33}}) {
        std::vector<unsigned char> key;
        munit_assert_int(0, ==, bsx::decode_hex(key, jr[name].get<std::string>()));
        munit_assert_size(key.size(), ==, 32);
        crypto::secret_key secret;
        memcpy(secret.data, key.data(), 32);
        crypto::public_key pub;
        munit_assert_true(crypto::secret_key_to_public_key(secret, pub));
        munit_assert_int(0, ==, memcmp(pub.data, dest.data() + offset, 32));
    }

    // With the wallet, the height it scans from comes with the keys
    munit_assert_false(jr.contains("restore_height"));
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.openDB());
        munit_assert_int(0, ==,
                         m.setKVInt(strprintf("xmr_wallet:%d:start", bsx::Coins::XMR), 12345));
        munit_assert_int(0, ==, m.closeDB());
    }
    munit_assert_int(0, ==, checkXmrWallets(m, 1000));
    munit_assert_int64(xmrStartHeight(m), ==, 12345);
    munit_assert_int(0, ==, m.getWalletKeys(jr, bsx::Coins::XMR, password));
    munit_assert_int64(jr["restore_height"].get<int64_t>(), ==, 12345);
    return MUNIT_OK;
}

MunitResult test_xmr_module_wallet(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), other = testWallet(ci);
    constexpr uint64_t base = 20000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_wallet";
    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()},
                        {{"wallet", {{"type", "account"}, {"gap_limit", 3}}}});
    unsigned char seed[32], extkey[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
    bsx::ExtKey main_key(m);
    munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.encodeV(extkey));
    munit_assert_int(0, ==, m.setMainExtkey(extkey));
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](bsx::BSXModule &module, const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(module, now);
            munit_assert_int(0, ==, checkXmrWallets(module, now));
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    const auto balanceOf = [&](bsx::BSXModule &module, const char *field) {
        nlohmann::json j;
        munit_assert_int(0, ==, module.getBalances(j));
        int64_t amount{-1};
        if (j.contains("XMR")) {
            munit_assert_int(0, ==,
                             ci.amountFromString(amount, j["XMR"][field].get<std::string>()));
        }
        return amount;
    };
    const auto synced = [&](bsx::BSXModule &module) {
        nlohmann::json j;
        munit_assert_int(0, ==, module.getBalances(j));
        return j.contains("XMR") && j["XMR"]["synced"] == true;
    };

    // A new wallet starts at the tip
    munit_assert_true(pump(m, [&] { return synced(m); }));
    munit_assert_int64(xmrStartHeight(m), ==, (int64_t)base + 11);
    nlohmann::json jr;
    munit_assert_int(0, ==, m.getReceiveAddress(jr, bsx::Coins::XMR, false));
    const std::string receive = jr["address"];
    munit_assert_int(0, ==, m.getReceiveAddress(jr, bsx::Coins::XMR, false));
    munit_assert_true(jr["address"] == receive);
    std::vector<unsigned char> dest;
    munit_assert_int(0, ==, ci.getScriptForAddress(dest, receive));
    munit_assert_int(dest[0], ==, bsx::xmr::DestKinds::SUBADDRESS);

    constexpr int64_t paid_amount = 5000000000000, change_amount = 3000000000000;
    const bsx::xmr::Tx pay = sendTx({toDest(dest, paid_amount)}, false);
    const uint64_t paid_height = fake->addBlock({pay});
    munit_assert_true(pump(m, [&] { return balanceOf(m, "unconfirmed_incoming") == paid_amount; }));
    munit_assert_int64(balanceOf(m, "confirmed"), ==, 0);
    // Paid, it gives way to the next subaddress
    munit_assert_int(0, ==, m.getReceiveAddress(jr, bsx::Coins::XMR, false));
    munit_assert_true(jr["address"] != receive);
    // Unlocked as wallet2's: 10 blocks deep, its own block counted
    uint64_t tip = paid_height;
    while (tip < paid_height + 8) {
        tip = fake->addBlock();
    }
    munit_assert_true(pump(m, [&] { return scannedHeight(m) == (int64_t)tip; }));
    munit_assert_int64(balanceOf(m, "confirmed"), ==, 0);
    munit_assert_int64(balanceOf(m, "unconfirmed_incoming"), ==, paid_amount);
    fake->addBlock();
    munit_assert_true(pump(m, [&] {
        return balanceOf(m, "confirmed") == paid_amount &&
               balanceOf(m, "unconfirmed_incoming") == 0;
    }));
    const auto paid_outputs = xmrWalletOutputs(m);
    munit_assert_size(paid_outputs.size(), ==, 1);
    munit_assert_int64(paid_outputs[0].m_block_time, ==,
                       (int64_t)testBlock(miner, paid_height, {}).timestamp);

    // A spend of it with change to the primary address
    bsx::secure_bytes spend_key, view_key, b1;
    std::vector<unsigned char> script, B, D1, primary;
    munit_assert_int(0, ==, m.viewKeyWalletKeys(spend_key, view_key, script, bsx::Coins::XMR, 0));
    munit_assert_int(0, ==, ci.subaddressSpendKey(b1, view_key, spend_key, 0, 1));
    munit_assert_int(0, ==, ci.getPubkey(B, spend_key));
    munit_assert_int(0, ==, ci.getPubkey(D1, b1));
    munit_assert_int(0, ==, ci.subaddressDest(primary, view_key, B, 0, 0));
    TestWallet w;
    w.a = view_key;
    w.b = spend_key;
    w.spend_pubkeys = {B, D1};
    bsx::xmr::Tx spend =
        sendTx({toDest(other.std_dest, 1000000000000), toDest(primary, change_amount)}, false);
    spend.inputs[0].key_image = keyImageOf(b1, ownedOutput(ci, w, pay));
    uint64_t spent_height = fake->addBlock({spend});
    munit_assert_true(pump(m, [&] {
        return balanceOf(m, "confirmed") == 0 &&
               balanceOf(m, "unconfirmed_change") == change_amount;
    }));

    // A reorg below the spend gives the output back and takes the change
    fake->truncate(spent_height);
    fake->addBlock();
    fake->addBlock();
    munit_assert_true(pump(m, [&] {
        return balanceOf(m, "confirmed") == paid_amount &&
               balanceOf(m, "unconfirmed_change") == 0 && balanceOf(m, "unconfirmed_incoming") == 0;
    }));
    spent_height = fake->addBlock({spend});
    munit_assert_true(pump(m, [&] {
        return balanceOf(m, "confirmed") == 0 &&
               balanceOf(m, "unconfirmed_change") == change_amount;
    }));
    munit_assert_int(0, ==, m.getWalletHistory(jr, bsx::Coins::XMR));
    nlohmann::json transactions = jr["transactions"];
    munit_assert_size(transactions.size(), ==, 2);
    munit_assert_true(transactions[0]["amount"] == ci.formatAmount(change_amount - paid_amount));
    munit_assert_int64(transactions[0]["height"].get<int64_t>(), ==, (int64_t)spent_height);
    munit_assert_true(transactions[1]["amount"] == ci.formatAmount(paid_amount));
    munit_assert_int64(transactions[1]["height"].get<int64_t>(), ==, (int64_t)paid_height);
    tip = spent_height;
    while (tip < spent_height + 12) {
        tip = fake->addBlock();
    }
    munit_assert_true(pump(m, [&] {
        return synced(m) && balanceOf(m, "confirmed") == change_amount &&
               scannedHeight(m) == (int64_t)tip;
    }));
    // Just before stopping, above where a restart resumes: a payment, and a spend of the change
    // from below it
    constexpr int64_t recent_amount = 400000000000;
    fake->addBlock({sendTx({toDest(primary, recent_amount)}, false)});
    bsx::xmr::Tx spend_change = sendTx({toDest(other.std_dest, 1000)}, false);
    spend_change.inputs[0].key_image = keyImageOf(spend_key, ownedOutput(ci, w, spend));
    tip = fake->addBlock({spend_change});
    munit_assert_true(pump(m, [&] {
        nlohmann::json h;
        return scannedHeight(m) == (int64_t)tip && 0 == m.getWalletHistory(h, bsx::Coins::XMR) &&
               h["transactions"].size() == 4;
    }));
    munit_assert_int(0, ==, m.getWalletHistory(jr, bsx::Coins::XMR));
    transactions = jr["transactions"];
    munit_assert_int64(balanceOf(m, "confirmed"), ==, 0);
    munit_assert_int64(balanceOf(m, "unconfirmed_incoming"), ==, recent_amount);
    m.finalise();

    // Started again, it resumes just below where it got to, the spend below that kept from the
    // table, and nothing it stored lost while the scan catches up
    fake->m_get_block_requests = 0;
    bsx::BSXModule restarted;
    restarted.setDataDir(dir);
    restarted.setDataChainType(bsx::ChainParams::REGTEST);
    restarted.m_bridge_enabled = false;
    munit_assert_int(0, ==, restarted.setMainExtkey(extkey));
    munit_assert_int(0, ==, restarted.initialise(/* start_thread */ false));
    tuneChain(restarted);
    munit_assert_true(pump(restarted, [&] { return true; }));
    munit_assert_int(0, ==, restarted.getWalletHistory(jr, bsx::Coins::XMR));
    munit_assert_true(jr["transactions"] == transactions);
    munit_assert_true(pump(restarted, [&] {
        return synced(restarted) && balanceOf(restarted, "confirmed") == 0 &&
               balanceOf(restarted, "unconfirmed_incoming") == recent_amount;
    }));
    munit_assert_int64(xmrStartHeight(restarted), ==, (int64_t)base + 11);
    munit_assert_uint64(fake->m_get_block_requests, <=,
                        (uint64_t)bsx::xmr::AccountWallet::RESCAN_DEPTH + 1);
    munit_assert_int(0, ==, restarted.getWalletHistory(jr, bsx::Coins::XMR));
    munit_assert_true(jr["transactions"] == transactions);
    munit_assert_int64(balanceOf(restarted, "unconfirmed_change"), ==, 0);
    // What was given out before stays given out: receiving moves on past the paid subaddress
    munit_assert_int(0, ==, restarted.getReceiveAddress(jr, bsx::Coins::XMR, false));
    munit_assert_true(jr["address"] != receive);

    // Two subaddresses were given out, so the watch reaches 2 + the gap of 3. Paid at 5, it moves
    // on to 5 + 3 and finds 8 in the same block, then to 8 + 3, and no further
    std::vector<unsigned char> in_gap, grown_gap, past_gap;
    munit_assert_int(0, ==, ci.subaddressDest(in_gap, view_key, B, 0, 5));
    munit_assert_int(0, ==, ci.subaddressDest(grown_gap, view_key, B, 0, 8));
    munit_assert_int(0, ==, ci.subaddressDest(past_gap, view_key, B, 0, 12));
    constexpr int64_t gap_amount = 700000000000;
    fake->addBlock({sendTx({toDest(in_gap, gap_amount)}, false),
                    sendTx({toDest(grown_gap, gap_amount)}, false),
                    sendTx({toDest(past_gap, gap_amount)}, false)});
    munit_assert_true(pump(restarted, [&] {
        return synced(restarted) &&
               balanceOf(restarted, "unconfirmed_incoming") == recent_amount + 2 * gap_amount;
    }));
    for (int i = 0; i < 50; ++i) {
        munit_assert_true(pump(restarted, [&] { return true; }));
    }
    munit_assert_int64(balanceOf(restarted, "unconfirmed_incoming"), ==,
                       recent_amount + 2 * gap_amount);
    restarted.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_xmr_module_wallet_block_times(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci);
    constexpr uint64_t base = 20000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon daemon(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_wallet_block_times";
    unsigned char seed[32], extkey[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
    int64_t now = 1000;
    const auto pump = [&](bsx::BSXModule &module, const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(module, now);
            munit_assert_int(0, ==, checkXmrWallets(module, now));
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };

    bsx::BSXModule m;
    initialiseXmrModule(m, dir, {daemon.m_server.url()}, {{"wallet", {{"type", "account"}}}});
    bsx::ExtKey main_key(m);
    munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.encodeV(extkey));
    munit_assert_int(0, ==, m.setMainExtkey(extkey));
    tuneChain(m);
    munit_assert_true(pump(m, [&] { return xmrStartHeight(m) >= 0; }));
    nlohmann::json jr;
    munit_assert_int(0, ==, m.getReceiveAddress(jr, bsx::Coins::XMR, false));
    std::vector<unsigned char> dest;
    munit_assert_int(0, ==, ci.getScriptForAddress(dest, jr["address"].get<std::string>()));
    const uint64_t paid_height = fake->addBlock({sendTx({toDest(dest, 5000000000000)}, false)});
    uint64_t tip = paid_height;
    while (tip < paid_height + 2 * bsx::xmr::AccountWallet::RESCAN_DEPTH) {
        tip = fake->addBlock();
    }
    munit_assert_true(pump(
        m, [&] { return scannedHeight(m) == (int64_t)tip && xmrWalletOutputs(m).size() == 1; }));
    // As stored before block times were kept
    {
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.openDB());
        std::vector<bsx::XmrWalletOutput> outputs;
        munit_assert_int(0, ==, m.loadXmrWalletOutputs(outputs, bsx::Coins::XMR));
        outputs[0].m_block_time = 0;
        munit_assert_int(0, ==, m.saveXmrWalletOutput(outputs[0]));
        munit_assert_int(0, ==, m.closeDB());
    }
    m.finalise();

    const size_t batches_before = fake->servedBatches().size();
    bsx::BSXModule restarted;
    restarted.setDataDir(dir);
    restarted.setDataChainType(bsx::ChainParams::REGTEST);
    restarted.m_bridge_enabled = false;
    munit_assert_int(0, ==, restarted.setMainExtkey(extkey));
    munit_assert_int(0, ==, restarted.initialise(/* start_thread */ false));
    tuneChain(restarted);
    // Another height's block gives no time, and its daemon isn't asked again before the retry
    const auto retry = [&](int64_t seconds) {
        restarted.withViewKeyChain(bsx::Coins::XMR, [&](bsx::ViewKeyChain &c) {
            dynamic_cast<bsx::xmr::Chain &>(c).m_info_retry_seconds = seconds;
            return 0;
        });
    };
    retry(1000);
    fake->m_serve_next_block = true;
    int steps = 0;
    munit_assert_true(pump(restarted, [&] { return ++steps == 50; }));
    fake->m_serve_next_block = false;
    steps = 0;
    munit_assert_true(pump(restarted, [&] { return ++steps == 50; }));
    munit_assert_int64(xmrWalletOutputs(restarted)[0].m_block_time, ==, 0);
    retry(1);
    now += 1000;
    const int64_t paid_time = (int64_t)testBlock(miner, paid_height, {}).timestamp;
    munit_assert_true(pump(restarted, [&] {
        const auto outputs = xmrWalletOutputs(restarted);
        return scannedHeight(restarted) == (int64_t)tip && outputs.size() == 1 &&
               outputs[0].m_block_time == paid_time;
    }));
    // From its block alone: the scan resumed above the output, where it had got to
    const auto batches = fake->servedBatches();
    munit_assert_size(batches.size(), >, batches_before);
    for (size_t i = batches_before; i < batches.size(); ++i) {
        munit_assert_uint64(batches[i].m_start, >, paid_height);
    }
    restarted.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

class XmrSendModule : public bsx::BSXModule {
  public:
    void notifyMessage(const char *type, const std::string &message) override
    {
        if (std::string(type) == "wallet_send") {
            m_wallet_sends.push_back(nlohmann::json::parse(message));
        }
    }
    std::vector<nlohmann::json> m_wallet_sends;
};

MunitResult test_xmr_module_wallet_send(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), other = testWallet(ci);
    constexpr uint64_t base = 20000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake), third(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_wallet_send";
    XmrSendModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url(), third.m_server.url()},
                        {{"wallet", {{"type", "account"}, {"gap_limit", 3}}}});
    unsigned char seed[32], extkey[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
    bsx::ExtKey main_key(m);
    munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.encodeV(extkey));
    munit_assert_int(0, ==, m.setMainExtkey(extkey));
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](bsx::BSXModule &module, const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(module, now);
            munit_assert_int(0, ==, checkXmrWallets(module, now));
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    const auto amountOf = [&](const nlohmann::json &value) {
        int64_t amount{-1};
        munit_assert_int(0, ==, ci.amountFromString(amount, value.get<std::string>()));
        return amount;
    };
    const auto balanceOf = [&](bsx::BSXModule &module, const char *field) {
        nlohmann::json j;
        munit_assert_int(0, ==, module.getBalances(j));
        return j.contains("XMR") ? amountOf(j["XMR"][field]) : -1;
    };
    const auto historyOf = [&](bsx::BSXModule &module) {
        nlohmann::json j;
        munit_assert_int(0, ==, module.getWalletHistory(j, bsx::Coins::XMR));
        return j["transactions"];
    };
    std::string other_address;
    munit_assert_int(0, ==, ci.getAddressForScript(other_address, other.std_dest));
    const auto send = [&](bsx::BSXModule &module, int64_t amount, bool subtract_fee, bool spend_all,
                          uint32_t priority, bool dry_run) {
        bsx::WalletSendOptions options;
        options.m_coin = bsx::Coins::XMR;
        options.m_address = other_address;
        options.m_amount = amount;
        options.m_subtract_fee = subtract_fee;
        options.m_spend_all = spend_all;
        options.m_priority = priority;
        options.m_dry_run = dry_run;
        nlohmann::json jr;
        module.sendFromWallet(jr, options);
        return jr;
    };
    const auto outcome = [&](XmrSendModule &module) {
        const size_t seen = module.m_wallet_sends.size();
        munit_assert_true(pump(module, [&] { return module.m_wallet_sends.size() > seen; }));
        munit_assert_size(module.m_wallet_sends.size(), ==, seen + 1);
        return module.m_wallet_sends.back();
    };
    const auto confirm = [&](bsx::BSXModule &module, int64_t confirmed) {
        for (int i = 0; i < 10; ++i) {
            fake->addBlock();
        }
        munit_assert_true(pump(module, [&] {
            return balanceOf(module, "confirmed") == confirmed &&
                   balanceOf(module, "unconfirmed_change") == 0 &&
                   balanceOf(module, "unconfirmed_incoming") == 0;
        }));
    };

    munit_assert_true(pump(m, [&] {
        nlohmann::json j;
        return 0 == m.getBalances(j) && j.contains("XMR") && j["XMR"]["synced"] == true;
    }));
    nlohmann::json jr;
    munit_assert_int(0, ==, m.getReceiveAddress(jr, bsx::Coins::XMR, false));
    std::vector<unsigned char> receive;
    munit_assert_int(0, ==, ci.getScriptForAddress(receive, jr["address"]));
    bsx::secure_bytes spend_key, view_key, b1;
    std::vector<unsigned char> script, B, D1, primary;
    munit_assert_int(0, ==, m.viewKeyWalletKeys(spend_key, view_key, script, bsx::Coins::XMR, 0));
    munit_assert_int(0, ==, ci.subaddressSpendKey(b1, view_key, spend_key, 0, 1));
    munit_assert_int(0, ==, ci.getPubkey(B, spend_key));
    munit_assert_int(0, ==, ci.getPubkey(D1, b1));
    munit_assert_int(0, ==, ci.subaddressDest(primary, view_key, B, 0, 0));
    TestWallet w;
    w.a = view_key;
    w.b = spend_key;
    w.spend_pubkeys = {B, D1};
    constexpr int64_t A = 5000000000000, P = 2000000000000, coin = 1000000000000;
    const bsx::xmr::Tx pay_a = sendTx({toDest(receive, A)}, false);
    fake->addBlock({pay_a, sendTx({toDest(primary, P)}, false)});
    confirm(m, A + P);

    // Dry runs: the largest output first, the fee by priority, the fee off the amount, or all
    jr = send(m, coin, false, false, 1, true);
    const int64_t fee_low = amountOf(jr["fee"]);
    munit_assert_int64(fee_low, >, 0);
    munit_assert_int64(amountOf(jr["change"]), ==, A - coin - fee_low);
    jr = send(m, coin, false, false, 4, true);
    munit_assert_int64(amountOf(jr["fee"]), >, fee_low);
    jr = send(m, coin, true, false, 1, true);
    munit_assert_int64(amountOf(jr["amount"]), ==, coin - fee_low);
    munit_assert_int64(amountOf(jr["change"]), ==, A - coin);
    jr = send(m, 0, false, true, 1, true);
    munit_assert_int64(amountOf(jr["amount"]) + amountOf(jr["fee"]), ==, A + P);
    munit_assert_int64(amountOf(jr["change"]), ==, 0);
    jr = send(m, 100 * coin, false, false, 1, true);
    munit_assert_true(jr.value("error", "").find("Insufficient funds") == 0);

    fake->m_hold_sends = true;
    jr = send(m, coin, false, false, 1, false);
    munit_assert_true(jr["pending"] == true);
    // Counted as sent to its address while it builds, before anything is stored. No module
    // thread runs, so nothing contends for the private m_mtx_swap_state
    const auto sentTo = [&](const std::string &address) NO_THREAD_SAFETY_ANALYSIS {
        bool sent{false};
        BSX_SCOPED_LOCK lock(m.m_mtx_db);
        munit_assert_int(0, ==, m.openDB());
        munit_assert_int(0, ==, m.walletSentTo(sent, bsx::Coins::XMR, address));
        m.closeDB();
        return sent;
    };
    munit_assert_true(sentTo(other_address));
    munit_assert_false(sentTo(other_address + "x"));
    // Held while it builds, its input isn't offered again
    jr = send(m, 0, false, true, 1, true);
    munit_assert_int64(amountOf(jr["amount"]) + amountOf(jr["fee"]), ==, P);
    // Daemons slow to take it don't fail it
    int ticks = 0;
    munit_assert_true(pump(m, [&] { return ++ticks == 60; }));
    munit_assert_size(m.m_wallet_sends.size(), ==, 0);
    fake->m_hold_sends = false;
    nlohmann::json event = outcome(m);
    munit_assert_false(event.contains("error"));
    munit_assert_true(event["amount"] == ci.formatAmount(coin));
    const int64_t fee1 = amountOf(event["fee"]);
    const int64_t change1 = A - coin - fee1;
    std::vector<std::string> pool_txids;
    std::vector<bsx::xmr::Tx> pool = fake->poolTxs(&pool_txids);
    munit_assert_size(pool.size(), ==, 1);
    munit_assert_true(event["txid"] == pool_txids[0]);
    munit_assert_int64((int64_t)ownedOutput(ci, other, pool[0]).m_output.amount, ==, coin);
    const bsx::xmr::ScannedOutput change_out = ownedOutput(ci, w, pool[0]);
    munit_assert_int64((int64_t)change_out.m_output.amount, ==, change1);
    munit_assert_int(change_out.m_output.spend_pubkey_index, ==, 0);
    munit_assert_size(pool[0].inputs.size(), ==, 1);
    munit_assert_true(pool[0].inputs[0].key_image == keyImageOf(b1, ownedOutput(ci, w, pay_a)));
    munit_assert_int64(balanceOf(m, "confirmed"), ==, P);
    munit_assert_int64(balanceOf(m, "unconfirmed_change"), ==, change1);
    nlohmann::json history = historyOf(m);
    munit_assert_int64(history[0]["height"].get<int64_t>(), ==, 0);
    munit_assert_true(history[0]["amount"] == ci.formatAmount(-(coin + fee1)));
    munit_assert_true(history[0]["address"] == other_address);
    munit_assert_true(history[0]["fee"] == ci.formatAmount(fee1));
    const uint64_t mined = fake->mineSent();
    munit_assert_true(pump(m, [&] {
        const nlohmann::json h = historyOf(m);
        return h[0]["height"].get<int64_t>() == (int64_t)mined &&
               h[0]["amount"] == ci.formatAmount(-(coin + fee1)) &&
               balanceOf(m, "unconfirmed_change") == change1;
    }));
    confirm(m, P + change1);

    // The fee off the amount
    jr = send(m, P, true, false, 1, false);
    munit_assert_true(jr["pending"] == true);
    event = outcome(m);
    const int64_t fee2 = amountOf(event["fee"]);
    munit_assert_true(event["amount"] == ci.formatAmount(P - fee2));
    pool = fake->poolTxs();
    munit_assert_size(pool.size(), ==, 1);
    munit_assert_int64((int64_t)ownedOutput(ci, other, pool[0]).m_output.amount, ==, P - fee2);
    munit_assert_int64((int64_t)ownedOutput(ci, w, pool[0]).m_output.amount, ==, change1 - P);
    fake->mineSent();
    const int64_t change2 = change1 - P;
    confirm(m, P + change2);

    // Refused by every daemon, it fails and gives its input back
    fake->m_refuse_sends = true;
    jr = send(m, coin / 2, false, false, 1, false);
    munit_assert_true(jr["pending"] == true);
    event = outcome(m);
    munit_assert_true(event.value("error", "").find("No daemon took the send") == 0);
    fake->m_refuse_sends = false;
    munit_assert_int64(balanceOf(m, "confirmed"), ==, P + change2);
    jr = send(m, 0, false, true, 1, true);
    munit_assert_int64(amountOf(jr["amount"]) + amountOf(jr["fee"]), ==, P + change2);

    // Taken, then gone from every pool, its input comes back
    jr = send(m, coin / 2, false, false, 1, false);
    event = outcome(m);
    munit_assert_false(event.contains("error"));
    munit_assert_int64(balanceOf(m, "confirmed"), ==, change2);
    fake->dropPool();
    event = outcome(m);
    munit_assert_true(event.value("error", "").find("left the daemons' pools") !=
                      std::string::npos);
    munit_assert_int64(balanceOf(m, "confirmed"), ==, P + change2);
    munit_assert_int64(balanceOf(m, "unconfirmed_change"), ==, 0);

    // Gone from two pools while the third daemon keeps saying it holds it: it goes once a
    // confirmation depth of blocks agrees, not before
    jr = send(m, coin / 2, false, false, 1, false);
    event = outcome(m);
    munit_assert_false(event.contains("error"));
    std::vector<std::string> pooled;
    fake->poolTxs(&pooled);
    third.claimPooled(pooled);
    fake->dropPool();
    const size_t sends_seen = m.m_wallet_sends.size();
    const auto still = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < still) {
        munit_assert_true(pump(m, [&] { return true; }));
    }
    munit_assert_size(m.m_wallet_sends.size(), ==, sends_seen);
    for (int i = 0; i < 10; ++i) {
        fake->addBlock();
    }
    event = outcome(m);
    munit_assert_true(event.value("error", "").find("left the daemons' pools") !=
                      std::string::npos);
    munit_assert_int64(balanceOf(m, "confirmed"), ==, P + change2);
    third.claimPooled({});

    // Started again with a send in the pools, it goes on following the send
    jr = send(m, coin / 2, false, false, 1, false);
    event = outcome(m);
    const int64_t fee4 = amountOf(event["fee"]);
    const int64_t change4 = P - coin / 2 - fee4;
    m.finalise();
    XmrSendModule restarted;
    restarted.setDataDir(dir);
    restarted.setDataChainType(bsx::ChainParams::REGTEST);
    restarted.m_bridge_enabled = false;
    munit_assert_int(0, ==, restarted.setMainExtkey(extkey));
    munit_assert_int(0, ==, restarted.initialise(/* start_thread */ false));
    tuneChain(restarted);
    munit_assert_true(pump(restarted, [&] {
        return balanceOf(restarted, "confirmed") == change2 &&
               balanceOf(restarted, "unconfirmed_change") == change4;
    }));
    history = historyOf(restarted);
    munit_assert_int64(history[0]["height"].get<int64_t>(), ==, 0);
    munit_assert_true(history[0]["amount"] == ci.formatAmount(-(coin / 2 + fee4)));
    fake->dropPool();
    event = outcome(restarted);
    munit_assert_true(event.value("error", "").find("left the daemons' pools") !=
                      std::string::npos);
    munit_assert_int64(balanceOf(restarted, "confirmed"), ==, P + change2);
    munit_assert_int64(balanceOf(restarted, "unconfirmed_change"), ==, 0);

    // Send All
    jr = send(restarted, 0, false, true, 1, false);
    event = outcome(restarted);
    const int64_t fee5 = amountOf(event["fee"]);
    munit_assert_true(event["amount"] == ci.formatAmount(P + change2 - fee5));
    pool = fake->poolTxs();
    munit_assert_size(pool.size(), ==, 1);
    munit_assert_size(pool[0].inputs.size(), ==, 2);
    munit_assert_int64((int64_t)ownedOutput(ci, other, pool[0]).m_output.amount, ==,
                       P + change2 - fee5);
    fake->mineSent();
    confirm(restarted, 0);
    restarted.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

MunitResult test_xmr_module_wallet_send_parts(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet miner = testWallet(ci), other = testWallet(ci);
    constexpr uint64_t base = 20000;
    auto fake = std::make_shared<FakeChain>(ci, miner, base, 200000);
    for (int i = 0; i < 12; ++i) {
        fake->addBlock();
    }
    FakeDaemon first(fake), second(fake);
    const std::string dir = "/tmp/mbsx_unittests_xmr_wallet_send_parts";
    XmrSendModule m;
    initialiseXmrModule(m, dir, {first.m_server.url(), second.m_server.url()},
                        {{"wallet", {{"type", "account"}, {"gap_limit", 3}}}});
    unsigned char seed[32], extkey[bsx::ExtKey::SERIALISED_SIZE];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
    bsx::ExtKey main_key(m);
    munit_assert_int(0, ==, main_key.setSeed(seed, sizeof(seed)));
    munit_assert_int(0, ==, main_key.encodeV(extkey));
    munit_assert_int(0, ==, m.setMainExtkey(extkey));
    tuneChain(m);
    int64_t now = 1000;
    const auto pump = [&](const std::function<bool()> &done) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpChain(m, now);
            munit_assert_int(0, ==, checkXmrWallets(m, now));
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };
    const auto amountOf = [&](const nlohmann::json &value) {
        int64_t amount{-1};
        munit_assert_int(0, ==, ci.amountFromString(amount, value.get<std::string>()));
        return amount;
    };
    const auto balanceOf = [&](const char *field) {
        nlohmann::json j;
        munit_assert_int(0, ==, m.getBalances(j));
        return j.contains("XMR") ? amountOf(j["XMR"][field]) : -1;
    };
    std::string other_address;
    munit_assert_int(0, ==, ci.getAddressForScript(other_address, other.std_dest));
    const auto send = [&](int64_t amount, bool subtract_fee, bool spend_all, bool dry_run) {
        bsx::WalletSendOptions options;
        options.m_coin = bsx::Coins::XMR;
        options.m_address = other_address;
        options.m_amount = amount;
        options.m_subtract_fee = subtract_fee;
        options.m_spend_all = spend_all;
        options.m_priority = 1;
        options.m_dry_run = dry_run;
        nlohmann::json jr;
        m.sendFromWallet(jr, options);
        return jr;
    };
    const auto outcomes = [&](size_t n) {
        const size_t seen = m.m_wallet_sends.size();
        munit_assert_true(pump([&] { return m.m_wallet_sends.size() >= seen + n; }));
        munit_assert_size(m.m_wallet_sends.size(), ==, seen + n);
        return std::vector<nlohmann::json>(m.m_wallet_sends.begin() + seen, m.m_wallet_sends.end());
    };
    const auto confirm = [&](int64_t confirmed) {
        for (int i = 0; i < 10; ++i) {
            fake->addBlock();
        }
        munit_assert_true(pump([&] {
            return balanceOf("confirmed") == confirmed && balanceOf("unconfirmed_change") == 0 &&
                   balanceOf("unconfirmed_incoming") == 0;
        }));
    };
    const auto paidOther = [&](const bsx::xmr::Tx &tx) {
        return (int64_t)ownedOutput(ci, other, tx).m_output.amount;
    };
    const auto ownedBy = [&](const TestWallet &w, const bsx::xmr::Tx &tx) {
        std::vector<bsx::xmr::OwnedOutput> owned;
        munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, w.a, w.spend_pubkeys, 16));
        return owned;
    };

    munit_assert_true(pump([&] {
        nlohmann::json j;
        return 0 == m.getBalances(j) && j.contains("XMR") && j["XMR"]["synced"] == true;
    }));
    bsx::secure_bytes spend_key, view_key;
    std::vector<unsigned char> script, B, primary;
    munit_assert_int(0, ==, m.viewKeyWalletKeys(spend_key, view_key, script, bsx::Coins::XMR, 0));
    munit_assert_int(0, ==, ci.getPubkey(B, spend_key));
    munit_assert_int(0, ==, ci.subaddressDest(primary, view_key, B, 0, 0));
    TestWallet w;
    w.a = view_key;
    w.b = spend_key;
    w.spend_pubkeys = {B};
    constexpr int64_t coin = 1000000000000, piece = coin / 10, crumb = 1000000;
    const auto fund = [&](int n, int64_t extra) {
        std::vector<bsx::xmr::Tx> pays;
        for (int i = 0; i < n; ++i) {
            pays.push_back(sendTx({toDest(primary, piece)}, false));
        }
        if (extra > 0) {
            pays.push_back(sendTx({toDest(primary, extra)}, false));
        }
        fake->addBlock(pays);
    };
    fund(70, crumb);
    confirm(70 * piece + crumb);
    setTxWeightTarget(m, bsx::xmr::estimateTxWeight(20, 2, 0));

    // Refused, the first part fails, the next is cancelled unsent and every input comes back
    fake->m_refuse_next_sends = 2;
    nlohmann::json jr = send(3 * coin, false, false, false);
    munit_assert_true(jr["pending"] == true);
    munit_assert_int(jr["parts"].get<int>(), ==, 2);
    std::vector<nlohmann::json> events = outcomes(2);
    munit_assert_int(events[0]["part"].get<int>(), ==, 1);
    munit_assert_int(events[0]["parts"].get<int>(), ==, 2);
    munit_assert_true(events[0].value("error", "").find("No daemon took the send") == 0);
    munit_assert_int(events[1]["part"].get<int>(), ==, 2);
    munit_assert_true(events[1]["error"] == "Cancelled: part 1 failed");
    munit_assert_size(fake->poolTxs().size(), ==, 0);

    // Nothing is sent until every part is built
    fake->m_outs_in_full = 2;
    jr = send(3 * coin, false, false, false);
    events = outcomes(2);
    munit_assert_int(events[0]["part"].get<int>(), ==, 1);
    munit_assert_true(events[0]["error"] == "Cancelled: part 2 failed");
    munit_assert_int(events[1]["part"].get<int>(), ==, 2);
    munit_assert_true(events[1].value("error", "").find("The send didn't build") == 0);
    munit_assert_size(fake->poolTxs().size(), ==, 0);
    fake->m_outs_in_full = -1;
    fake->m_short_outs = false;
    munit_assert_int64(balanceOf("confirmed"), ==, 70 * piece + crumb);
    // Send All leaves out the output worth less than spending it
    jr = send(0, false, true, true);
    munit_assert_int(jr["parts"].get<int>(), ==, 4);
    munit_assert_int64(amountOf(jr["amount"]) + amountOf(jr["fee"]), ==, 70 * piece);

    // A plain send over two txs pays the address the amount, the change in the last
    jr = send(3 * coin, false, false, true);
    munit_assert_int(jr["parts"].get<int>(), ==, 2);
    munit_assert_int64(amountOf(jr["amount"]), ==, 3 * coin);
    jr = send(3 * coin, false, false, false);
    events = outcomes(2);
    std::vector<std::string> txids;
    std::vector<bsx::xmr::Tx> pool = fake->poolTxs(&txids);
    munit_assert_size(pool.size(), ==, 2);
    for (size_t i = 0; i < 2; ++i) {
        munit_assert_false(events[i].contains("error"));
        munit_assert_int(events[i]["part"].get<int>(), ==, (int)i + 1);
        munit_assert_true(events[i]["txid"] == txids[i]);
    }
    munit_assert_size(pool[0].inputs.size(), ==, 20);
    munit_assert_size(pool[1].inputs.size(), ==, 11);
    munit_assert_int64(paidOther(pool[0]) + paidOther(pool[1]), ==, 3 * coin);
    munit_assert_size(ownedBy(w, pool[0]).size(), ==, 0);
    const int64_t change =
        11 * piece - (3 * coin - amountOf(events[0]["amount"])) - amountOf(events[1]["fee"]);
    munit_assert_int64((int64_t)ownedOutput(ci, w, pool[1]).m_output.amount, ==, change);
    munit_assert_int64(balanceOf("confirmed"), ==, 39 * piece + crumb);
    munit_assert_int64(balanceOf("unconfirmed_change"), ==, change);
    fake->mineSent();
    confirm(39 * piece + crumb + change);

    // The fee off the amount, every part's
    const int64_t before = 39 * piece + crumb + change;
    jr = send(25 * piece, true, false, false);
    munit_assert_int(jr["parts"].get<int>(), ==, 2);
    events = outcomes(2);
    pool = fake->poolTxs();
    munit_assert_size(pool.size(), ==, 2);
    const int64_t fees = amountOf(events[0]["fee"]) + amountOf(events[1]["fee"]);
    munit_assert_int64(paidOther(pool[0]) + paidOther(pool[1]), ==, 25 * piece - fees);
    fake->mineSent();
    confirm(before - 25 * piece);

    // Send All in one tx past what a get_outs holds, at the weight target wallet2 uses
    setTxWeightTarget(m, bsx::xmr::txWeightTarget());
    fund(60, 0);
    const int64_t all = before - 25 * piece + 60 * piece - crumb;
    confirm(all + crumb);
    jr = send(0, false, true, false);
    munit_assert_int(jr["parts"].get<int>(), ==, 1);
    events = outcomes(1);
    pool = fake->poolTxs();
    munit_assert_size(pool.size(), ==, 1);
    munit_assert_size(pool[0].inputs.size(), >, bsx::xmr::DaemonClient::MAX_OUTS / 75);
    munit_assert_int64(paidOther(pool[0]), ==, all - amountOf(events[0]["fee"]));
    fake->mineSent();
    confirm(crumb);

    // Send All over several txs
    setTxWeightTarget(m, bsx::xmr::estimateTxWeight(20, 2, 0));
    fund(45, 0);
    confirm(45 * piece + crumb);
    jr = send(0, false, true, false);
    munit_assert_int(jr["parts"].get<int>(), ==, 3);
    events = outcomes(3);
    pool = fake->poolTxs();
    munit_assert_size(pool.size(), ==, 3);
    int64_t paid{0}, fee_all{0};
    for (size_t i = 0; i < 3; ++i) {
        paid += paidOther(pool[i]);
        fee_all += amountOf(events[i]["fee"]);
        munit_assert_int(events[i]["part"].get<int>(), ==, (int)i + 1);
    }
    munit_assert_int64(paid, ==, 45 * piece - fee_all);
    fake->mineSent();
    confirm(crumb);

    // What's worth spending hangs on the priority's fee
    constexpr int64_t mid = 100000000;
    fake->addBlock({sendTx({toDest(primary, mid)}, false)});
    confirm(crumb + mid);
    jr = send(0, false, true, true);
    munit_assert_int64(amountOf(jr["amount"]) + amountOf(jr["fee"]), ==, mid);
    bsx::WalletSendOptions highest;
    highest.m_coin = bsx::Coins::XMR;
    highest.m_address = other_address;
    highest.m_spend_all = true;
    highest.m_priority = 4;
    highest.m_dry_run = true;
    m.sendFromWallet(jr, highest);
    munit_assert_true(jr.value("error", "").find("Insufficient funds") == 0);
    m.finalise();
    std::filesystem::remove_all(dir);
    return MUNIT_OK;
}

static char *answered_values[] = {(char *)"yes", (char *)"no", NULL};
static MunitParameterEnum claim_waits_params[] = {{(char *)"answered", answered_values},
                                                  {NULL, NULL}};

static MunitTest tests[] = {
    {(char *)"xmr_module_wallet_send_parts", test_xmr_module_wallet_send_parts, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_wallet_send", test_xmr_module_wallet_send, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_wallet", test_xmr_module_wallet, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_wallet_block_times", test_xmr_module_wallet_block_times, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_wallet_keys", test_xmr_module_wallet_keys, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_config", test_xmr_module_config, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_daemon_trust_anchors", test_xmr_daemon_trust_anchors, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_handshake", test_xmr_module_handshake, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_chain_fee_tier", test_xmr_chain_fee_tier, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_module_swap_keys", test_xmr_module_swap_keys, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_module_view_key_setup", test_xmr_module_view_key_setup, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_accept", test_xmr_module_accept, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_lock_b", test_xmr_module_lock_b, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_lock_b_scan_resumes", test_xmr_module_lock_b_scan_resumes, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_mercy", test_xmr_module_mercy, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_kbsf_retried_after_a_stripped_spend",
     test_xmr_module_kbsf_retried_after_a_stripped_spend, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_lock_b_sweep_rebuilt", test_xmr_module_lock_b_sweep_rebuilt, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_kbsf_recovered", test_xmr_module_kbsf_recovered, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_chain_cache", test_xmr_module_chain_cache, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_deactivate_forgets_lock", test_xmr_module_deactivate_forgets_lock, NULL,
     NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_lock_b_missing", test_xmr_module_lock_b_missing, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_skips_onion_without_proxy", test_xmr_module_skips_onion_without_proxy,
     NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_daemon_login", test_xmr_module_daemon_login, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_deposit", test_xmr_module_deposit, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_module_deposit_scan", test_xmr_module_deposit_scan, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_chain_height_by_date", test_xmr_chain_height_by_date, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_restore_scan", test_xmr_module_restore_scan, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_restore_scan_resumes", test_xmr_module_restore_scan_resumes, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_restore_scan_stops", test_xmr_module_restore_scan_stops, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_restore_scan_floor", test_xmr_module_restore_scan_floor, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_restore_scan_catches_up", test_xmr_module_restore_scan_catches_up, NULL,
     NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_claim_spent_deposit", test_xmr_module_claim_spent_deposit, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_deposit_scan_resumes", test_xmr_module_deposit_scan_resumes, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_claim_waits", test_xmr_module_claim_waits, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, claim_waits_params},
    {(char *)"xmr_module_follower", test_xmr_module_follower, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_module_swept_lock_b", test_xmr_module_swept_lock_b, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_follower_recovered", test_xmr_module_follower_recovered, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_follower_nothing_locked", test_xmr_module_follower_nothing_locked, NULL,
     NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_follower_unmined_lock", test_xmr_module_follower_unmined_lock, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_follower_lock_b_from_daemons",
     test_xmr_module_follower_lock_b_from_daemons, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_module_reserve_proof", test_xmr_module_reserve_proof, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_xmr_module_tests() { return tests; }
