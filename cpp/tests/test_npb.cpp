/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "coins/chainparams.h"
#include "coins/types.h"
#include "crypto/util.h"
#include "messages_npb.h"
#include "util/int.h"
#include "util/str.h"
#include "version.h"
#include <set>
#include <vector>

MunitResult test_non_protobuf(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> vec_message;
    bsx::npb::Handshake msg, rec;
    msg.version = 44;
    msg.chain = bsx::ChainParams::REGTEST;
    msg.to_bytes(vec_message, true);

    rec.from_bytes(vec_message.data(), vec_message.size());
    munit_assert(msg.version == rec.version);
    munit_assert(msg.chain == rec.chain);

    return MUNIT_OK;
}

static const char *int64_request_hex = "08011003180120ffffffff072880808080083880808080802048005000";

MunitResult test_int64_fields(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> vec_message;
    munit_assert_int(0, ==, bsx::decode_hex(vec_message, int64_request_hex));

    bsx::npb::SwapRequest msg;
    munit_assert_int(0, ==, msg.from_bytes(vec_message.data(), vec_message.size()));
    munit_assert_int64(msg.amount_from, ==, 2147483647LL);   // int32 max
    munit_assert_int64(msg.min_amount_to, ==, 2147483648LL); // one above it
    munit_assert_int64(msg.expire_at, ==, 1099511627776LL);  // 2^40

    std::vector<unsigned char> vec_out;
    munit_assert_int(0, ==, msg.to_bytes(vec_out));
    munit_assert(vec_out == vec_message);

    bsx::npb::SwapRequest built;
    built.protocol_version = 1;
    built.coin_type_from = 3;
    built.coin_type_to = 1;
    built.amount_from = 2147483647LL;
    built.min_amount_to = 2147483648LL;
    built.expire_at = 1099511627776LL;
    std::vector<unsigned char> vec_built;
    munit_assert_int(0, ==, built.to_bytes(vec_built));
    munit_assert(vec_built == vec_message);

    return MUNIT_OK;
}

MunitResult test_ownership_proof_fields(const MunitParameter params[], void *data)
{
    bsx::npb::SwapRequest request;
    request.protocol_version = 1;
    request.coin_type_from = 3;
    request.coin_type_to = 2;
    request.amount_from = 100000000;
    request.min_amount_to = 5000000;
    request.utxos.assign(36, 0x21);
    request.expire_at = 1800003600;
    request.spend_all = 1;
    request.fee_rate_from = 12345;
    std::vector<unsigned char> server_pubkey(33, 0x11);
    server_pubkey[0] = 0x02;

    std::vector<unsigned char> request_bytes;
    munit_assert_int(0, ==, request.to_bytes(request_bytes));
    const std::string request_hex = bsx::hex_str(request_bytes.data(), request_bytes.size());
    munit_assert_string_equal(request_hex.c_str(),
                              "0801100318022080c2d72f28c096b102322421212121212121212121212121212121"
                              "21212121212121212121212121212121212121213890c0a7da06480150b960");

    unsigned char commitment[32];
    munit_assert_int(0, ==, request.ownershipCommitment(commitment, server_pubkey, {}));
    const std::string commitment_hex = bsx::hex_str(commitment, 32);
    munit_assert_string_equal(commitment_hex.c_str(),
                              "ca1d9a4a8d4de1adacba9acb602b6bd09e2cbd48ef4edd26439c3295829e94c7");

    bsx::npb::SwapRequest zero_ints;
    zero_ints.coin_type_from = 3;
    zero_ints.coin_type_to = 2;
    std::vector<unsigned char> zero_bytes;
    munit_assert_int(0, ==, zero_ints.to_bytes(zero_bytes));
    const std::string zero_hex = bsx::hex_str(zero_bytes.data(), zero_bytes.size());
    munit_assert_string_equal(zero_hex.c_str(), "08001003180220002800380048005000");

    request.ownership_proof = {0x02, 0x00, 0x00, 0x00};
    unsigned char with_proof[32];
    munit_assert_int(0, ==, request.ownershipCommitment(with_proof, server_pubkey, {}));
    munit_assert_memory_equal(32, commitment, with_proof);

    std::vector<unsigned char> bytes;
    munit_assert_int(0, ==, request.to_bytes(bytes));
    bsx::npb::SwapRequest received;
    munit_assert_int(0, ==, received.from_bytes(bytes.data(), bytes.size()));
    munit_assert(received.ownership_proof == request.ownership_proof);
    munit_assert(received.address_from.empty());

    request.address_from.assign(95, 0x34);
    unsigned char with_address[32];
    munit_assert_int(0, ==, request.ownershipCommitment(with_address, server_pubkey, {}));
    munit_assert_memory_not_equal(32, commitment, with_address);

    // From protocol 18 on it names the app that sends the request
    bsx::npb::SwapRequest named = request;
    named.ownership_proof.clear();
    named.protocol_version = bsx::npb::PROTOCOL_PROOF_NAMES_APP;
    const std::string tag = "mbsx app ownership proof";
    const std::vector<unsigned char> app_pkh(20, 0x61), other_pkh(20, 0x62);
    std::vector<unsigned char> covered(tag.begin(), tag.end());
    covered.insert(covered.end(), server_pubkey.begin(), server_pubkey.end());
    covered.insert(covered.end(), app_pkh.begin(), app_pkh.end());
    munit_assert_int(0, ==, named.to_bytes(covered, true));
    unsigned char expect[32], of_app[32], of_other[32];
    munit_assert_int(0, ==, bsx::sha256(expect, covered.data(), covered.size()));
    munit_assert_int(0, ==, named.ownershipCommitment(of_app, server_pubkey, app_pkh));
    munit_assert_memory_equal(32, expect, of_app);
    munit_assert_int(0, ==, named.ownershipCommitment(of_other, server_pubkey, other_pkh));
    munit_assert_memory_not_equal(32, of_app, of_other);
    munit_assert_int(1, ==, named.ownershipCommitment(of_other, server_pubkey, {}));
    named.protocol_version = bsx::npb::PROTOCOL_PROOF_NAMES_APP - 1;
    munit_assert_int(0, ==, named.ownershipCommitment(of_app, server_pubkey, app_pkh));
    munit_assert_int(0, ==, named.ownershipCommitment(of_other, server_pubkey, other_pkh));
    munit_assert_memory_equal(32, of_app, of_other);
    std::vector<unsigned char> address_bytes;
    munit_assert_int(0, ==, request.to_bytes(address_bytes));
    bsx::npb::SwapRequest with_address_received;
    munit_assert_int(0, ==,
                     with_address_received.from_bytes(address_bytes.data(), address_bytes.size()));
    munit_assert(with_address_received.address_from == request.address_from);
    munit_assert(with_address_received.ownership_proof == request.ownership_proof);

    return MUNIT_OK;
}

static const char *coin_prices_hex = "0a035553441080e5d0d3061a0e0280a1bdf92301c0b2ebd8ceaf02";

MunitResult test_coin_prices(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> vec_message;
    munit_assert_int(0, ==, bsx::decode_hex(vec_message, coin_prices_hex));

    bsx::npb::CoinPrices msg;
    munit_assert_int(0, ==, msg.from_bytes(vec_message.data(), vec_message.size()));

    munit_assert_string_equal(msg.currency.c_str(), "USD");
    munit_assert_int64(msg.updated_at, ==, 1786000000);

    std::map<int, int64_t> prices;
    munit_assert_int(0, ==, msg.unpack(prices));
    munit_assert_size(prices.size(), ==, 2);
    munit_assert_int64(prices[1], ==, 10432125000000);
    munit_assert_int64(prices[2], ==, 9650000000);

    const std::string price_1 = bsx::format_amount(prices[1], 8, 8);
    const std::string price_2 = bsx::format_amount(prices[2], 8, 8);
    munit_assert_string_equal(price_1.c_str(), "104321.25000000");
    munit_assert_string_equal(price_2.c_str(), "96.50000000");

    // A truncated pair is refused rather than yielding the coins before it
    bsx::npb::CoinPrices partial;
    partial.prices.assign(msg.prices.begin(), msg.prices.end() - 1);
    std::map<int, int64_t> partial_out;
    munit_assert_int(0, !=, partial.unpack(partial_out));

    bsx::npb::CoinPrices zeroed;
    zeroed.prices = {0x02, 0x00};
    munit_assert_int(0, !=, zeroed.unpack(partial_out));

    // The handshake carries the same bytes, so one parser serves both
    bsx::npb::Handshake hs;
    hs.version = 1;
    hs.coin_prices = vec_message;
    std::vector<unsigned char> vec_handshake;
    hs.to_bytes(vec_handshake, true);

    bsx::npb::Handshake rec;
    munit_assert_int(0, ==, rec.from_bytes(vec_handshake.data(), vec_handshake.size()));
    munit_assert(rec.coin_prices == vec_message);

    return MUNIT_OK;
}

// Shared with test_messages.py: the same bytes must hash the same on both sides
static const char *fee_rules_hex =
    "380003ac02020102000002030f056669727374000a6c7463317166697273740000030f067365636f6e64000b"
    "6c746331717365636f6e640000430102010101016402020f0c506c6174666f726d20666565000c6263317170"
    "6c6174666f726d000001140b506172746e6572206665650201020850706172746e6572000007010300000000"
    "00";
static const char *fee_outputs_hex =
    "0101030a6c746331716669727374f093090566697273740202020a626331717365636f6e64dc0b00";
static const char *server_settings_hash_hex = "8c4aa4e1ad7cc66680f1aa3893037b3a960e8615";
static const char *margin_settings_hash_hex = "75278b1bfa6e733691d24667cb3f078df14dbe2c";
static const char *empty_settings_hex = "08031800";
static const char *empty_settings_hash_hex = "f107c32ba99460eade05fc9c6ba768d4ee96a6a5";

MunitResult test_server_settings(const MunitParameter params[], void *data)
{
    const std::string settings_hex = std::string("08031800228501") + fee_rules_hex;
    std::vector<unsigned char> vec_message, expect_hash;
    munit_assert_int(0, ==, bsx::decode_hex(vec_message, settings_hex));
    munit_assert_int(0, ==, bsx::decode_hex(expect_hash, server_settings_hash_hex));

    bsx::npb::ServerSettings msg;
    munit_assert_int(0, ==, msg.from_bytes(vec_message.data(), vec_message.size()));
    munit_assert_int(msg.version, ==, bsx::npb::SETTINGS_VERSION_FEE_TX);
    std::vector<bsx::npb::FeeRule> rules;
    munit_assert_int(0, ==, msg.unpackFeeRules(rules));
    munit_assert_size(rules.size(), ==, 3);
    std::vector<unsigned char> hash;
    munit_assert_int(0, ==, msg.hash(hash));
    munit_assert(hash == expect_hash);

    // No rules must still reach the node, or a server that removed its fees could
    // never say so
    bsx::npb::ServerSettings empty;
    std::vector<unsigned char> empty_bytes, empty_hash, expect_empty_hash, expect_empty_bytes;
    empty.to_bytes(empty_bytes);
    munit_assert_int(0, ==, bsx::decode_hex(expect_empty_bytes, empty_settings_hex));
    munit_assert(empty_bytes == expect_empty_bytes);
    munit_assert_int(0, ==, empty.hash(empty_hash));
    munit_assert_int(0, ==, bsx::decode_hex(expect_empty_hash, empty_settings_hash_hex));
    munit_assert(empty_hash == expect_empty_hash);

    bsx::npb::ServerSettings margin = msg;
    margin.max_margin_bps = 150;
    std::vector<unsigned char> vec_margin, expect_margin, margin_hash, expect_margin_hash;
    margin.to_bytes(vec_margin);
    munit_assert_int(0, ==, bsx::decode_hex(expect_margin, "0803189601" + settings_hex.substr(8)));
    munit_assert(vec_margin == expect_margin);
    bsx::npb::ServerSettings margin_received;
    munit_assert_int(0, ==, margin_received.from_bytes(vec_margin.data(), vec_margin.size()));
    munit_assert_int(margin_received.max_margin_bps, ==, 150);
    munit_assert_int(0, ==, margin.hash(margin_hash));
    munit_assert_int(0, ==, bsx::decode_hex(expect_margin_hash, margin_settings_hash_hex));
    munit_assert(margin_hash == expect_margin_hash);

    std::vector<unsigned char> old_fees;
    munit_assert_int(0, ==, bsx::decode_hex(old_fees, "08021200"));
    bsx::npb::ServerSettings old;
    munit_assert_int(0, !=, old.from_bytes(old_fees.data(), old_fees.size()));

    bsx::npb::Handshake hs;
    hs.version = 1;
    hs.server_settings_hash = hash;
    hs.server_settings = vec_message;
    std::vector<unsigned char> vec_handshake;
    hs.to_bytes(vec_handshake, true);
    bsx::npb::Handshake rec;
    munit_assert_int(0, ==, rec.from_bytes(vec_handshake.data(), vec_handshake.size()));
    munit_assert(rec.server_settings_hash == hash);
    munit_assert(rec.server_settings == vec_message);

    return MUNIT_OK;
}

// Shared with test_messages.py
static const char *bridged_offer_hex =
    "0801121c000000006975284800000000000000000000000000000000000000011a1c000000006b4c1188f2a730"
    "e3d1e0c5b7ad9a2f4e8c6d0b1a3f5e7c922222506648644c4871526a4a3752633771666b713872513446595367"
    "624c4c64366b4d762841300338014080a3c3474880f28ba80950025880c60a6080c60a68e80770e80778c0bdef"
    "d406";
static const char *bridge_accept_hex =
    "0801121c000000006a9b2d09d8835415a0bcef98e58b4ca44024a4a8933300e2";

MunitResult test_bridged_offer(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> vec_message;
    munit_assert_int(0, ==, bsx::decode_hex(vec_message, bridged_offer_hex));

    bsx::npb::BridgedOffer msg;
    munit_assert_int(0, ==, msg.from_bytes(vec_message.data(), vec_message.size()));
    munit_assert_int(msg.protocol_version, ==, 1);
    munit_assert_size(msg.swap_request_id.size(), ==, 28);
    munit_assert_size(msg.bsx_offer_id.size(), ==, 28);
    const std::string offerer_address(msg.offerer_address.begin(), msg.offerer_address.end());
    munit_assert_string_equal(offerer_address.c_str(), "PfHdLHqRjJ7Rc7qfkq8rQ4FYSgbLLd6kMv");
    munit_assert_int(msg.offerer_reliability, ==, 65);
    munit_assert_int(msg.coin_type_from, ==, 3);
    munit_assert_int(msg.coin_type_to, ==, 1);
    munit_assert_int64(msg.amount_from, ==, 150000000);
    munit_assert_int64(msg.amount_to, ==, 2500000000);
    munit_assert_int(msg.lock_type, ==, 2);
    munit_assert_int(msg.lock_time_1, ==, 172800);
    munit_assert_int(msg.lock_time_2, ==, 172800);
    munit_assert_int64(msg.fee_rate_from, ==, 1000);
    munit_assert_int64(msg.fee_rate_to, ==, 1000);
    munit_assert_int64(msg.expire_at, ==, 1788600000);

    std::vector<unsigned char> vec_out;
    munit_assert_int(0, ==, msg.to_bytes(vec_out));
    munit_assert(vec_out == vec_message);

    msg.nonce.assign(16, 0x5a);
    std::vector<unsigned char> vec_nonce;
    munit_assert_int(0, ==, msg.to_bytes(vec_nonce));
    bsx::npb::BridgedOffer with_nonce;
    munit_assert_int(0, ==, with_nonce.from_bytes(vec_nonce.data(), vec_nonce.size()));
    munit_assert(with_nonce.nonce == msg.nonce);

    std::vector<unsigned char> vec_accept;
    munit_assert_int(0, ==, bsx::decode_hex(vec_accept, bridge_accept_hex));
    bsx::npb::BridgeAccept accept;
    munit_assert_int(0, ==, accept.from_bytes(vec_accept.data(), vec_accept.size()));
    munit_assert_int(accept.protocol_version, ==, 1);
    munit_assert_size(accept.bridged_offer_id.size(), ==, 28);
    std::vector<unsigned char> vec_accept_out;
    munit_assert_int(0, ==, accept.to_bytes(vec_accept_out));
    munit_assert(vec_accept_out == vec_accept);

    return MUNIT_OK;
}

// Shared with test_messages.py
static const char *private_offer_hex =
    "0802121c00000000697528480000000000000000000000000000000000000001180320012880a3c3473080f28b"
    "a80938024080c60a4880c60a50e80758e80760c0bdefd4066800";
static const char *accept_hex =
    "0802121c000000006a9b2d09d8835415a0bcef98e58b4ca44024a4a8933300e21a2102aaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa222103bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    "bbbbbbbbbbbbbbbbbbbbbbbb2a41cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc3220dddddddddddddddddd"
    "dddddddddddddddddddddddddddddddddddddddddddddd3a241111111111111111111111111111111111111111"
    "1111111111111111111111110100000042160014eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee4a160014ff"
    "ffffffffffffffffffffffffffffffffffffff";
static const char *swap_setup_hex =
    "0802121c00000000697528480000000000000000000000000000000000000001ba011c000000006a9b2d09d883"
    "5415a0bcef98e58b4ca44024a4a8933300e2ca011c000000006a9b2d0d4444444444444444444444444444444444"
    "444444";

template <typename T> static void assert_round_trip(T &msg, const std::vector<unsigned char> &bytes)
{
    munit_assert_int(0, ==, msg.from_bytes(bytes.data(), bytes.size()));
    std::vector<unsigned char> out;
    munit_assert_int(0, ==, msg.to_bytes(out));
    munit_assert(out == bytes);
}

MunitResult test_private_offer_and_accepts(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> vec_offer;
    munit_assert_int(0, ==, bsx::decode_hex(vec_offer, private_offer_hex));
    bsx::npb::PrivateOffer offer;
    assert_round_trip(offer, vec_offer);
    munit_assert_int(offer.protocol_version, ==, 2);
    munit_assert_size(offer.swap_request_id.size(), ==, 28);
    munit_assert_int(offer.coin_type_from, ==, 3);
    munit_assert_int64(offer.amount_to, ==, 2500000000);
    munit_assert_int(offer.lock_time_2, ==, 172800);
    munit_assert_int64(offer.expire_at, ==, 1788600000);

    offer.provider_reliability = 87;
    std::vector<unsigned char> vec_rated;
    offer.nonce.assign(16, 0x5a);
    munit_assert_int(0, ==, offer.to_bytes(vec_rated));
    bsx::npb::PrivateOffer rated;
    assert_round_trip(rated, vec_rated);
    munit_assert_int(rated.provider_reliability, ==, 87);
    munit_assert(rated.nonce == offer.nonce);

    std::vector<unsigned char> vec_accept;
    munit_assert_int(0, ==, bsx::decode_hex(vec_accept, accept_hex));
    bsx::npb::PrivateAccept private_accept;
    assert_round_trip(private_accept, vec_accept);
    munit_assert_size(private_accept.private_offer_id.size(), ==, 28);
    munit_assert_size(private_accept.pubkey_a.size(), ==, 33);
    munit_assert_size(private_accept.kbs_dleag.size(), ==, 65);
    munit_assert_size(private_accept.kbv.size(), ==, 32);
    munit_assert_size(private_accept.utxos.size(), ==, 36);
    munit_assert_size(private_accept.coin_to_dest.size(), ==, 22);

    bsx::npb::BridgeAccept bridge_accept;
    assert_round_trip(bridge_accept, vec_accept);
    munit_assert(bridge_accept.bridged_offer_id == private_accept.private_offer_id);
    munit_assert(bridge_accept.change_script == private_accept.change_script);

    std::vector<unsigned char> vec_setup;
    munit_assert_int(0, ==, bsx::decode_hex(vec_setup, swap_setup_hex));
    bsx::npb::SwapSetup setup;
    munit_assert_int(0, ==, setup.from_bytes(vec_setup.data(), vec_setup.size()));
    munit_assert_size(setup.swap_request_id.size(), ==, 28);
    munit_assert(setup.offer_id == private_accept.private_offer_id);
    munit_assert(setup.kbv.empty());
    munit_assert_size(setup.bsx_bid_id.size(), ==, 28);

    setup.kbv.assign(32, 0xdd);
    std::vector<unsigned char> vec_setup_kbv;
    munit_assert_int(0, ==, setup.to_bytes(vec_setup_kbv));
    bsx::npb::SwapSetup setup_kbv;
    assert_round_trip(setup_kbv, vec_setup_kbv);
    munit_assert(setup_kbv.kbv == setup.kbv);
    munit_assert(setup_kbv.offer_id == setup.offer_id);
    munit_assert(setup_kbv.bsx_bid_id == setup.bsx_bid_id);

    return MUNIT_OK;
}

MunitResult test_provider_contexts(const MunitParameter params[], void *data)
{
    bsx::npb::PrivateOffer offer;
    std::vector<unsigned char> context, again;
    // Six byte fields at 4 bytes each, ten ints at 8, mirrored in test_messages.py
    munit_assert_int(0, ==, bsx::npb::providerOfferContext(context, offer));
    munit_assert_size(context.size(), ==, 104);
    offer.swap_request_id.assign(28, 0xab);
    offer.coin_type_from = 3;
    offer.provider_label = "P1";
    munit_assert_int(0, ==, bsx::npb::providerOfferContext(context, offer));
    munit_assert_size(context.size(), ==, 104 + 28 + 2);
    const std::vector<unsigned char> head{0x1c, 0, 0, 0, 0xab};
    munit_assert(std::equal(head.begin(), head.end(), context.begin()));
    const std::vector<unsigned char> coin{3, 0, 0, 0, 0, 0, 0, 0};
    munit_assert(std::equal(coin.begin(), coin.end(), context.begin() + 4 + 28));
    const std::vector<unsigned char> tail{2, 0, 0, 0, 'P', '1'};
    munit_assert(std::equal(tail.begin(), tail.end(), context.end() - 6));

    offer.provider_key.assign(33, 0x02);
    offer.provider_sig.assign(64, 0x5c);
    offer.core_token_fees.assign(12, 0x01);
    munit_assert_int(0, ==, bsx::npb::providerOfferContext(context, offer));
    std::vector<unsigned char> encoded;
    munit_assert_int(0, ==, offer.to_bytes(encoded));
    bsx::npb::PrivateOffer received;
    munit_assert_int(0, ==, received.from_bytes(encoded.data(), encoded.size()));
    munit_assert(received.provider_key == offer.provider_key);
    munit_assert(received.provider_label == offer.provider_label);
    munit_assert(received.provider_sig == offer.provider_sig);
    munit_assert_int(0, ==, bsx::npb::providerOfferContext(again, received));
    munit_assert(again == context);

    // What the glue sets is left out
    received.protocol_version = 10;
    received.provider_reliability = 87;
    received.provider_sig.assign(64, 0x6d);
    munit_assert_int(0, ==, bsx::npb::providerOfferContext(again, received));
    munit_assert(again == context);
    received.nonce.assign(16, 0x5a);
    munit_assert_int(0, ==, bsx::npb::providerOfferContext(again, received));
    munit_assert(again != context);

    bsx::npb::SwapSetup setup;
    munit_assert_int(0, ==, bsx::npb::providerSetupContext(context, setup));
    munit_assert_size(context.size(), ==, 136);
    setup.offer_id.assign(28, 0xcd);
    setup.provider_sig.assign(64, 0x5c);
    munit_assert_int(0, ==, bsx::npb::providerSetupContext(context, setup));
    munit_assert_int(0, ==, setup.to_bytes(encoded));
    bsx::npb::SwapSetup setup_received;
    munit_assert_int(0, ==, setup_received.from_bytes(encoded.data(), encoded.size()));
    munit_assert(setup_received.provider_sig == setup.provider_sig);
    setup_received.protocol_version = 10;
    setup_received.provider_sig.clear();
    munit_assert_int(0, ==, bsx::npb::providerSetupContext(again, setup_received));
    munit_assert(again == context);
    setup_received.pubkey_a.assign(33, 0x03);
    munit_assert_int(0, ==, bsx::npb::providerSetupContext(again, setup_received));
    munit_assert(again != context);
    return MUNIT_OK;
}

static std::string repeat(const char *byte_hex, size_t n)
{
    std::string out;
    for (size_t i = 0; i < n; ++i) {
        out += byte_hex;
    }
    return out;
}

// Shared with test_messages.py
static std::string swap_lock_sigs_hex()
{
    return "0a1c000000006a9b2d0c" + repeat("33", 20) + "1247" + repeat("aa", 71) + "1ac401" +
           repeat("bb", 196);
}

// Shared with test_messages.py
static std::string swap_sign_hex()
{
    return "0a1c000000006a9b2d0c" + repeat("33", 20) + "1a47" + repeat("aa", 71) + "3261" +
           repeat("cc", 97) + "3a61" + repeat("dd", 97);
}

MunitResult test_swap_sign_kal_sig(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> vec_message;
    munit_assert_int(0, ==, bsx::decode_hex(vec_message, swap_sign_hex().c_str()));
    bsx::npb::SwapSign msg;
    assert_round_trip(msg, vec_message);
    munit_assert_size(msg.lock_tx_a_refund_sig_l.size(), ==, 71);
    munit_assert_size(msg.kal_sig.size(), ==, 97);
    munit_assert_int(msg.kal_sig[0], ==, 0xcc);
    munit_assert_size(msg.kbsl_dleag.size(), ==, 97);
    munit_assert_int(msg.kbsl_dleag[0], ==, 0xdd);

    return MUNIT_OK;
}

MunitResult test_swap_lock_sigs(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> vec_message;
    munit_assert_int(0, ==, bsx::decode_hex(vec_message, swap_lock_sigs_hex().c_str()));
    bsx::npb::SwapLockSigs msg;
    assert_round_trip(msg, vec_message);
    munit_assert_int(msg.messageType(), ==, 118);
    munit_assert_size(msg.swap_id.size(), ==, 28);
    munit_assert_size(msg.lock_tx_a_refund_sig_f.size(), ==, 71);
    munit_assert_int(msg.lock_tx_a_refund_sig_f[0], ==, 0xaa);
    munit_assert_size(msg.lock_tx_a_refund_spend_otves_f.size(), ==, 196);
    munit_assert_int(msg.lock_tx_a_refund_spend_otves_f[195], ==, 0xbb);

    return MUNIT_OK;
}

static const char *header_root_request_hex = "080110a1828901";
// Shared with test_messages.py
static const char *offers_estimate_request_hex = "080210031887ad4b20c090b82a2801308407";
static const char *offers_estimate_hex =
    "0a1c000102030405060708090a0b0c0d0e0f101112131415161718191a1b1001180220022801";
static const char *header_root_hex =
    "080110a1828901"
    "1a20000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "2240aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    "28e88a8ed506";

MunitResult test_header_root(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> vec_request;
    munit_assert_int(0, ==, bsx::decode_hex(vec_request, header_root_request_hex));
    bsx::npb::HeaderRootRequest request;
    munit_assert_int(0, ==, request.from_bytes(vec_request.data(), vec_request.size()));
    munit_assert_int(request.coin_id, ==, 1);
    munit_assert_int(request.height, ==, 2244897);
    std::vector<unsigned char> vec_request_out;
    munit_assert_int(0, ==, request.to_bytes(vec_request_out));
    munit_assert(vec_request_out == vec_request);

    std::vector<unsigned char> vec_root;
    munit_assert_int(0, ==, bsx::decode_hex(vec_root, header_root_hex));
    bsx::npb::HeaderRoot root;
    munit_assert_int(0, ==, root.from_bytes(vec_root.data(), vec_root.size()));
    munit_assert_int(root.coin_id, ==, 1);
    munit_assert_int(root.height, ==, 2244897);
    munit_assert_size(root.stake_modifier.size(), ==, 32);
    munit_assert_int(root.stake_modifier[31], ==, 31);
    munit_assert_size(root.frontier.size(), ==, 64);
    munit_assert_int(root.frontier[0], ==, 0xaa);
    munit_assert_int(root.frontier[63], ==, 0xbb);
    munit_assert_int(root.parent_time, ==, 1789101416);
    std::vector<unsigned char> vec_root_out;
    munit_assert_int(0, ==, root.to_bytes(vec_root_out));
    munit_assert(vec_root_out == vec_root);

    return MUNIT_OK;
}

MunitResult test_offers_estimate(const MunitParameter params[], void *data)
{
    bsx::npb::OffersEstimateRequest request;
    request.coin_type_from = 2;
    request.coin_type_to = 3;
    request.amount_from = 1234567;
    request.min_amount_to = 89000000;
    request.spend_all = 1;
    request.wait_seconds = 900;
    std::vector<unsigned char> out, expect;
    munit_assert_int(0, ==, request.to_bytes(out));
    munit_assert_int(0, ==, bsx::decode_hex(expect, offers_estimate_request_hex));
    munit_assert(out == expect);

    munit_assert_int(0, ==, bsx::decode_hex(expect, offers_estimate_hex));
    bsx::npb::OffersEstimate estimate;
    munit_assert_int(0, ==, estimate.from_bytes(expect.data(), expect.size()));
    munit_assert_size(estimate.message_id.size(), ==, 28);
    munit_assert_int(estimate.message_id[27], ==, 27);
    munit_assert_int(estimate.num_private, ==, 1);
    munit_assert_int(estimate.num_providers, ==, 2);
    munit_assert_int(estimate.num_bridged, ==, 2);
    munit_assert_int(estimate.num_below_minimum, ==, 1);
    out.clear();
    munit_assert_int(0, ==, estimate.to_bytes(out));
    munit_assert(out == expect);
    return MUNIT_OK;
}

MunitResult test_swap_recovery(const MunitParameter params[], void *data)
{
    bsx::npb::SwapRecovery recovery;
    recovery.protocol_version = MBSX_PROTOCOL_VERSION;
    recovery.index = 1;
    recovery.count = 3;
    recovery.request = {bsx::npb::GLUE_SWAP_REQUEST, 1, 2, 3};
    recovery.offer = {bsx::npb::GLUE_PRIVATE_OFFER, 4, 5};
    recovery.accept = {bsx::npb::GLUE_PRIVATE_ACCEPT, 6};
    recovery.sign = {bsx::npb::GLUE_SWAP_SIGN, 7, 8};
    recovery.release = {bsx::npb::GLUE_SWAP_RELEASE, 9};
    recovery.smsgs = {3, 10, 11, 12, 1, 13};
    std::vector<unsigned char> out;
    munit_assert_int(0, ==, recovery.to_bytes(out));
    bsx::npb::SwapRecovery decoded;
    munit_assert_int(0, ==, decoded.from_bytes(out.data(), out.size()));
    munit_assert_int(decoded.protocol_version, ==, recovery.protocol_version);
    munit_assert_int(decoded.index, ==, 1);
    munit_assert_int(decoded.count, ==, 3);
    munit_assert(decoded.request == recovery.request);
    munit_assert(decoded.offer == recovery.offer);
    munit_assert(decoded.accept == recovery.accept);
    munit_assert(decoded.sign == recovery.sign);
    munit_assert(decoded.release == recovery.release);
    munit_assert(decoded.smsgs == recovery.smsgs);

    // No unfinished swaps: count 0, and nothing else set
    bsx::npb::SwapRecovery none;
    none.protocol_version = MBSX_PROTOCOL_VERSION;
    out.clear();
    munit_assert_int(0, ==, none.to_bytes(out));
    bsx::npb::SwapRecovery decoded_none;
    munit_assert_int(0, ==, decoded_none.from_bytes(out.data(), out.size()));
    munit_assert_int(decoded_none.count, ==, 0);
    munit_assert_true(decoded_none.request.empty() && decoded_none.smsgs.empty());

    bsx::npb::SwapRecoveryRequest request;
    request.protocol_version = MBSX_PROTOCOL_VERSION;
    out.clear();
    munit_assert_int(0, ==, request.to_bytes(out));
    bsx::npb::SwapRecoveryRequest decoded_request;
    munit_assert_int(0, ==, decoded_request.from_bytes(out.data(), out.size()));
    munit_assert_int(decoded_request.protocol_version, ==, MBSX_PROTOCOL_VERSION);
    return MUNIT_OK;
}

MunitResult test_payload_id(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> smsg_id, payload, rated;
    munit_assert_int(
        0, ==,
        bsx::decode_hex(smsg_id, "000000006ab8bf53abababababababababababababababababababab"));
    munit_assert_int(0, ==,
                     bsx::decode_hex(payload, "740802121c000000006975284800000000000000000000000000"
                                              "00000000000001180320012880a3c3473080f28ba80938024080"
                                              "c60a4880c60a50e80758e80760c0bdefd406"));
    rated = payload;
    rated.insert(rated.end(), {0x68, 0x57});

    std::vector<unsigned char> id, id_rated;
    munit_assert_int(
        0, ==,
        bsx::npb::payloadId(id, payload[0], smsg_id, payload.data() + 1, payload.size() - 1));
    const std::string id_hex = bsx::hex_str(id.data(), id.size());
    munit_assert_string_equal(id_hex.c_str(),
                              "000000006ab8bf539d8817d9379c589e082d46466a57dfb20b172af1");
    munit_assert_int(
        0, ==,
        bsx::npb::payloadId(id_rated, rated[0], smsg_id, rated.data() + 1, rated.size() - 1));
    munit_assert(id_rated == id);
    return MUNIT_OK;
}

static bool feeRulesRefused(const bsx::npb::FeeRule &rule)
{
    bsx::npb::ServerSettings settings;
    std::vector<bsx::npb::FeeRule> rules;
    munit_assert_int(0, ==, bsx::npb::ServerSettings::packFeeRules(settings.fee_rules, {rule}));
    return 0 != settings.unpackFeeRules(rules);
}

MunitResult test_offer_limits_wire(const MunitParameter params[], void *data)
{
    // At zero they are left out, so an earlier server and a proof signed over the request see
    // nothing new
    bsx::npb::SwapRequest request;
    std::vector<unsigned char> bytes;
    request.to_bytes(bytes);
    const std::vector<unsigned char> plain{0x08, 0, 0x10, 0, 0x18, 0, 0x20, 0,
                                           0x28, 0, 0x38, 0, 0x48, 0, 0x50, 0};
    munit_assert(bytes == plain);
    request.min_reputation = 50;
    request.min_lock_time = 300;
    request.to_bytes(bytes);
    std::vector<unsigned char> limited = plain;
    limited.insert(limited.end(), {0x68, 50, 0x70, 0xac, 0x02});
    munit_assert(bytes == limited);
    bsx::npb::SwapRequest decoded;
    munit_assert_int(0, ==, decoded.from_bytes(bytes.data(), bytes.size()));
    munit_assert_int(decoded.min_reputation, ==, 50);
    munit_assert_int(decoded.min_lock_time, ==, 300);

    bsx::npb::OffersEstimateRequest estimate;
    estimate.to_bytes(bytes);
    const std::vector<unsigned char> plain_estimate{0x08, 0, 0x10, 0, 0x18, 0,
                                                    0x20, 0, 0x28, 0, 0x30, 0};
    munit_assert(bytes == plain_estimate);
    estimate.min_reputation = 50;
    estimate.min_lock_time = 300;
    estimate.to_bytes(bytes);
    limited = plain_estimate;
    limited.insert(limited.end(), {0x38, 50, 0x40, 0xac, 0x02});
    munit_assert(bytes == limited);
    return MUNIT_OK;
}

MunitResult test_referrer_wire(const MunitParameter params[], void *data)
{
    for (const char *name : {"", "alice", "a.b_c-9", "ABC"}) {
        munit_assert(bsx::npb::validReferrer(name));
    }
    for (const char *name : {"a b", "al/ice", "\xc3\xa9", "a\n"}) {
        munit_assert(!bsx::npb::validReferrer(name));
    }
    munit_assert(bsx::npb::validReferrer(std::string(64, 'r')));
    munit_assert(!bsx::npb::validReferrer(std::string(65, 'r')));

    bsx::npb::SwapRequest request;
    request.protocol_version = bsx::npb::PROTOCOL_REFERRER;
    request.coin_type_from = bsx::Coins::LTC;
    request.amount_from = 1000;
    std::vector<unsigned char> without, with;
    request.to_bytes(without);
    request.referrer = "alice";
    request.to_bytes(with);
    munit_assert_size(with.size(), ==, without.size() + 7);
    const std::vector<unsigned char> field{0x62, 5, 'a', 'l', 'i', 'c', 'e'};
    munit_assert(std::search(with.begin(), with.end(), field.begin(), field.end()) != with.end());
    bsx::npb::SwapRequest decoded;
    munit_assert_int(0, ==, decoded.from_bytes(with.data(), with.size()));
    munit_assert_string_equal(decoded.referrer.c_str(), "alice");

    bsx::npb::FeeSpec fee;
    fee.coin = bsx::Coins::LTC;
    fee.bps = 100;
    fee.address = "ltc1qweb";
    fee.view_key = std::string(64, 'a');
    fee.referrers = true;
    bsx::npb::FeeRule rule;
    rule.coin_a = bsx::Coins::LTC;
    rule.fees = {fee};
    bsx::npb::ServerSettings v4, v3;
    v4.version = bsx::npb::SETTINGS_VERSION_REFERRERS;
    v3.version = bsx::npb::SETTINGS_VERSION_FEE_TX;
    munit_assert_int(0, ==,
                     bsx::npb::ServerSettings::packFeeRules(v4.fee_rules, {rule}, v4.version));
    munit_assert_int(0, ==,
                     bsx::npb::ServerSettings::packFeeRules(v3.fee_rules, {rule}, v3.version));
    // Layout 4 drops the view key and adds the flag
    munit_assert_size(v4.fee_rules.size(), ==, v3.fee_rules.size() - 65 + 1);
    std::vector<bsx::npb::FeeRule> rules;
    munit_assert_int(0, ==, v4.unpackFeeRules(rules));
    munit_assert(rules.at(0).fees.at(0).referrers);
    munit_assert(rules.at(0).fees.at(0).view_key.empty());
    munit_assert_int(0, ==, v3.unpackFeeRules(rules));
    munit_assert(!rules.at(0).fees.at(0).referrers);
    munit_assert(rules.at(0).fees.at(0).view_key == fee.view_key);
    rule.fees[0].referrers = false;
    munit_assert_int(0, ==,
                     bsx::npb::ServerSettings::packFeeRules(v4.fee_rules, {rule}, v4.version));
    munit_assert_int(0, ==, v4.unpackFeeRules(rules));
    munit_assert(!rules.at(0).fees.at(0).referrers);
    v4.fee_rules.back() = 2;
    munit_assert_int(0, !=, v4.unpackFeeRules(rules));
    return MUNIT_OK;
}

MunitResult test_fee_rules(const MunitParameter params[], void *data)
{
    bsx::npb::ServerSettings settings;
    munit_assert_int(0, ==, bsx::decode_hex(settings.fee_rules, fee_rules_hex));
    std::vector<bsx::npb::FeeRule> rules;
    munit_assert_int(0, ==, settings.unpackFeeRules(rules));
    munit_assert_size(rules.size(), ==, 3);
    munit_assert_int(rules[0].coin_a, ==, 0);
    munit_assert_int(rules[0].coin_b, ==, 3);
    munit_assert_int64(rules[0].priority, ==, 300);
    munit_assert(rules[0].payer == std::vector<int>({1, 2}));
    munit_assert_size(rules[0].fees.size(), ==, 2);
    munit_assert_int(rules[0].fees[0].coin, ==, 3);
    munit_assert_int64(rules[0].fees[0].bps, ==, 15);
    munit_assert_string_equal(rules[0].fees[0].desc.c_str(), "first");
    munit_assert_string_equal(rules[0].fees[0].address.c_str(), "ltc1qfirst");
    munit_assert_string_equal(rules[0].fees[1].address.c_str(), "ltc1qsecond");
    munit_assert(rules[0].fees[0].view_key.empty());
    munit_assert_int(rules[1].coin_a, ==, 1);
    munit_assert_int(rules[1].coin_b, ==, 2);
    munit_assert_int64(rules[1].priority, ==, 1);
    munit_assert(rules[1].collapse);
    munit_assert_int64(rules[1].raise_max_bps, ==, 100);
    munit_assert_int(rules[1].fees[1].coin, ==, 1);
    munit_assert(rules[1].fees[1].payer == std::vector<int>({1, 2}));
    munit_assert_string_equal(rules[1].fees[1].address.c_str(), "Ppartner");
    munit_assert(rules[2].fees.empty());

    std::vector<bsx::npb::FeeRule> reversed(rules.rbegin(), rules.rend());
    std::swap(reversed[1].coin_a, reversed[1].coin_b);
    std::vector<unsigned char> repacked;
    munit_assert_int(0, ==, bsx::npb::ServerSettings::packFeeRules(repacked, reversed));
    munit_assert(repacked == settings.fee_rules);

    std::vector<unsigned char> hash, expect_hash;
    munit_assert_int(0, ==, settings.hash(hash));
    munit_assert_int(0, ==, bsx::decode_hex(expect_hash, server_settings_hash_hex));
    munit_assert(hash == expect_hash);

    const bsx::npb::FeeRule good = rules[0];
    munit_assert_false(feeRulesRefused(good));
    auto with_fee = [&](auto change) {
        bsx::npb::FeeRule rule = good;
        change(rule.fees[0]);
        return rule;
    };
    bsx::npb::FeeRule bad = good;
    bad.payer = {3};
    munit_assert(feeRulesRefused(bad));
    bad = good;
    bad.raise_max_bps = 10001;
    munit_assert(feeRulesRefused(bad));
    munit_assert(feeRulesRefused(with_fee([](auto &fee) { fee.coin = 0; })));
    munit_assert(feeRulesRefused(with_fee([](auto &fee) { fee.coin = 2; })));
    munit_assert(feeRulesRefused(with_fee([](auto &fee) { fee.bps = 0; })));
    munit_assert(feeRulesRefused(with_fee([](auto &fee) { fee.payer = {0}; })));
    munit_assert(feeRulesRefused(with_fee([](auto &fee) { fee.address = ""; })));
    munit_assert(feeRulesRefused(with_fee([](auto &fee) { fee.view_key = std::string(63, 'a'); })));
    munit_assert(feeRulesRefused(with_fee([](auto &fee) { fee.view_key = std::string(64, 'g'); })));
    const std::string view_key = "0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789abcdef";
    bsx::npb::ServerSettings keyed;
    std::vector<bsx::npb::FeeRule> keyed_rules;
    munit_assert_int(0, ==,
                     bsx::npb::ServerSettings::packFeeRules(
                         keyed.fee_rules, {with_fee([&](auto &fee) { fee.view_key = view_key; })}));
    munit_assert_int(0, ==, keyed.unpackFeeRules(keyed_rules));
    munit_assert_size(keyed_rules.size(), ==, 1);
    munit_assert(keyed_rules[0].fees[0].view_key == view_key);
    munit_assert(keyed_rules[0].fees[1].view_key.empty());

    bsx::npb::FeeRule named = with_fee([](auto &fee) { fee.tx = bsx::npb::FEE_LOCK_A_SPEND; });
    named.fees[1].tx = bsx::npb::FEE_LOCK_B;
    bsx::npb::ServerSettings with_tx;
    with_tx.version = bsx::npb::SETTINGS_VERSION_FEE_TX;
    munit_assert_int(
        0, ==, bsx::npb::ServerSettings::packFeeRules(with_tx.fee_rules, {named}, with_tx.version));
    std::vector<bsx::npb::FeeRule> named_rules;
    munit_assert_int(0, ==, with_tx.unpackFeeRules(named_rules));
    munit_assert_size(named_rules.size(), ==, 1);
    munit_assert_int(named_rules[0].fees[0].tx, ==, bsx::npb::FEE_LOCK_A_SPEND);
    munit_assert_int(named_rules[0].fees[1].tx, ==, bsx::npb::FEE_LOCK_B);
    bsx::npb::ServerSettings unknown_tx;
    unknown_tx.version = bsx::npb::SETTINGS_VERSION_FEE_TX;
    munit_assert_int(
        0, ==,
        bsx::npb::ServerSettings::packFeeRules(
            unknown_tx.fee_rules, {with_fee([](auto &fee) { fee.tx = 5; })}, unknown_tx.version));
    munit_assert_int(0, !=, unknown_tx.unpackFeeRules(named_rules));
    for (const int version : {1, 2, bsx::npb::SETTINGS_VERSION_REFERRERS + 1}) {
        std::vector<unsigned char> refused;
        munit_assert_int(0, !=, bsx::npb::ServerSettings::packFeeRules(refused, {good}, version));
        with_tx.version = version;
        munit_assert_int(0, !=, with_tx.unpackFeeRules(named_rules));
    }

    bsx::npb::ServerSettings truncated;
    truncated.fee_rules.assign(settings.fee_rules.begin(), settings.fee_rules.end() - 3);
    munit_assert_int(0, !=, truncated.unpackFeeRules(rules));
    bsx::npb::ServerSettings trailing;
    munit_assert_int(0, ==, bsx::decode_hex(trailing.fee_rules, "080103000000000000"));
    munit_assert_int(0, !=, trailing.unpackFeeRules(rules));
    return MUNIT_OK;
}

MunitResult test_fee_outputs(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> packed;
    munit_assert_int(0, ==, bsx::decode_hex(packed, fee_outputs_hex));
    std::vector<bsx::npb::FeeOutput> outputs;
    munit_assert_int(0, ==, bsx::npb::unpackFeeOutputs(outputs, packed));
    munit_assert_size(outputs.size(), ==, 2);
    munit_assert_int(outputs[0].payer, ==, bsx::npb::FEE_PARTY_APP);
    munit_assert_int(outputs[0].lock, ==, bsx::npb::FEE_LOCK_A);
    munit_assert_int(outputs[0].coin, ==, 3);
    munit_assert_string_equal(outputs[0].address.c_str(), "ltc1qfirst");
    munit_assert_int64(outputs[0].amount, ==, 150000);
    munit_assert_string_equal(outputs[0].desc.c_str(), "first");
    munit_assert_int(outputs[1].payer, ==, bsx::npb::FEE_PARTY_PROVIDER);
    munit_assert_int(outputs[1].lock, ==, bsx::npb::FEE_LOCK_B);
    munit_assert_int64(outputs[1].amount, ==, 1500);
    munit_assert_string_equal(outputs[1].desc.c_str(), "");
    std::vector<unsigned char> repacked;
    munit_assert_int(0, ==, bsx::npb::packFeeOutputs(repacked, outputs));
    munit_assert(repacked == packed);

    auto refused = [](auto change) {
        bsx::npb::FeeOutput output;
        output.payer = bsx::npb::FEE_PARTY_APP;
        output.lock = bsx::npb::FEE_LOCK_A;
        output.coin = 3;
        output.address = "ltc1qfirst";
        output.amount = 1;
        change(output);
        std::vector<unsigned char> bytes;
        std::vector<bsx::npb::FeeOutput> decoded;
        munit_assert_int(0, ==, bsx::npb::packFeeOutputs(bytes, {output}));
        return 0 != bsx::npb::unpackFeeOutputs(decoded, bytes);
    };
    munit_assert_false(refused([](auto &) {}));
    munit_assert(refused([](auto &o) { o.payer = 3; }));
    munit_assert_false(refused([](auto &o) { o.lock = bsx::npb::FEE_LOCK_A_SPEND; }));
    munit_assert_false(refused([](auto &o) { o.lock = bsx::npb::FEE_LOCK_B_SPEND; }));
    munit_assert(refused([](auto &o) { o.lock = 5; }));
    munit_assert(refused([](auto &o) { o.amount = 0; }));
    munit_assert(refused([](auto &o) { o.address.clear(); }));
    std::vector<unsigned char> truncated(packed.begin(), packed.end() - 2);
    munit_assert_int(0, !=, bsx::npb::unpackFeeOutputs(outputs, truncated));

    bsx::npb::PrivateOffer offer;
    offer.protocol_version = 2;
    offer.fee_outputs = packed;
    std::vector<unsigned char> bytes;
    munit_assert_int(0, ==, offer.to_bytes(bytes));
    bsx::npb::PrivateOffer received;
    munit_assert_int(0, ==, received.from_bytes(bytes.data(), bytes.size()));
    munit_assert(received.fee_outputs == packed);
    bsx::npb::BridgedOffer bridged;
    bridged.fee_outputs = packed;
    munit_assert_int(0, ==, bridged.to_bytes(bytes));
    bsx::npb::BridgedOffer bridged_received;
    munit_assert_int(0, ==, bridged_received.from_bytes(bytes.data(), bytes.size()));
    munit_assert(bridged_received.fee_outputs == packed);
    return MUNIT_OK;
}

// The field numbers in an encoded message, as a decoder walks its tags
static std::set<uint32_t> fieldNumbers(const std::vector<unsigned char> &bytes)
{
    std::set<uint32_t> out;
    size_t o = 0;
    while (o < bytes.size()) {
        uint32_t tag{0};
        int nb = bsx::decode_varint(tag, bytes.data() + o, bytes.size() - o);
        munit_assert_int(nb, >, 0);
        o += nb;
        out.insert(tag >> 3);
        if ((tag & 7) == 0) {
            int64_t value{0};
            nb = bsx::decode_varint(value, bytes.data() + o, bytes.size() - o);
            munit_assert_int(nb, >, 0);
            o += nb;
        } else {
            munit_assert_int(tag & 7, ==, 2);
            uint32_t size{0};
            nb = bsx::decode_varint(size, bytes.data() + o, bytes.size() - o);
            munit_assert_int(nb, >, 0);
            o += nb + size;
        }
    }
    munit_assert_size(o, ==, bytes.size());
    return out;
}

MunitResult test_core_tokens(const MunitParameter params[], void *data)
{
    bsx::npb::Handshake handshake;
    handshake.version = MBSX_PROTOCOL_VERSION;
    handshake.core_tokens = 123456789012;
    std::vector<unsigned char> bytes;
    munit_assert(0 == handshake.to_bytes(bytes));
    bsx::npb::Handshake read_handshake;
    munit_assert(0 == read_handshake.from_bytes(bytes.data(), bytes.size()));
    munit_assert_int64(read_handshake.core_tokens, ==, 123456789012);
    munit_assert(fieldNumbers(bytes).count(9) == 1);

    // The node's handshake has no balance, so no field 9 for an older glue to refuse
    bsx::npb::Handshake from_node;
    from_node.version = MBSX_PROTOCOL_VERSION;
    munit_assert(0 == from_node.to_bytes(bytes));
    const std::set<uint32_t> sent = fieldNumbers(bytes);
    munit_assert(sent.count(9) == 0);
    munit_assert(sent.count(8) == 1);
    bsx::npb::Handshake read_node;
    munit_assert(0 == read_node.from_bytes(bytes.data(), bytes.size()));
    munit_assert_int64(read_node.core_tokens, ==, 0);

    bsx::npb::CoreTokens tokens;
    tokens.balance = 5000000000;
    munit_assert_int(tokens.messageType(), ==, bsx::npb::GLUE_CORE_TOKENS);
    munit_assert(0 == tokens.to_bytes(bytes));
    bsx::npb::CoreTokens read_tokens;
    munit_assert(0 == read_tokens.from_bytes(bytes.data(), bytes.size()));
    munit_assert_int64(read_tokens.balance, ==, 5000000000);

    bsx::npb::KeepAlive keepalive;
    keepalive.handshake_required = 1;
    munit_assert_int(keepalive.messageType(), ==, bsx::npb::GLUE_KEEPALIVE);
    munit_assert(0 == keepalive.to_bytes(bytes));
    bsx::npb::KeepAlive read_keepalive;
    munit_assert(0 == read_keepalive.from_bytes(bytes.data(), bytes.size()));
    munit_assert_int(read_keepalive.handshake_required, ==, 1);

    // Each fee laid out as its fee output would be, then the tokens
    bsx::npb::CoreTokenFee fee;
    fee.fee.payer = bsx::npb::FEE_PARTY_APP;
    fee.fee.lock = bsx::npb::FEE_LOCK_A;
    fee.fee.coin = 3;
    fee.fee.address = "ltc1qfee";
    fee.fee.amount = 150000;
    fee.fee.desc = "platform";
    fee.tokens = 2000000;
    std::vector<unsigned char> packed, as_output;
    munit_assert(0 == bsx::npb::packCoreTokenFees(packed, {fee, fee}));
    munit_assert(0 == bsx::npb::packFeeOutputs(as_output, {fee.fee}));
    munit_assert(std::equal(as_output.begin(), as_output.end(), packed.begin()));
    std::vector<bsx::npb::CoreTokenFee> fees;
    munit_assert(0 == bsx::npb::unpackCoreTokenFees(fees, packed));
    munit_assert_size(fees.size(), ==, 2);
    munit_assert_string_equal(fees[1].fee.address.c_str(), "ltc1qfee");
    munit_assert_int64(fees[1].fee.amount, ==, 150000);
    munit_assert_string_equal(fees[1].fee.desc.c_str(), "platform");
    munit_assert_int64(fees[1].tokens, ==, 2000000);

    // A fee output alone, without its tokens, or one with no address, is refused
    munit_assert(0 != bsx::npb::unpackCoreTokenFees(fees, as_output));
    bsx::npb::CoreTokenFee no_address = fee;
    no_address.fee.address.clear();
    munit_assert(0 == bsx::npb::packCoreTokenFees(packed, {no_address}));
    munit_assert(0 != bsx::npb::unpackCoreTokenFees(fees, packed));

    munit_assert(0 == bsx::npb::packCoreTokenFees(packed, {fee}));
    bsx::npb::PrivateOffer private_offer;
    private_offer.core_token_fees = packed;
    munit_assert(0 == private_offer.to_bytes(bytes));
    bsx::npb::PrivateOffer read_private;
    munit_assert(0 == read_private.from_bytes(bytes.data(), bytes.size()));
    munit_assert(read_private.core_token_fees == packed);
    bsx::npb::BridgedOffer bridged_offer;
    bridged_offer.core_token_fees = packed;
    munit_assert(0 == bridged_offer.to_bytes(bytes));
    bsx::npb::BridgedOffer read_bridged;
    munit_assert(0 == read_bridged.from_bytes(bytes.data(), bytes.size()));
    munit_assert(read_bridged.core_token_fees == packed);
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"core_tokens", test_core_tokens, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"non_protobuf", test_non_protobuf, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"coin_prices", test_coin_prices, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"int64_fields", test_int64_fields, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"ownership_proof_fields", test_ownership_proof_fields, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"server_settings", test_server_settings, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"fee_rules", test_fee_rules, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"offer_limits_wire", test_offer_limits_wire, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"referrer_wire", test_referrer_wire, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"fee_outputs", test_fee_outputs, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"bridged_offer", test_bridged_offer, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"private_offer_and_accepts", test_private_offer_and_accepts, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"provider_contexts", test_provider_contexts, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"swap_lock_sigs", test_swap_lock_sigs, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"swap_sign_kal_sig", test_swap_sign_kal_sig, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"header_root", test_header_root, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"offers_estimate", test_offers_estimate, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"swap_recovery", test_swap_recovery, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"payload_id", test_payload_id, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_non_protobuf_tests() { return tests; }
