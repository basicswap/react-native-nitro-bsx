/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "fake_nostr_relay.h"
#include "network/nostr_event.h"
#include "network/nostr_relay.h"
#include "util/random.h"

#include <chrono>
#include <secp256k1.h>
#include <thread>

namespace {

struct Ctx {
    secp256k1_context *ctx;
    Ctx() : ctx(secp256k1_context_create(SECP256K1_CONTEXT_NONE))
    {
        unsigned char seed[32];
        munit_assert_int(0, ==, bsx::get_strong_random_bytes(seed, sizeof(seed)));
        munit_assert_true(secp256k1_context_randomize(ctx, seed));
    }
    ~Ctx() { secp256k1_context_destroy(ctx); }
};

void randomKey(const secp256k1_context *ctx, unsigned char *seckey)
{
    do {
        munit_assert_int(0, ==, bsx::get_strong_random_bytes(seckey, 32));
    } while (!secp256k1_ec_seckey_verify(ctx, seckey));
}

bsx::nostr::Event signedEvent(const secp256k1_context *ctx, const unsigned char *seckey)
{
    bsx::nostr::Event event;
    event.created_at = 1700000000;
    event.kind = 4859;
    event.tags = {{"p", std::string(64, 'a')}, {"t", "mbsx"}};
    event.content = "AAEC/w==";
    unsigned char aux[32];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(aux, sizeof(aux)));
    munit_assert_int(0, ==, bsx::nostr::sign(event, ctx, seckey, aux));
    return event;
}

template <typename F> bool waitFor(F done, int millis = 5000)
{
    const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(millis);
    while (std::chrono::steady_clock::now() < end) {
        if (done()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return done();
}

size_t countReqs(FakeNostrRelay &fake, const std::string &sub_id)
{
    size_t count = 0;
    for (const std::string &text : fake.received()) {
        const nlohmann::json j = nlohmann::json::parse(text, nullptr, false);
        count += j.is_array() && j.size() >= 2 && j[0] == "REQ" && j[1] == sub_id;
    }
    return count;
}

const nlohmann::json KIND_FILTER = nlohmann::json::parse(R"([{"kinds":[4859]}])");

} // namespace

static MunitResult test_nostr_relay_url(const MunitParameter params[], void *data)
{
    std::string host, path, error;
    uint16_t port{0};
    bool use_ssl{false};
    munit_assert_int(
        0, ==, bsx::nostr::parseRelayUrl("wss://relay.damus.io", host, port, path, use_ssl, error));
    munit_assert_string_equal(host.c_str(), "relay.damus.io");
    munit_assert_int(port, ==, 443);
    munit_assert_string_equal(path.c_str(), "/");
    munit_assert_true(use_ssl);

    munit_assert_int(
        0, ==,
        bsx::nostr::parseRelayUrl("ws://127.0.0.1:7000/sub", host, port, path, use_ssl, error));
    munit_assert_string_equal(host.c_str(), "127.0.0.1");
    munit_assert_int(port, ==, 7000);
    munit_assert_string_equal(path.c_str(), "/sub");
    munit_assert_false(use_ssl);

    munit_assert_int(0, ==,
                     bsx::nostr::parseRelayUrl("wss://[::1]", host, port, path, use_ssl, error));
    munit_assert_string_equal(host.c_str(), "::1");
    munit_assert_int(port, ==, 443);

    munit_assert_int(
        1, ==,
        bsx::nostr::parseRelayUrl("https://relay.damus.io", host, port, path, use_ssl, error));
    munit_assert_int(1, ==,
                     bsx::nostr::parseRelayUrl("relay.damus.io", host, port, path, use_ssl, error));
    return MUNIT_OK;
}

static MunitResult test_nostr_relay_round_trip(const MunitParameter params[], void *data)
{
    Ctx c;
    unsigned char seckey[32];
    randomKey(c.ctx, seckey);
    FakeNostrRelay fake;
    bsx::nostr::Relay relay(fake.url());
    munit_assert_int(0, ==, relay.subscribe("s", KIND_FILTER));
    munit_assert_int(0, ==, relay.connect());
    munit_assert_true(relay.isConnected());
    munit_assert_true(waitFor([&] { return countReqs(fake, "s") == 1; }));

    const bsx::nostr::Event event = signedEvent(c.ctx, seckey);
    munit_assert_int(0, ==, relay.publish(event));
    bsx::nostr::OkResult ok;
    munit_assert_true(waitFor([&] { return relay.popOk(ok); }));
    munit_assert_string_equal(ok.event_id.c_str(), event.id.c_str());
    munit_assert_true(ok.accepted);

    std::string sub_id;
    bsx::nostr::Event got;
    munit_assert_true(waitFor([&] { return relay.popEvent(sub_id, got); }));
    munit_assert_string_equal(sub_id.c_str(), "s");
    munit_assert_string_equal(got.id.c_str(), event.id.c_str());
    munit_assert_true(bsx::nostr::verify(got, c.ctx));

    munit_assert_int(0, ==, relay.unsubscribe("s"));
    munit_assert_true(waitFor([&] {
        const auto received = fake.received();
        return !received.empty() && received.back() == "[\"CLOSE\",\"s\"]";
    }));
    return MUNIT_OK;
}

static MunitResult test_nostr_relay_resubscribes(const MunitParameter params[], void *data)
{
    FakeNostrRelay fake;
    bsx::nostr::Relay relay(fake.url());
    munit_assert_int(0, ==, relay.subscribe("s", KIND_FILTER));
    munit_assert_int(0, ==, relay.connect());
    munit_assert_true(
        waitFor([&] { return fake.connections() == 1 && countReqs(fake, "s") == 1; }));

    fake.dropClient();
    munit_assert_true(waitFor([&] { return !relay.isConnected(); }));
    munit_assert_int(1, ==, relay.publish(bsx::nostr::Event()));

    munit_assert_int(0, ==, relay.connect());
    munit_assert_true(
        waitFor([&] { return fake.connections() == 2 && countReqs(fake, "s") == 2; }));
    return MUNIT_OK;
}

static MunitResult test_nostr_relay_ignores_malformed(const MunitParameter params[], void *data)
{
    Ctx c;
    unsigned char seckey[32];
    randomKey(c.ctx, seckey);
    FakeNostrRelay fake;
    bsx::nostr::Relay relay(fake.url());
    munit_assert_int(0, ==, relay.subscribe("s", KIND_FILTER));
    munit_assert_int(0, ==, relay.connect());
    munit_assert_true(
        waitFor([&] { return fake.connections() == 1 && countReqs(fake, "s") == 1; }));

    fake.sendRaw("not json");
    fake.sendRaw(R"(["EVENT","s",{"id":1}])");
    fake.sendRaw(R"(["EVENT","s"])");
    fake.sendRaw(R"(["OK",1,true])");
    fake.sendRaw(R"(["NOTICE","slow down"])");
    const bsx::nostr::Event event = signedEvent(c.ctx, seckey);
    munit_assert_int(0, ==, relay.publish(event));

    std::string sub_id;
    bsx::nostr::Event got;
    munit_assert_true(waitFor([&] { return relay.popEvent(sub_id, got); }));
    munit_assert_string_equal(got.id.c_str(), event.id.c_str());
    munit_assert_false(relay.popEvent(sub_id, got));
    munit_assert_true(relay.isConnected());
    return MUNIT_OK;
}

static MunitResult test_nostr_serialise(const MunitParameter params[], void *data)
{
    bsx::nostr::Event event;
    event.pubkey = "ab";
    event.created_at = 1700000000;
    event.kind = 4859;
    event.tags = {{"p", "cd"}, {"t", "mbsx"}};
    event.content = "x\"y\n";
    const std::string serialised = bsx::nostr::serialise(event);
    munit_assert_string_equal(serialised.c_str(),
                              "[0,\"ab\",1700000000,4859,[[\"p\",\"cd\"],[\"t\",\"mbsx\"]],"
                              "\"x\\\"y\\n\"]");
    return MUNIT_OK;
}

static MunitResult test_nostr_sign_verify(const MunitParameter params[], void *data)
{
    Ctx c;
    unsigned char seckey[32];
    randomKey(c.ctx, seckey);
    const bsx::nostr::Event event = signedEvent(c.ctx, seckey);

    std::string pubkey;
    munit_assert_int(0, ==, bsx::nostr::xonlyPubkey(pubkey, c.ctx, seckey));
    munit_assert_string_equal(event.pubkey.c_str(), pubkey.c_str());
    munit_assert_size(event.id.size(), ==, 64);
    munit_assert_size(event.sig.size(), ==, 128);
    munit_assert_true(bsx::nostr::verify(event, c.ctx));

    bsx::nostr::Event changed = event;
    changed.content += "A";
    munit_assert_false(bsx::nostr::verify(changed, c.ctx));
    changed = event;
    changed.tags.push_back({"t", "other"});
    munit_assert_false(bsx::nostr::verify(changed, c.ctx));
    changed = event;
    changed.sig[0] = changed.sig[0] == '0' ? '1' : '0';
    munit_assert_false(bsx::nostr::verify(changed, c.ctx));
    changed = event;
    changed.id = std::string(64, '0');
    munit_assert_false(bsx::nostr::verify(changed, c.ctx));

    // Another key's signature over the same event
    unsigned char other[32];
    randomKey(c.ctx, other);
    bsx::nostr::Event forged = signedEvent(c.ctx, other);
    forged.pubkey = event.pubkey;
    munit_assert_false(bsx::nostr::verify(forged, c.ctx));

    changed = event;
    changed.id[0] = 'A';
    munit_assert_false(bsx::nostr::verify(changed, c.ctx));
    return MUNIT_OK;
}

static MunitResult test_nostr_json(const MunitParameter params[], void *data)
{
    Ctx c;
    unsigned char seckey[32];
    randomKey(c.ctx, seckey);
    const bsx::nostr::Event event = signedEvent(c.ctx, seckey);

    bsx::nostr::Event parsed;
    std::string error;
    munit_assert_int(0, ==, bsx::nostr::fromJson(parsed, bsx::nostr::toJson(event), error));
    munit_assert_true(bsx::nostr::verify(parsed, c.ctx));
    munit_assert_string_equal(parsed.id.c_str(), event.id.c_str());

    for (const char *name : {"id", "pubkey", "created_at", "kind", "tags", "content", "sig"}) {
        nlohmann::json j = bsx::nostr::toJson(event);
        j.erase(name);
        munit_assert_int(1, ==, bsx::nostr::fromJson(parsed, j, error));
    }
    nlohmann::json j = bsx::nostr::toJson(event);
    j["kind"] = "4859";
    munit_assert_int(1, ==, bsx::nostr::fromJson(parsed, j, error));
    j = bsx::nostr::toJson(event);
    j["tags"] = {{"p", 1}};
    munit_assert_int(1, ==, bsx::nostr::fromJson(parsed, j, error));
    munit_assert_int(1, ==, bsx::nostr::fromJson(parsed, nlohmann::json::array(), error));
    return MUNIT_OK;
}

static MunitResult test_nostr_derived_key(const MunitParameter params[], void *data)
{
    Ctx c;
    unsigned char seckey[32], derived[32], pubkey33[33];
    randomKey(c.ctx, seckey);
    secp256k1_pubkey pubkey;
    size_t len = sizeof(pubkey33);
    munit_assert_true(secp256k1_ec_pubkey_create(c.ctx, &pubkey, seckey));
    munit_assert_true(
        secp256k1_ec_pubkey_serialize(c.ctx, pubkey33, &len, &pubkey, SECP256K1_EC_COMPRESSED));

    std::string from_pubkey, from_seckey, plain;
    munit_assert_int(0, ==, bsx::nostr::derivedXonlyPubkey(from_pubkey, c.ctx, pubkey33));
    munit_assert_int(0, ==, bsx::nostr::derivedSeckey(derived, c.ctx, seckey));
    munit_assert_int(0, ==, bsx::nostr::xonlyPubkey(from_seckey, c.ctx, derived));
    munit_assert_int(0, ==, bsx::nostr::xonlyPubkey(plain, c.ctx, seckey));
    munit_assert_string_equal(from_pubkey.c_str(), from_seckey.c_str());
    munit_assert_string_not_equal(from_pubkey.c_str(), plain.c_str());

    // An event the derived secret signs verifies under the key derived from the public key alone
    const bsx::nostr::Event event = signedEvent(c.ctx, derived);
    munit_assert_string_equal(event.pubkey.c_str(), from_pubkey.c_str());
    munit_assert_true(bsx::nostr::verify(event, c.ctx));
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"nostr_serialise", test_nostr_serialise, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"nostr_sign_verify", test_nostr_sign_verify, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"nostr_json", test_nostr_json, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"nostr_derived_key", test_nostr_derived_key, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"nostr_relay_url", test_nostr_relay_url, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"nostr_relay_round_trip", test_nostr_relay_round_trip, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"nostr_relay_resubscribes", test_nostr_relay_resubscribes, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"nostr_relay_ignores_malformed", test_nostr_relay_ignores_malformed, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_nostr_tests() { return tests; }
