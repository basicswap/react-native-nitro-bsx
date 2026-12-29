/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "fake_nostr_relay.h"
#include "network/nostr_event.h"
#include "network/nostr_relay.h"
#include "network/nostr_transport.h"
#include "util/random.h"
#include "util/str.h"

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
    bsx::nostr::Relay relay(fake.url(), std::make_shared<bsx::TimeKeeper>());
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
    bsx::nostr::Relay relay(fake.url(), std::make_shared<bsx::TimeKeeper>());
    munit_assert_int(0, ==, relay.subscribe("s", KIND_FILTER));
    munit_assert_int(0, ==, relay.connect());
    munit_assert_true(
        waitFor([&] { return fake.connections() == 1 && countReqs(fake, "s") == 1; }));

    fake.dropClients();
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
    bsx::nostr::Relay relay(fake.url(), std::make_shared<bsx::TimeKeeper>());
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

static MunitResult test_nostr_relay_silent(const MunitParameter params[], void *data)
{
    using bsx::nostr::Relay;
    FakeNostrRelay fake;
    auto time = std::make_shared<bsx::TimeKeeper>();
    time->m_mocktime_set = true;
    time->m_mocktime = 1000000;
    Relay relay(fake.url(), time);
    // Longer than the listener waits for data before it looks at the time
    const auto advance = [&](int64_t seconds) {
        time->m_mocktime += seconds;
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    };

    munit_assert_int(0, ==, relay.connect());
    advance(Relay::PING_SILENT_SECONDS);
    munit_assert_int(0, ==, fake.pings());
    advance(1);
    munit_assert_int(1, ==, fake.pings());
    advance(Relay::PING_TIMEOUT_SECONDS + 1);
    munit_assert_true(relay.isConnected());
    munit_assert_int(1, ==, fake.pings());

    fake.ignorePings();
    advance(Relay::PING_SILENT_SECONDS);
    munit_assert_int(2, ==, fake.pings());
    fake.sendRaw("anything");
    advance(0);
    advance(Relay::PING_TIMEOUT_SECONDS + 1);
    munit_assert_true(relay.isConnected());
    advance(Relay::PING_SILENT_SECONDS);
    munit_assert_int(3, ==, fake.pings());
    advance(Relay::PING_TIMEOUT_SECONDS);
    munit_assert_true(relay.isConnected());
    munit_assert_int(3, ==, fake.pings());
    advance(1);
    munit_assert_false(relay.isConnected());

    munit_assert_int(0, ==, relay.connect());
    advance(0);
    munit_assert_true(relay.isConnected());
    munit_assert_int(2, ==, fake.connections());
    munit_assert_int(3, ==, fake.pings());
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

namespace {

std::vector<unsigned char> randomMessage(size_t len)
{
    std::vector<unsigned char> msg(len);
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(msg.data(), msg.size()));
    return msg;
}

bsx::secure_bytes keyBytes(const unsigned char *seckey)
{
    return bsx::secure_bytes(seckey, seckey + 32);
}

struct Party {
    unsigned char seckey[32];
    std::string pubkey;
    std::unique_ptr<bsx::nostr::NostrTransport> transport;
};

void makeParties(const secp256k1_context *ctx, Party &app, Party &glue,
                 const std::vector<std::string> &relays)
{
    for (Party *party : {&app, &glue}) {
        randomKey(ctx, party->seckey);
        munit_assert_int(0, ==, bsx::nostr::xonlyPubkey(party->pubkey, ctx, party->seckey));
        party->transport =
            std::make_unique<bsx::nostr::NostrTransport>(ctx, std::make_shared<bsx::TimeKeeper>());
    }
    for (auto [self, peer] : {std::pair{&app, &glue}, std::pair{&glue, &app}}) {
        bsx::nostr::TransportOptions options;
        options.relays = relays;
        options.seckey = keyBytes(self->seckey);
        options.peer_pubkey = peer->pubkey;
        munit_assert_int(0, ==, self->transport->configure(options));
        munit_assert_int(0, ==, self->transport->connect());
    }
    munit_assert_true(
        waitFor([&] { return app.transport->isConnected() && glue.transport->isConnected(); }));
}

} // namespace

static MunitResult test_nostr_parts(const MunitParameter params[], void *data)
{
    const std::vector<unsigned char> msg = randomMessage(70000);
    std::vector<std::vector<unsigned char>> parts;
    munit_assert_int(0, ==, bsx::nostr::splitMessage(parts, msg.data(), msg.size(), 32000, 200000));
    munit_assert_size(parts.size(), ==, 3);
    munit_assert_size(parts[2].size(), ==, bsx::nostr::PART_HEADER_SIZE + 70000 - 64000);
    munit_assert_int(1, ==, bsx::nostr::splitMessage(parts, msg.data(), msg.size(), 32000, 60000));
    munit_assert_int(0, ==, bsx::nostr::splitMessage(parts, msg.data(), msg.size(), 32000, 200000));

    bsx::nostr::PartAssembler assembler;
    std::vector<std::vector<unsigned char>> complete;
    munit_assert_int(0, ==, assembler.add(parts[2], 100, complete));
    munit_assert_int(0, ==, assembler.add(parts[0], 100, complete));
    munit_assert_int(0, ==, assembler.add(parts[0], 100, complete));
    munit_assert_size(complete.size(), ==, 0);
    munit_assert_int(0, ==, assembler.add(parts[1], 100, complete));
    munit_assert_size(complete.size(), ==, 1);
    munit_assert_true(complete[0] == msg);
    // A late part alone delivers nothing; a whole resend is delivered again
    munit_assert_int(0, ==, assembler.add(parts[1], 100, complete));
    munit_assert_size(complete.size(), ==, 1);
    munit_assert_int(0, ==, assembler.add(parts[0], 100, complete));
    munit_assert_int(0, ==, assembler.add(parts[2], 100, complete));
    munit_assert_size(complete.size(), ==, 2);
    munit_assert_true(complete[1] == msg);

    std::vector<unsigned char> corrupt = randomMessage(40000);
    munit_assert_int(
        0, ==, bsx::nostr::splitMessage(parts, corrupt.data(), corrupt.size(), 32000, 200000));
    parts[1].back() ^= 1;
    munit_assert_int(0, ==, assembler.add(parts[0], 100, complete));
    munit_assert_int(1, ==, assembler.add(parts[1], 100, complete));
    munit_assert_size(complete.size(), ==, 2);

    std::vector<unsigned char> bad = parts[0];
    bad[0] = 2;
    munit_assert_int(1, ==, assembler.add(bad, 100, complete));
    bad = parts[0];
    bad[1] = bad[2];
    munit_assert_int(1, ==, assembler.add(bad, 100, complete));
    munit_assert_int(1, ==, assembler.add(std::vector<unsigned char>(19, 1), 100, complete));

    munit_assert_int(
        0, ==, bsx::nostr::splitMessage(parts, corrupt.data(), corrupt.size(), 32000, 200000));
    munit_assert_int(0, ==, assembler.add(parts[0], 100, complete));
    munit_assert_size(assembler.pending(), ==, 1);
    assembler.expire(100 + assembler.m_timeout_seconds + 1);
    munit_assert_size(assembler.pending(), ==, 0);
    return MUNIT_OK;
}

static MunitResult test_nostr_transport_round_trip(const MunitParameter params[], void *data)
{
    Ctx c;
    FakeNostrRelay fake;
    Party app, glue;
    makeParties(c.ctx, app, glue, {fake.url()});

    const std::vector<unsigned char> small = randomMessage(300);
    const std::vector<unsigned char> large = randomMessage(100000);
    munit_assert_int(0, ==, app.transport->send(small));
    munit_assert_int(0, ==, glue.transport->send(large));

    std::vector<unsigned char> got;
    munit_assert_true(waitFor([&] { return glue.transport->popReceived(got); }));
    munit_assert_true(got == small);
    munit_assert_true(waitFor([&] { return app.transport->popReceived(got); }));
    munit_assert_true(got == large);
    munit_assert_false(app.transport->popReceived(got));
    munit_assert_false(glue.transport->popReceived(got));

    // Signed by another key: refused whichever relay hands it over
    unsigned char other[32];
    randomKey(c.ctx, other);
    std::vector<std::vector<unsigned char>> parts;
    munit_assert_int(0, ==,
                     bsx::nostr::splitMessage(parts, small.data(), small.size(), 32000, 200000));
    bsx::nostr::Event forged;
    forged.created_at = 1700000000;
    forged.kind = bsx::nostr::EVENT_KIND;
    forged.tags = {{"p", app.pubkey}, {"t", bsx::nostr::GLUE_TAG}};
    forged.content = "AA==";
    unsigned char aux[32] = {};
    munit_assert_int(0, ==, bsx::nostr::sign(forged, c.ctx, other, aux));
    fake.sendRaw(nlohmann::json::array({"EVENT", "mbsx", bsx::nostr::toJson(forged)}).dump());
    munit_assert_false(waitFor([&] { return app.transport->popReceived(got); }, 300));

    app.transport->finalise();
    glue.transport->finalise();
    munit_assert_false(app.transport->isConnected());
    munit_assert_int(1, ==, app.transport->send(small));
    return MUNIT_OK;
}

static MunitResult test_nostr_transport_dedupes(const MunitParameter params[], void *data)
{
    Ctx c;
    FakeNostrRelay one, two;
    Party app, glue;
    makeParties(c.ctx, app, glue, {one.url(), two.url()});
    munit_assert_true(waitFor([&] { return one.connections() == 2 && two.connections() == 2; }));

    const std::vector<unsigned char> msg = randomMessage(50000);
    munit_assert_int(0, ==, app.transport->send(msg));
    std::vector<unsigned char> got;
    munit_assert_true(waitFor([&] { return glue.transport->popReceived(got); }));
    munit_assert_true(got == msg);
    munit_assert_false(waitFor([&] { return glue.transport->popReceived(got); }, 300));
    return MUNIT_OK;
}

static int idZeroBits(const std::string &id_hex)
{
    std::vector<unsigned char> id;
    munit_assert_int(0, ==, bsx::decode_hex(id, id_hex));
    return bsx::nostr::leadingZeroBits(id.data(), id.size());
}

static MunitResult test_nostr_mine_pow(const MunitParameter params[], void *data)
{
    Ctx c;
    unsigned char seckey[32];
    randomKey(c.ctx, seckey);
    bsx::nostr::Event event;
    munit_assert_int(0, ==, bsx::nostr::xonlyPubkey(event.pubkey, c.ctx, seckey));
    event.created_at = 1700000000;
    event.kind = bsx::nostr::EVENT_KIND;
    event.tags = {{"p", std::string(64, 'a')}, {"t", bsx::nostr::GLUE_TAG}};
    event.content = "AA==";
    const std::atomic<bool> keep_going{true};
    munit_assert_int(0, ==, bsx::nostr::minePow(event, 12, keep_going));
    munit_assert_size(event.tags.size(), ==, 3);
    munit_assert_true(event.tags.back().size() == 3 && event.tags.back()[0] == "nonce" &&
                      event.tags.back()[2] == "12");
    unsigned char aux[32] = {};
    munit_assert_int(0, ==, bsx::nostr::sign(event, c.ctx, seckey, aux));
    munit_assert_true(bsx::nostr::verify(event, c.ctx));
    munit_assert_int(idZeroBits(event.id), >=, 12);

    munit_assert_int(1, ==, bsx::nostr::minePow(event, 12, keep_going));
    bsx::nostr::Event stopped = event;
    stopped.tags.pop_back();
    const std::atomic<bool> stop{false};
    munit_assert_int(1, ==, bsx::nostr::minePow(stopped, 12, stop));
    munit_assert_size(stopped.tags.size(), ==, 2);

    const unsigned char bytes[] = {0x00, 0x10, 0xff};
    munit_assert_int(11, ==, bsx::nostr::leadingZeroBits(bytes, sizeof(bytes)));
    return MUNIT_OK;
}

static MunitResult test_nostr_transport_handshake_pow(const MunitParameter params[], void *data)
{
    Ctx c;
    FakeNostrRelay fake;
    Party app, glue;
    makeParties(c.ctx, app, glue, {fake.url()});
    auto powInfo = [&](const unsigned char *seckey, int64_t created_at, const std::string &bits) {
        bsx::nostr::Event info;
        info.created_at = created_at;
        info.kind = bsx::nostr::POW_INFO_KIND;
        info.tags = {{"d", bsx::nostr::POW_INFO_TAG}, {"pow", bits}};
        unsigned char aux[32] = {};
        munit_assert_int(0, ==, bsx::nostr::sign(info, c.ctx, seckey, aux));
        fake.sendRaw(nlohmann::json::array({"EVENT", "mbsx", bsx::nostr::toJson(info)}).dump());
    };
    auto needs = [&](int bits, int millis = 5000) {
        return waitFor(
            [&] {
                app.transport->hasReceived();
                return app.transport->requiredPow() == bits;
            },
            millis);
    };

    powInfo(glue.seckey, 1700000000, "10");
    munit_assert_true(needs(10));
    unsigned char other[32];
    randomKey(c.ctx, other);
    powInfo(other, 1700000100, "0");
    powInfo(glue.seckey, 1699999999, "0");
    munit_assert_false(needs(0, 300));

    const std::vector<unsigned char> msg = randomMessage(300);
    munit_assert_int(0, ==, app.transport->sendHandshake(msg));
    std::vector<unsigned char> got;
    munit_assert_true(waitFor([&] { return glue.transport->popReceived(got); }));
    munit_assert_true(got == msg);
    munit_assert_int(0, ==, app.transport->send(msg));
    munit_assert_true(waitFor([&] { return glue.transport->popReceived(got); }));
    std::vector<int> committed;
    for (const auto &text : fake.received()) {
        const nlohmann::json j = nlohmann::json::parse(text);
        if (j[0] != "EVENT" || j[1]["pubkey"] != app.pubkey) {
            continue;
        }
        bsx::nostr::Event event;
        std::string str_error;
        munit_assert_int(0, ==, bsx::nostr::fromJson(event, j[1], str_error));
        int bits = 0;
        for (const auto &tag : event.tags) {
            if (tag.size() == 3 && tag[0] == "nonce") {
                bits = std::stoi(tag[2]);
                munit_assert_int(idZeroBits(event.id), >=, bits);
            }
        }
        committed.push_back(bits);
    }
    munit_assert_true((committed == std::vector<int>{10, 0}));

    powInfo(glue.seckey, 1700000200, "25");
    munit_assert_true(needs(25));
    munit_assert_int(1, ==, app.transport->sendHandshake(msg));
    powInfo(glue.seckey, 1700000300, "0");
    munit_assert_true(needs(0));
    munit_assert_int(0, ==, app.transport->sendHandshake(msg));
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
    {(char *)"nostr_relay_silent", test_nostr_relay_silent, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"nostr_relay_ignores_malformed", test_nostr_relay_ignores_malformed, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"nostr_parts", test_nostr_parts, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"nostr_transport_round_trip", test_nostr_transport_round_trip, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"nostr_transport_dedupes", test_nostr_transport_dedupes, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"nostr_mine_pow", test_nostr_mine_pow, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"nostr_transport_handshake_pow", test_nostr_transport_handshake_pow, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_nostr_tests() { return tests; }
