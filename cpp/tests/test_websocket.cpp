/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "network/websocket.h"
#include "util/str.h"

#include <string.h>
#include <string>
#include <vector>

using namespace bsx::ws;

static std::vector<unsigned char> from_hex(const std::string &str)
{
    std::vector<unsigned char> v;
    munit_assert(0 == bsx::decode_hex(v, str));
    return v;
}

// The key, accept value and masked frame bytes are RFC 6455's own examples.
static const unsigned char RFC_KEY[16] = {'t', 'h', 'e', ' ', 's', 'a', 'm', 'p',
                                          'l', 'e', ' ', 'n', 'o', 'n', 'c', 'e'};
static const char *RFC_ACCEPT = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

MunitResult test_ws_handshake(const MunitParameter params[], void *data)
{
    const std::string accept = acceptForKey(RFC_KEY);
    munit_assert_string_equal(accept.c_str(), RFC_ACCEPT);

    const std::string request = buildUpgradeRequest("glue.example", 9002, "/", RFC_KEY);
    munit_assert(request.find("GET / HTTP/1.1\r\n") == 0);
    munit_assert(request.find("Host: glue.example:9002\r\n") != std::string::npos);
    munit_assert(request.find("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n") !=
                 std::string::npos);
    munit_assert(request.find("Sec-WebSocket-Version: 13\r\n") != std::string::npos);
    munit_assert(request.rfind("\r\n\r\n") == request.size() - 4);

    return MUNIT_OK;
}

MunitResult test_ws_upgrade_response(const MunitParameter params[], void *data)
{
    const std::string good = "HTTP/1.1 101 Switching Protocols\r\n"
                             "Upgrade: websocket\r\n"
                             "Connection: Upgrade\r\n"
                             "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
                             "\r\n";
    size_t consumed{0};
    munit_assert_int(0, ==,
                     checkUpgradeResponse((const unsigned char *)good.data(), good.size(), consumed,
                                          RFC_ACCEPT));
    munit_assert_size(consumed, ==, good.size());

    // Bytes past the head are the first frames and must not be consumed.
    const std::string trailing = good + "\x81\x05Hello";
    munit_assert_int(0, ==,
                     checkUpgradeResponse((const unsigned char *)trailing.data(), trailing.size(),
                                          consumed, RFC_ACCEPT));
    munit_assert_size(consumed, ==, good.size());

    // Header names are case-insensitive; a missing reason phrase is legal.
    const std::string odd =
        "HTTP/1.1 101\r\nSEC-WEBSOCKET-ACCEPT:s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    munit_assert_int(
        0, ==,
        checkUpgradeResponse((const unsigned char *)odd.data(), odd.size(), consumed, RFC_ACCEPT));

    munit_assert_int(
        1, ==, checkUpgradeResponse((const unsigned char *)good.data(), 20, consumed, RFC_ACCEPT));

    const std::string bad_accept = "HTTP/1.1 101 Switching Protocols\r\n"
                                   "Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n";
    munit_assert_int(-1, ==,
                     checkUpgradeResponse((const unsigned char *)bad_accept.data(),
                                          bad_accept.size(), consumed, RFC_ACCEPT));

    const std::string refused = "HTTP/1.1 400 Bad Request\r\n\r\n";
    munit_assert_int(-1, ==,
                     checkUpgradeResponse((const unsigned char *)refused.data(), refused.size(),
                                          consumed, RFC_ACCEPT));

    return MUNIT_OK;
}

MunitResult test_ws_parse_frame(const MunitParameter params[], void *data)
{
    int opcode;
    bool fin;
    std::vector<unsigned char> payload;

    const auto unmasked = from_hex("810548656c6c6f");
    munit_assert_int(7, ==, parseFrame(unmasked.data(), unmasked.size(), opcode, fin, payload));
    munit_assert_int(opcode, ==, Opcodes::TEXT);
    munit_assert(fin);
    munit_assert(payload == std::vector<unsigned char>({'H', 'e', 'l', 'l', 'o'}));

    payload.clear();
    const auto masked = from_hex("818537fa213d7f9f4d5158");
    munit_assert_int(11, ==, parseFrame(masked.data(), masked.size(), opcode, fin, payload));
    munit_assert_int(opcode, ==, Opcodes::TEXT);
    munit_assert(payload == std::vector<unsigned char>({'H', 'e', 'l', 'l', 'o'}));

    // Every prefix of a valid frame asks for more data.
    for (size_t i = 0; i < masked.size(); ++i) {
        payload.clear();
        munit_assert_int(0, ==, parseFrame(masked.data(), i, opcode, fin, payload));
    }

    payload.clear();
    const auto ping = from_hex("890548656c6c6f");
    munit_assert_int(7, ==, parseFrame(ping.data(), ping.size(), opcode, fin, payload));
    munit_assert_int(opcode, ==, Opcodes::PING);

    // 16 and 64 bit payload lengths.
    std::vector<unsigned char> medium = from_hex("827e0100");
    medium.resize(medium.size() + 256, 0xAB);
    payload.clear();
    munit_assert_int((int)medium.size(), ==,
                     parseFrame(medium.data(), medium.size(), opcode, fin, payload));
    munit_assert_size(payload.size(), ==, 256);

    std::vector<unsigned char> large = from_hex("827f0000000000010000");
    large.resize(large.size() + 65536, 0xCD);
    payload.clear();
    munit_assert_int((int)large.size(), ==,
                     parseFrame(large.data(), large.size(), opcode, fin, payload));
    munit_assert_size(payload.size(), ==, 65536);

    payload.clear();
    const auto rsv = from_hex("910548656c6c6f");
    munit_assert_int(-1, ==, parseFrame(rsv.data(), rsv.size(), opcode, fin, payload));
    const auto five = from_hex("8105");
    munit_assert_int(0, ==, parseFrame(five.data(), five.size(), opcode, fin, payload, 5));
    munit_assert_int(-1, ==, parseFrame(five.data(), five.size(), opcode, fin, payload, 4));

    // A control frame cannot be fragmented.
    payload.clear();
    const auto split_ping = from_hex("090148");
    munit_assert_int(-1, ==,
                     parseFrame(split_ping.data(), split_ping.size(), opcode, fin, payload));

    return MUNIT_OK;
}

MunitResult test_ws_build_frame(const MunitParameter params[], void *data)
{
    // Building with the RFC's mask must reproduce its masked frame exactly.
    const unsigned char mask[4] = {0x37, 0xfa, 0x21, 0x3d};
    std::vector<unsigned char> out;
    munit_assert_int(0, ==,
                     buildFrame(out, Opcodes::TEXT, (const unsigned char *)"Hello", 5, mask));
    munit_assert(out == from_hex("818537fa213d7f9f4d5158"));

    // Round trip a 16 bit length binary frame.
    std::vector<unsigned char> body(300, 0x42);
    munit_assert_int(0, ==, buildFrame(out, Opcodes::BINARY, body.data(), body.size(), mask));
    int opcode;
    bool fin;
    std::vector<unsigned char> payload;
    munit_assert_int((int)out.size(), ==, parseFrame(out.data(), out.size(), opcode, fin, payload));
    munit_assert_int(opcode, ==, Opcodes::BINARY);
    munit_assert(fin);
    munit_assert(payload == body);

    munit_assert_int(1, ==, buildFrame(out, Opcodes::PING, body.data(), body.size(), mask));

    return MUNIT_OK;
}

MunitResult test_ws_assembler(const MunitParameter params[], void *data)
{
    // A fragmented message with a ping between the fragments: the ping is
    // delivered at its arrival position, before the message completes.
    const auto stream = from_hex("010348656c"
                                 "8900"
                                 "80026c6f");
    MessageAssembler assembler;
    munit_assert_int(0, ==, assembler.feed(stream.data(), stream.size()));

    int opcode;
    std::vector<unsigned char> payload;
    munit_assert(assembler.next(opcode, payload));
    munit_assert_int(opcode, ==, Opcodes::PING);
    munit_assert_size(payload.size(), ==, 0);
    munit_assert(assembler.next(opcode, payload));
    munit_assert_int(opcode, ==, Opcodes::TEXT);
    munit_assert(payload == std::vector<unsigned char>({'H', 'e', 'l', 'l', 'o'}));
    munit_assert(!assembler.next(opcode, payload));

    // Byte at a time arrival assembles the same message.
    MessageAssembler dribble;
    for (const auto b : stream) {
        munit_assert_int(0, ==, dribble.feed(&b, 1));
    }
    munit_assert(dribble.next(opcode, payload));
    munit_assert_int(opcode, ==, Opcodes::PING);
    munit_assert(dribble.next(opcode, payload));
    munit_assert(payload == std::vector<unsigned char>({'H', 'e', 'l', 'l', 'o'}));

    // A continuation with no message open is a protocol error.
    MessageAssembler bad;
    const auto orphan = from_hex("80026c6f");
    munit_assert_int(1, ==, bad.feed(orphan.data(), orphan.size()));

    // A new data frame while a message is open is one too.
    MessageAssembler interleaved;
    const auto overlap = from_hex("010348656c"
                                  "810548656c6c6f");
    munit_assert_int(1, ==, interleaved.feed(overlap.data(), overlap.size()));

    MessageAssembler tiny;
    tiny.m_max_message_size = 4;
    const auto hello = from_hex("810548656c6c6f");
    munit_assert_int(1, ==, tiny.feed(hello.data(), hello.size()));

    // An oversized frame is refused from its header, before its payload is buffered.
    MessageAssembler huge;
    const auto huge_head = from_hex("827f0000000010000000");
    munit_assert_int(1, ==, huge.feed(huge_head.data(), huge_head.size()));
    MessageAssembler bridge;
    bridge.m_max_message_size = 200000;
    const auto mib_head = from_hex("827f0000000000100000");
    munit_assert_int(1, ==, bridge.feed(mib_head.data(), mib_head.size()));

    // Continuations get what is left of the limit.
    MessageAssembler fragmented;
    fragmented.m_max_message_size = 8;
    const auto first = from_hex("010548656c6c6f");
    munit_assert_int(0, ==, fragmented.feed(first.data(), first.size()));
    const auto over = from_hex("8004");
    munit_assert_int(1, ==, fragmented.feed(over.data(), over.size()));
    MessageAssembler exact;
    exact.m_max_message_size = 8;
    const auto whole = from_hex("010548656c6c6f"
                                "8003212121");
    munit_assert_int(0, ==, exact.feed(whole.data(), whole.size()));
    munit_assert(exact.next(opcode, payload));
    munit_assert_size(payload.size(), ==, 8);

    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"ws_handshake", test_ws_handshake, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"ws_upgrade_response", test_ws_upgrade_response, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"ws_parse_frame", test_ws_parse_frame, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"ws_build_frame", test_ws_build_frame, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"ws_assembler", test_ws_assembler, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_websocket_tests() { return tests; }
