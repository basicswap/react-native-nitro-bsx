/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "coins/btc_base/script.h"
#include "messages_npb.h"
#include "util/base58.h"
#include "util/bech32.h"
#include "util/int.h"
#include "util/json.h"
#include "util/random.h"
#include "util/str.h"
#include <cmath>
#include <stdio.h>

void test_compactsize()
{
    const static uint32_t test_vectors[][2] = {
        {0, 1},
        {1, 1},
        {127, 1},
        {128, 1},
        {252, 1},
        {253, 3},
        {2 << 9, 3},
        {(2 << 15) - 2, 3},
        {(2 << 15) - 1, 3},
        {2 << 15, 5},
        {static_cast<uint32_t>((2 << 31) - 2), 5},
        {static_cast<uint32_t>((2 << 31) - 1), 5},
    };

    munit_assert(static_cast<uint32_t>((2 << 31) - 1) == UINT32_MAX);
    unsigned char buf[16];
    uint32_t n_out;
    size_t nt = sizeof(test_vectors) / sizeof(test_vectors[0]);
    for (size_t i = 0; i < nt; i++) {
        munit_assert(test_vectors[i][1] ==
                     (uint32_t)bsx::encode_compactsize(buf, test_vectors[i][0]));
        munit_assert(test_vectors[i][1] ==
                     (uint32_t)bsx::decode_compactsize(n_out, buf, sizeof(buf)));
        munit_assert(test_vectors[i][0] == n_out);
        munit_assert(test_vectors[i][1] == (uint32_t)bsx::bytes_compactsize(test_vectors[i][0]));
    }

    const static unsigned char non_canonical[][9] = {
        {0xfd, 0xfc, 0x00},
        {0xfe, 0xff, 0xff, 0x00, 0x00},
        {0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00},
    };
    for (const auto &encoded : non_canonical) {
        munit_assert(0 == bsx::decode_compactsize(n_out, encoded, sizeof(encoded)));
    }
}

void test_varint()
{
    const static uint32_t test_vectors[][2] = {
        {0, 1},    {1, 1},     {127, 1},   {128, 2},     {253, 2},
        {8321, 2}, {16383, 2}, {16384, 3}, {2097151, 3}, {2097152, 4},
    };

    unsigned char buf[16];
    uint32_t n_out;
    size_t nt = sizeof(test_vectors) / sizeof(test_vectors[0]);
    for (size_t i = 0; i < nt; i++) {
        munit_assert(test_vectors[i][1] == (uint32_t)bsx::encode_varint(buf, test_vectors[i][0]));
        munit_assert(test_vectors[i][1] == (uint32_t)bsx::decode_varint(n_out, buf, sizeof(buf)));
        munit_assert(test_vectors[i][0] == n_out);
    }

    // Past four bytes, where a value assembled in 32 bits would wrap
    const static int64_t test_vectors_64[][2] = {
        {268435455, 4},   {268435456, 5},      {9650000000, 5},        {34359738367, 5},
        {34359738368, 6}, {10432125000000, 7}, {72057594037927935, 8},
    };

    std::vector<unsigned char> vec_buf;
    int64_t i_out;
    nt = sizeof(test_vectors_64) / sizeof(test_vectors_64[0]);
    for (size_t i = 0; i < nt; i++) {
        vec_buf.clear();
        munit_assert(test_vectors_64[i][1] ==
                     bsx::npb::push_varint(vec_buf, test_vectors_64[i][0]));
        munit_assert(test_vectors_64[i][1] ==
                     bsx::decode_varint(i_out, vec_buf.data(), vec_buf.size()));
        munit_assert(test_vectors_64[i][0] == i_out);
    }
}

void test_script()
{
    static const int64_t values[] = {0,
                                     1,
                                     -2,
                                     127,
                                     128,
                                     -255,
                                     256,
                                     (1LL << 15) - 1,
                                     -(1LL << 16),
                                     (1LL << 24) - 1,
                                     (1LL << 31),
                                     1 - (1LL << 32),
                                     1LL << 40};

    for (const auto value : values) {
        std::vector<unsigned char> data;
        int rv = bsx::btc_base::push_script_num(data, value);
        munit_assert(rv > 0);
        munit_assert(rv == (int)data.size());

        int64_t value_out;
        int rvd = bsx::btc_base::decode_script_num(value_out, data.data(), data.size());
        munit_assert(rvd == rv);
        munit_assert(value_out == value);
    }
}

void test_base58()
{
    std::vector<unsigned char> v_a, v_b;
    munit_assert(0 == bsx::decode_hex(v_a, "00eb15231dfceb60925886b67d065299925915aeb172c06647"));
    std::string str_address = EncodeBase58(v_a);
    munit_assert(str_address == "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L");
    munit_assert(true == DecodeBase58(str_address, v_b, 100));
    munit_assert(v_a == v_b);
    std::string str_address2 = EncodeBase58Check(v_b);

    munit_assert(true == DecodeBase58Check(str_address2, v_b, 100));
    munit_assert(v_a == v_b);
}

void test_bech32()
{
    std::vector<unsigned char> v_a, v_b;
    munit_assert(0 == bsx::decode_hex(v_a, "00eb15231dfceb60925886b67d065299925915aeb172c06647"));
    v_b.reserve(1 + v_a.size() * 8 / 5);
    bech32::ConvertBits<8, 5, true>([&](unsigned char c) { v_b.push_back(c); }, v_a.begin(),
                                    v_a.end());

    std::string str_address = bech32::Encode(bech32::Encoding::BECH32, "tp", v_b);
    munit_assert(str_address == "tp1qr432gcaln4kpyjcs6m86pjjnxf9j9dwk9evqej84axl6p");

    bech32::DecodeResult decoded = bech32::Decode(str_address);
    v_b.clear();
    v_b.reserve(1 + decoded.data.size() * 5 / 8);
    bech32::ConvertBits<5, 8, true>([&](unsigned char c) { v_b.push_back(c); },
                                    decoded.data.begin(), decoded.data.end());
    munit_assert(v_a == v_b);
}

void test_fee_calc()
{
    int64_t fee_rate{100};
    int64_t vsize{179};
    int64_t tx_fee{static_cast<int64_t>(std::ceil(fee_rate * vsize / 1000.0))};
    munit_assert(tx_fee == 18);

    int64_t fee_rate_paid = (tx_fee * 1000) / vsize;
    munit_assert(fee_rate_paid >= fee_rate);
}

void test_random()
{
    bsx::RandomContext random_context;
    munit_assert(0 == random_context.initialise());

    // check range is inclusive
    size_t found[3] = {0};
    for (size_t i = 0; i < 1000; i++) {
        int n = random_context.randomInt(0, 2);
        munit_assert(n >= 0 && n < 3);
        found[n]++;
    }
    for (size_t i = 0; i < 3; i++) {
        munit_assert(found[i] > 0);
    }
}

void test_json_depth()
{
    const auto arrays = [](size_t depth) {
        return std::string(depth, '[') + std::string(depth, ']');
    };
    const auto objects = [](size_t depth) {
        std::string text;
        for (size_t i = 1; i < depth; i++) {
            text += "{\"a\":";
        }
        return text + "{}" + std::string(depth - 1, '}');
    };
    nlohmann::json j;
    std::string str_error;
    munit_assert_int(0, ==, bsx::parse_json(j, arrays(bsx::MAX_JSON_DEPTH), str_error));
    munit_assert_int(0, ==, bsx::parse_json(j, objects(bsx::MAX_JSON_DEPTH), str_error));
    munit_assert(j.is_object());

    munit_assert_int(2, ==, bsx::parse_json(j, arrays(bsx::MAX_JSON_DEPTH + 1), str_error));
    munit_assert(j.is_discarded());
    munit_assert_string_equal(str_error.c_str(), "nested deeper than 100 levels");
    munit_assert_int(2, ==, bsx::parse_json(j, objects(bsx::MAX_JSON_DEPTH + 1), str_error));
    munit_assert_int(2, ==, bsx::parse_json(j, arrays(1 << 20), str_error));

    str_error.clear();
    munit_assert_int(1, ==, bsx::parse_json(j, "not json", str_error));
    munit_assert(j.is_discarded());
    munit_assert(!str_error.empty());
}

MunitResult test_other(const MunitParameter params[], void *data)
{
    test_compactsize();
    test_varint();
    test_script();
    test_base58();
    test_bech32();
    test_fee_calc();
    test_random();
    test_json_depth();

    return MUNIT_OK;
}

static MunitTest tests[] = {{(char *)"other", test_other, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                            {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_other_tests() { return tests; }
