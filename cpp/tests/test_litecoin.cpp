/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "coins/btc_base/primitives.h"
#include "coins/ltc/ltc.h"
#include "coins/ltc/primitives.h"
#include "crypto/scrypt.h"
#include "uint256.h"
#include "util/log.h"
#include "util/str.h"

#include <stdio.h>
#include <string>
#include <tuple>
#include <vector>

#define HASHCOUNT 3

MunitResult test_litecoin(const MunitParameter params[], void *data)
{
    const char *inputhex[HASHCOUNT] = {
        "020000004c1271c211717198227392b029a64a7971931d351b387bb80db027f270411e398a07046f7d4a08dd81"
        "5412a8712f874a7ebf0507e3878bd24e20a3b73fd750a667d2f451eac7471b00de6659",
        "0200000011503ee6a855e900c00cfdd98f5f55fffeaee9b6bf55bea9b852d9de2ce35828e204eef76acfd36949"
        "ae56d1fbe81c1ac9c0209e6331ad56414f9072506a77f8c6faf551eac7471b00389d01",
        "02000000a72c8a177f523946f42f22c3e86b8023221b4105e8007e59e81f6beb013e29aaf635295cb9ac966213"
        "fb56e046dc71df5b3f7f67ceaeab24038e743f883aff1aaafaf551eac7471b0166249b"};
    const char *expected[HASHCOUNT] = {
        "00000000002bef4107f882f6115e0b01f348d21195dacd3582aa2dabd7985806",
        "00000000003a0d11bdd5eb634e08b7feddcfbbf228ed35d250daf19f1c88fc94",
        "00000000000b40f895f288e13244728a6c2d9d59d8aff29c65f8dd5114a8ca81"};

    uint256 scrypthash;

    std::vector<unsigned char> inputbytes;
    char scratchpad[SCRYPT_SCRATCHPAD_SIZE];
    for (int i = 0; i < HASHCOUNT; i++) {
        munit_assert(0 == bsx::decode_hex(inputbytes, inputhex[i]));
        scrypt_1024_1_1_256_sp_generic((const char *)inputbytes.data(), (char *)scrypthash.data(),
                                       scratchpad);
        munit_assert(scrypthash.ToString() == expected[i]);

        bsx::ltc::BlockHeader block_header;
        munit_assert(block_header.from_bytes(inputbytes.data(), inputbytes.size()) == 80);
        munit_assert(0 == block_header.getPoWHash(scrypthash));
        munit_assert(scrypthash.ToString() == expected[i]);
    }

    return MUNIT_OK;
}

// Mainnet integrating (HogEx) txs: block 3187505's pays a peg-out to a P2WPKH
// script, block 3187504's also spends two peg-ins
static const char *HOGEX_PEG_OUT =
    "0200000000080195aac628271f342507c9d371a0ecca59ccc139cf803709057f4067d985991b650000000000ffffffff"
    "02c8ec9d7b952400002258208ea56d108427a9ff7ebaa88dbe6b9433f9c8d8d9649d99e0611f02f904ccda15484d991a"
    "02000000160014b566d28576e5e7bd6aa33d4e2f802cf5ea8657e20000000000";
static const char *HOGEX_PEG_OUT_TXID =
    "cc53a5f1ce55d19b698fc119dbc7acd5fb94825eda152a3b755bba4f4f0e87a7";
static const char *HOGEX_PEG_INS =
    "02000000000803dd3ce9eff8a90bb12f81ffba8725b5b817d7aaaefed4c051d43d682977ff028b0000000000ffffffff"
    "fc55e2fca68168a2a09de875bb6cb248c2aaf2e9b9a83e0e47bb08b5d133837b0000000000fffffffffe0bddd19cfb97"
    "94780f5ff2f53d3be4ab143b5e7d164be5c0bdabaf91d16ae70000000000ffffffff02de433796972400002258200a2c"
    "71e5a942007a5407b628ddc6dad8210500d5faab2f981cdfda274dc9e5774e41000000000000160014846da40316c201"
    "669d680959313128246563df730000000000";
static const char *HOGEX_PEG_INS_TXID =
    "651b9985d967407f05093780cf39c1cc59caeca071d3c90725341f2728c6aa95";

MunitResult test_litecoin_hogex(const MunitParameter params[], void *data)
{
    for (const auto &[hex, txid_hex, num_vin] :
         {std::tuple{HOGEX_PEG_OUT, HOGEX_PEG_OUT_TXID, size_t{1}},
          std::tuple{HOGEX_PEG_INS, HOGEX_PEG_INS_TXID, size_t{3}}}) {
        std::vector<unsigned char> raw, encoded;
        munit_assert(0 == bsx::decode_hex(raw, hex));
        bsx::ltc::Transaction tx;
        munit_assert_int(tx.from_bytes(raw.data(), raw.size()), ==, (int)raw.size());
        munit_assert(tx.m_hogex);
        munit_assert_size(tx.m_vin.size(), ==, num_vin);
        munit_assert_size(tx.m_vout.size(), ==, 2);
        unsigned char txid[32];
        munit_assert(0 == tx.getTxid(txid));
        const std::string txid_str = bsx::hex_str(txid, 32);
        munit_assert_string_equal(txid_str.c_str(), txid_hex);
        munit_assert(0 < tx.to_bytes(encoded));
        munit_assert(encoded == raw);
        munit_assert_int(tx.get_bytes_size(true), ==, (int)raw.size());
    }

    std::vector<unsigned char> raw;
    munit_assert(0 == bsx::decode_hex(raw, HOGEX_PEG_OUT));
    std::vector<unsigned char> with_body = raw;
    with_body[with_body.size() - 5] = 0x01;
    std::vector<unsigned char> unknown_flag = raw;
    unknown_flag[5] = 0x0a;
    for (const auto &refused : {with_body, unknown_flag}) {
        bsx::ltc::Transaction tx;
        munit_assert_int(tx.from_bytes(refused.data(), refused.size()), <, 0);
    }
    bsx::btc_base::Transaction btc_tx;
    munit_assert_int(btc_tx.from_bytes(raw.data(), raw.size()), <, 0);
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"litecoin", test_litecoin, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"litecoin_hogex", test_litecoin_hogex, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_litecoin_tests() { return tests; }
