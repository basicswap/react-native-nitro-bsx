/*Copyright (c) 2025 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "coins/btc_base/primitives.h"
#include "coins/btc_base/script.h"
#include "coins/ltc/ltc.h"
#include "util/log.h"
#include "util/str.h"

#include <stdio.h>
#include <string>
#include <vector>

MunitResult test_primitives(const MunitParameter params[], void *data)
{
    bsx::btc_base::Transaction tx;
    tx.m_version = 2;
    tx.m_locktime = 0;

    std::vector<unsigned char> tmp_v;
    bsx::btc_base::OutPoint op;
    munit_assert(
        0 ==
        bsx::decode_hex(tmp_v, "0101010101010101010101010101010101010010101010101010101010101010"));
    munit_assert(tmp_v.size() == 32);
    memcpy(op.m_txid, tmp_v.data(), 32);
    op.m_n = 1;
    auto txin = std::make_unique<bsx::btc_base::Input>();
    txin->m_prevout = op;
    munit_assert(0 == bsx::decode_hex(txin->m_script, "c2dca8ecbcf058b79f188692"));
    txin->m_sequence = 0;
    tx.m_vin.push_back(std::move(txin));

    auto txout = std::make_unique<bsx::btc_base::Output>();
    txout->m_value = 1;
    munit_assert(0 == bsx::decode_hex(txout->m_script, "a15143aa086e05e3b5a73046"));
    tx.m_vout.push_back(std::move(txout));

    auto txout2 = std::make_unique<bsx::btc_base::Output>();
    txout2->m_value = 2;
    munit_assert(0 == bsx::decode_hex(txout2->m_script, "eed7d63fd86225f7159ed7e5"));
    tx.m_vout.push_back(std::move(txout2));

    tx.to_bytes(tmp_v, false, false);

    bsx::btc_base::Transaction tx2;
    munit_assert(tx2.from_bytes(tmp_v.data(), tmp_v.size()) == (int)tmp_v.size());
    munit_assert(tx2.m_vout[0]->value() == 1);
    munit_assert(tx2.m_vout[1]->value() == 2);

    unsigned char hash[32];
    munit_assert(0 == tx.getTxid(hash));
    munit_assert(bsx::hex_str(hash, 32) ==
                 "28d0e9afad2740504eb9d0428352bc77a7b94eaafa364ef4cc07aeeff0c631a2");

    munit_assert(0 == bsx::decode_hex(tmp_v, "a15143aa086e05e3b5a73046"));
    bsx::SignatureHashes hash_cache;
    munit_assert(
        0 == SegwitV0SignatureHash(hash, tmp_v, tx, 0, bsx::btc_base::SIGHASH_ALL, 3, hash_cache));
    munit_assert(bsx::hex_str(hash, 32) ==
                 "252cd6e85b99e0fd554c44d5fe638923f7ef563048362406a665cf3400feb1bd");

    std::vector<std::vector<unsigned char>> script_witness;
    script_witness.resize(2);
    munit_assert(
        0 == bsx::decode_hex(script_witness[0],
                             "0101010101010101010101010101010101010010101010101010101010101010"));
    script_witness[1] = script_witness[0];
    munit_assert(0 == tx2.m_vin[0]->setWitnessData(script_witness));
    size_t no_witness_len = tx2.to_bytes(tmp_v, false, false);
    size_t with_witness_len = tx2.to_bytes(tmp_v, false, true);
    munit_assert(with_witness_len - no_witness_len == 69);

    bsx::btc_base::BlockHeader block_header;
    block_header.m_version = 1;
    memset(block_header.m_hash_prev_block, 0, 32);
    uint256 hash_merkle_root;
    munit_assert(0 == hash_merkle_root.FromStr(
                          "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"));
    memcpy(block_header.m_hash_merkle_root, hash_merkle_root.data(), 32);
    munit_assert(hash_merkle_root.ToString() ==
                 "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
    block_header.m_time = 1231006505;
    block_header.m_bits = 0x1d00ffff;
    block_header.m_nonce = 2083236893;
    uint256 block_hash;
    munit_assert(0 == block_header.getBlockHash(block_hash));
    munit_assert(block_hash.ToString() ==
                 "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");

    return MUNIT_OK;
}

MunitResult test_match_prevout(const MunitParameter params[], void *data)
{
    const char *txid_lo = "0139cdae7086d913e6c9f35199f7262ec776ff27af8673e3b94b083436a04480";
    const char *txid_hi = "015ed829cde78a12c3e3b8e1e11bdc95953603c66c87867fe7157e8394cf369f";

    auto make_outpoint = [](const char *hex, int n) {
        auto op = std::make_shared<bsx::btc_base::OutPoint>();
        std::vector<unsigned char> v;
        munit_assert(0 == bsx::decode_hex(v, hex));
        munit_assert(v.size() == 32);
        memcpy(op->m_txid, v.data(), 32);
        op->m_n = n;
        return op;
    };

    bsx::btc_base::Input txin;
    auto self = make_outpoint(txid_hi, 0);
    txin.m_prevout = *self;

    munit_assert(txin.matchPrevout(self.get()));
    munit_assert(!txin.matchPrevout(make_outpoint(txid_lo, 0).get()));
    munit_assert(!txin.matchPrevout(make_outpoint(txid_hi, 1).get()));

    bsx::btc_base::Input txin_lo;
    txin_lo.m_prevout = *make_outpoint(txid_lo, 0);
    munit_assert(!txin_lo.matchPrevout(make_outpoint(txid_hi, 0).get()));

    return MUNIT_OK;
}

MunitResult test_parse_bounds(const MunitParameter params[], void *data)
{
    bsx::btc_base::Transaction tx;
    tx.m_version = 2;
    tx.m_locktime = 0;

    std::vector<unsigned char> tmp_v;
    bsx::btc_base::OutPoint op;
    munit_assert(
        0 ==
        bsx::decode_hex(tmp_v, "0101010101010101010101010101010101010010101010101010101010101010"));
    memcpy(op.m_txid, tmp_v.data(), 32);
    op.m_n = 1;
    auto txin = std::make_unique<bsx::btc_base::Input>();
    txin->m_prevout = op;
    munit_assert(0 == bsx::decode_hex(txin->m_script, "c2dca8ecbcf058b79f188692"));
    txin->m_sequence = 0;
    txin->m_script_witness = {{0xAA}};
    tx.m_vin.push_back(std::move(txin));

    auto txout = std::make_unique<bsx::btc_base::Output>();
    txout->m_value = 1;
    munit_assert(0 == bsx::decode_hex(txout->m_script, "a15143aa086e05e3b5a73046"));
    tx.m_vout.push_back(std::move(txout));

    std::vector<unsigned char> legacy;
    tx.to_bytes(legacy, false, false);
    bsx::btc_base::Transaction tx_ok;
    munit_assert(tx_ok.from_bytes(legacy.data(), legacy.size(), false) == (int)legacy.size());

    // Truncated one byte before the locktime.
    bsx::btc_base::Transaction tx_a;
    munit_assert(0 > tx_a.from_bytes(legacy.data(), legacy.size() - 5, false));

    // Output script length past the end of the buffer.
    std::vector<unsigned char> bad_len = legacy;
    // version(4) + vin count(1) + input(36+1+12+4) + vout count(1) + value(8)
    const size_t script_len_at = 4 + 1 + 53 + 1 + 8;
    munit_assert(bad_len[script_len_at] == 12);
    bad_len[script_len_at] = 0xfb;
    bsx::btc_base::Transaction tx_b;
    munit_assert(0 > tx_b.from_bytes(bad_len.data(), bad_len.size(), false));

    // Witness element length of 0xFFFFFFFF must fail without allocating.
    std::vector<unsigned char> witness;
    tx.to_bytes(witness, false, true);
    bsx::btc_base::Transaction tx_w;
    munit_assert(tx_w.from_bytes(witness.data(), witness.size(), true) == (int)witness.size());
    // ...[stack count 1][element len 1][0xAA][locktime 4]
    munit_assert(witness[witness.size() - 6] == 1);
    std::vector<unsigned char> bad_wit(witness.begin(), witness.end() - 6);
    const unsigned char huge[] = {0xfe, 0xff, 0xff, 0xff, 0xff};
    bad_wit.insert(bad_wit.end(), huge, huge + sizeof(huge));
    bad_wit.insert(bad_wit.end(), witness.end() - 5, witness.end());
    bsx::btc_base::Transaction tx_c;
    munit_assert(0 > tx_c.from_bytes(bad_wit.data(), bad_wit.size(), true));

    // OP_PUSHDATA1/2/4 boundaries: length bytes, not length copies of a byte.
    {
        std::vector<unsigned char> script;
        std::vector<unsigned char> blob(300, 0xAB);
        munit_assert(3 + 300 == bsx::btc_base::push_script_data(script, blob.data(), blob.size()));
        munit_assert(script.size() == 3 + 300);
        munit_assert(script[0] == bsx::btc_base::OP_PUSHDATA2);
        munit_assert(script[1] == 0x2c);
        munit_assert(script[2] == 0x01);
        munit_assert(script[3] == 0xAB);

        script.clear();
        blob.assign(0x10000, 0xCD);
        munit_assert(5 + 0x10000 ==
                     bsx::btc_base::push_script_data(script, blob.data(), blob.size()));
        munit_assert(script[0] == bsx::btc_base::OP_PUSHDATA4);
        munit_assert(script[1] == 0x00);
        munit_assert(script[2] == 0x00);
        munit_assert(script[3] == 0x01);
        munit_assert(script[4] == 0x00);
        munit_assert(script[5] == 0xCD);
    }

    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"primitives", test_primitives, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"match_prevout", test_match_prevout, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"parse_bounds", test_parse_bounds, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_primitives_tests() { return tests; }
