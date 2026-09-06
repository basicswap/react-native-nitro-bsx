/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "BSXContext.h"
#include "coins/part/chainparams.h"
#include "coins/part/primitives.h"
#include "coins/part/stake.h"
#include "crypto/merkle.h"
#include "crypto/util.h"
#include "part_anon_tx.h"
#include "part_regtest_targets.h"
#include "part_ringct_tx.h"
#include "part_stake_vectors.h"
#include "util/log.h"
#include "util/str.h"

#include <algorithm>
#include <stdio.h>
#include <string>
#include <vector>

MunitResult test_particl(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> tmp_v, tmp_v2;
    bsx::part::Transaction tx;
    munit_assert(
        0 ==
        bsx::decode_hex(
            tmp_v,
            "a0000f00000001e73c4282995b99070381d55b06bdac82b79f2236d470306ac7f28a20c75396f80800000000fdffffff030198feabcee80000001976a914ecd7a52ddb7e8d3585f667b89d4f93d65ea9645388ac0100e1f505000000001976a914697e0524117c72c323f3e9444531de8c87f8e6fc88ac042203038d852a2fbd8de33d1f38978d8bbaf7289655e992dacaed19f0c6162d7efcf84a0247304402200ba97677a105be167805c2e9a4c47a78d2d1cb27b6bc4dbbe80970ba3b5be64b022046ce4b2382db3abfa37351388c9397602e436fc3fa992991b9e3b1cd0131d8e501210309cfbc1fed10b30aafca1624cc094edb6655e142d923e5c40e4fab74200f4baf"));
    munit_assert(tx.from_bytes(tmp_v.data(), tmp_v.size()) == (int)tmp_v.size());
    munit_assert(tx.get_bytes_size(true) == (int)tmp_v.size());
    munit_assert(tx.to_bytes(tmp_v2) == (int)tmp_v.size());
    munit_assert(tmp_v2 == tmp_v);

    return MUNIT_OK;
}

static void layerRoot(unsigned char *out, std::vector<std::vector<unsigned char>> layer)
{
    while (layer.size() > 1) {
        if (layer.size() & 1) {
            layer.push_back(layer.back());
        }
        std::vector<std::vector<unsigned char>> next;
        for (size_t i = 0; i < layer.size(); i += 2) {
            std::vector<unsigned char> pair(layer[i]);
            pair.insert(pair.end(), layer[i + 1].begin(), layer[i + 1].end());
            std::vector<unsigned char> node(32);
            bsx::double_sha256(node.data(), pair.data(), pair.size());
            next.push_back(node);
        }
        layer = next;
    }
    memcpy(out, layer[0].data(), 32);
}

MunitResult test_merkle_frontier(const MunitParameter params[], void *data)
{
    std::vector<std::vector<unsigned char>> leaves;
    bsx::part::MerkleFrontier frontier;
    for (uint32_t i = 0; i < 70; i++) {
        std::vector<unsigned char> leaf(32);
        bsx::double_sha256(leaf.data(), (const unsigned char *)&i, sizeof(i));
        leaves.push_back(leaf);
        frontier.append(leaf.data());

        unsigned char expect[32], got[32];
        layerRoot(expect, leaves);
        munit_assert(0 == frontier.root(got));
        munit_assert_memory_equal(32, got, expect);
        munit_assert(frontier.nodes().size() == 32 * (size_t)__builtin_popcount(i + 1));

        bsx::part::MerkleFrontier restored;
        munit_assert(0 == restored.fromNodes(frontier.length(), frontier.nodes()));
        munit_assert(0 == restored.root(got));
        munit_assert_memory_equal(32, got, expect);
    }
    bsx::part::MerkleFrontier bad;
    munit_assert(0 != bad.fromNodes(4, frontier.nodes()));

    std::vector<uint256> branch = {uint256(leaves[1].data(), 32), uint256()};
    unsigned char expect[32];
    layerRoot(expect, {leaves[0], leaves[1], leaves[2]});
    layerRoot(branch[1].data(), {leaves[2], leaves[2]});
    const uint256 leaf(leaves[0].data(), 32);
    const auto never_tx = [](const unsigned char *, size_t) { return false; };
    uint256 got;
    munit_assert(0 == bsx::hash_merkle_root(got, branch, leaf, 0, never_tx));
    munit_assert_memory_equal(32, got.data(), expect);
    munit_assert(0 != bsx::hash_merkle_root(got, branch, leaf, 4, never_tx));

    return MUNIT_OK;
}

MunitResult test_stake_kernel(const MunitParameter params[], void *data)
{
    std::vector<unsigned char> header_bytes, coinstake_bytes, source_bytes, sig, prev_modifier_hex;
    munit_assert(0 == bsx::decode_hex(header_bytes, STAKE_HEADER));
    munit_assert(0 == bsx::decode_hex(coinstake_bytes, STAKE_COINSTAKE));
    munit_assert(0 == bsx::decode_hex(source_bytes, STAKE_SOURCE_TX));
    munit_assert(0 == bsx::decode_hex(sig, STAKE_BLOCKSIG));
    munit_assert(0 == bsx::decode_hex(prev_modifier_hex, STAKE_PREV_MODIFIER_HEX));
    std::vector<unsigned char> prev_modifier(prev_modifier_hex.rbegin(), prev_modifier_hex.rend());

    bsx::part::BlockHeader header;
    munit_assert(112 == header.from_bytes(header_bytes.data(), header_bytes.size()));
    bsx::part::Transaction coinstake, source;
    munit_assert((int)coinstake_bytes.size() ==
                 coinstake.from_bytes(coinstake_bytes.data(), coinstake_bytes.size()));
    munit_assert((int)source_bytes.size() ==
                 source.from_bytes(source_bytes.data(), source_bytes.size()));

    const auto &kernel_input = coinstake.m_vin[0];
    unsigned char source_txid[32];
    munit_assert(0 == source.getTxid(source_txid, true));
    munit_assert_memory_equal(32, kernel_input->txid(), source_txid);
    int64_t amount = source.m_vout[kernel_input->vout()]->value();
    munit_assert(amount > 0);

    munit_assert(bsx::part::checkStakeKernel(header.getBits(), amount, prev_modifier.data(),
                                             STAKE_SOURCE_TIME, kernel_input->txid(),
                                             kernel_input->vout(), header.getBlockTime()));
    munit_assert(!bsx::part::checkStakeKernel(header.getBits(), amount / 1000, prev_modifier.data(),
                                              STAKE_SOURCE_TIME, kernel_input->txid(),
                                              kernel_input->vout(), header.getBlockTime()));
    munit_assert(!bsx::part::checkStakeKernel(header.getBits(), amount, prev_modifier_hex.data(),
                                              STAKE_SOURCE_TIME, kernel_input->txid(),
                                              kernel_input->vout(), header.getBlockTime()));

    unsigned char modifier[32];
    std::vector<unsigned char> expect_modifier;
    munit_assert(0 == bsx::decode_hex(expect_modifier, STAKE_MODIFIER_INTERNAL));
    bsx::part::stakeModifier(modifier, kernel_input->txid(), prev_modifier.data());
    munit_assert_memory_equal(32, modifier, expect_modifier.data());

    bsx::BSXContext context;
    uint256 block_hash;
    munit_assert(0 == header.getBlockHash(block_hash));
    std::vector<std::vector<unsigned char>> witness;
    munit_assert(0 == kernel_input->getWitnessData(witness));
    munit_assert(witness.size() == 2);
    munit_assert(bsx::part::checkBlockSignature(&context, block_hash, witness[1], sig));
    std::vector<unsigned char> bad_sig(sig);
    bad_sig[10] ^= 1;
    munit_assert(!bsx::part::checkBlockSignature(&context, block_hash, witness[1], bad_sig));

    return MUNIT_OK;
}

struct PartTxVector {
    const char *hex;
    const char *txid;
    size_t anon_inputs;
    std::vector<int> output_types;
    size_t standard_output;
};

MunitResult test_ringct_txs(const MunitParameter params[], void *data)
{
    const PartTxVector vectors[] = {
        {PART_RINGCT_TX,
         "c21cd71e7d9075f2c1712a6b3ea860b99c49ea877cc16db5c8024fe15be79536",
         0,
         {4, 3, 3, 3, 3, 1, 3, 3, 3, 3},
         5},
        {PART_ANON_TX,
         "29c70e2ef571035a70219ee00d12427bc7c591ea2a86ac4fd4b2459a635ccd26",
         6,
         {4, 3, 1},
         2},
    };
    for (const auto &v : vectors) {
        std::vector<unsigned char> bytes;
        munit_assert(0 == bsx::decode_hex(bytes, v.hex));
        bsx::part::Transaction tx;
        if (tx.from_bytes(bytes.data(), bytes.size()) != (int)bytes.size()) {
            munit_errorf("%s did not parse", v.txid);
        }

        size_t anon_inputs{0};
        for (const auto &txin : tx.m_vin) {
            auto *part_in = dynamic_cast<bsx::part::Input *>(txin.get());
            munit_assert_not_null(part_in);
            if (part_in->m_prevout.m_n == 0xffffffa0) {
                munit_assert_false(part_in->m_script_data.empty());
                anon_inputs++;
            }
        }
        munit_assert_size(anon_inputs, ==, v.anon_inputs);

        munit_assert_size(tx.m_vout.size(), ==, v.output_types.size());
        for (size_t i = 0; i < tx.m_vout.size(); ++i) {
            munit_assert_int(tx.m_vout[i]->type(), ==, v.output_types[i]);
            if (v.output_types[i] == 3) {
                munit_assert_null(tx.m_vout[i]->script());
                munit_assert_int64(tx.m_vout[i]->value(), ==, -1);
                munit_assert_false(tx.m_vout[i]->matchScript({}));
            }
        }
        munit_assert_not_null(tx.m_vout[v.standard_output]->script());
        munit_assert_int64(tx.m_vout[v.standard_output]->value(), >, 0);

        std::vector<unsigned char> out;
        munit_assert(tx.to_bytes(out) > 0);
        munit_assert(out == bytes);

        std::vector<unsigned char> expect;
        munit_assert(0 == bsx::decode_hex(expect, v.txid));
        std::reverse(expect.begin(), expect.end());
        unsigned char txid[32];
        tx.getTxid(txid, true);
        munit_assert_memory_equal(32, txid, expect.data());
    }
    return MUNIT_OK;
}

static uint256 branchHash(int height, int branch)
{
    uint256 hash;
    hash.begin()[0] = (unsigned char)height;
    hash.begin()[1] = (unsigned char)branch;
    return hash;
}

static bsx::part::StakeHistory historyTo(int from, int to)
{
    bsx::part::StakeHistory history;
    for (int h = from; h <= to; ++h) {
        bsx::part::StakeState state;
        state.height = h;
        state.block_hash = branchHash(h, 0);
        state.modifier = branchHash(h, 9);
        history.push(state);
    }
    return history;
}

MunitResult test_stake_history(const MunitParameter params[], void *data)
{
    bsx::part::StakeState state;
    auto history = historyTo(7, 20);
    munit_assert_size(history.size(), ==, 14);

    auto unchanged = [](int height, const uint256 &hash) { return hash == branchHash(height, 0); };
    munit_assert_true(history.rewind(state, unchanged));
    munit_assert_int(state.height, ==, 20);
    munit_assert_size(history.size(), ==, 14);

    auto reorged_above_15 = [](int height, const uint256 &hash) {
        return height <= 15 && hash == branchHash(height, 0);
    };
    if (!history.rewind(state, reorged_above_15) || state.height != 15) {
        munit_error("did not rewind to the fork");
    }
    munit_assert(state.block_hash == branchHash(15, 0));
    munit_assert(state.modifier == branchHash(15, 9));
    munit_assert_size(history.size(), ==, 9);

    auto nothing_left = [](int height, const uint256 &hash) { return false; };
    munit_assert_false(history.rewind(state, nothing_left));
    munit_assert_size(history.size(), ==, 0);

    auto capped = historyTo(0, 149);
    munit_assert_size(capped.size(), ==, bsx::part::StakeHistory::MAX_ENTRIES);
    munit_assert_int(capped.oldest().height, ==, 50);

    bsx::part::StakeHistory restored;
    munit_assert(0 == restored.fromBytes(capped.toBytes()));
    munit_assert(restored.toBytes() == capped.toBytes());
    munit_assert_size(restored.size(), ==, capped.size());
    munit_assert_int(restored.newest().height, ==, 149);
    munit_assert(0 != restored.fromBytes({0x01}));
    munit_assert_size(restored.size(), ==, capped.size());

    return MUNIT_OK;
}

static std::vector<unsigned char> keyHashScript(bool sha256_hash,
                                                const std::vector<unsigned char> &pubkey)
{
    unsigned char sha[32], hash160[20];
    bsx::sha256(sha, pubkey.data(), pubkey.size());
    if (sha256_hash) {
        std::vector<unsigned char> script{0x76, 0xa8, 0x20};
        script.insert(script.end(), sha, sha + 32);
        script.insert(script.end(), {0x88, 0xac});
        return script;
    }
    bsx::ripemd160(hash160, sha, 32);
    std::vector<unsigned char> script{0x76, 0xa9, 0x14};
    script.insert(script.end(), hash160, hash160 + 20);
    script.insert(script.end(), {0x88, 0xac});
    return script;
}

static std::vector<unsigned char> coldStakeScript(const std::vector<unsigned char> &stake,
                                                  const std::vector<unsigned char> &spend)
{
    std::vector<unsigned char> script{0xb8, 0x63};
    script.insert(script.end(), stake.begin(), stake.end());
    script.push_back(0x67);
    script.insert(script.end(), spend.begin(), spend.end());
    script.push_back(0x68);
    return script;
}

MunitResult test_stake_key_binding(const MunitParameter params[], void *data)
{
    using bsx::part::stakeKeyMatchesScript;
    std::vector<unsigned char> coinstake_bytes, source_bytes;
    munit_assert(0 == bsx::decode_hex(coinstake_bytes, STAKE_COINSTAKE));
    munit_assert(0 == bsx::decode_hex(source_bytes, STAKE_SOURCE_TX));
    bsx::part::Transaction coinstake, source;
    munit_assert((int)coinstake_bytes.size() ==
                 coinstake.from_bytes(coinstake_bytes.data(), coinstake_bytes.size()));
    munit_assert((int)source_bytes.size() ==
                 source.from_bytes(source_bytes.data(), source_bytes.size()));
    std::vector<std::vector<unsigned char>> witness;
    munit_assert(0 == coinstake.m_vin[0]->getWitnessData(witness));
    munit_assert_size(witness.size(), ==, 2);
    const std::vector<unsigned char> mainnet_key = witness[1];
    const std::vector<unsigned char> mainnet_script =
        *source.m_vout[coinstake.m_vin[0]->vout()]->script();
    munit_assert_int(mainnet_script[0], ==, 0xb8);
    munit_assert_true(stakeKeyMatchesScript(mainnet_script, mainnet_key));

    std::vector<unsigned char> regtest_script, regtest_key, foreign_key(33, 0x11);
    foreign_key[0] = 0x02;
    munit_assert(
        0 == bsx::decode_hex(regtest_script, "76a914f0c0e3ebe4a1334ed6a5e9c1e069ef425c52993488ac"));
    munit_assert(
        0 == bsx::decode_hex(regtest_key,
                             "03f7e61111fc66226202556092783e16a10407d6ca0b9986b4742108c54fea3a10"));
    munit_assert_true(stakeKeyMatchesScript(regtest_script, regtest_key));
    munit_assert_true(stakeKeyMatchesScript(keyHashScript(true, regtest_key), regtest_key));

    if (stakeKeyMatchesScript(mainnet_script, foreign_key) ||
        stakeKeyMatchesScript(regtest_script, foreign_key) ||
        stakeKeyMatchesScript(keyHashScript(true, regtest_key), foreign_key)) {
        munit_error("a key that does not own the kernel output signs its block");
    }

    const auto spend_only =
        coldStakeScript(keyHashScript(false, foreign_key), keyHashScript(true, regtest_key));
    if (stakeKeyMatchesScript(spend_only, regtest_key)) {
        munit_error("the spending key of a cold staking output signs its block");
    }
    const auto stake_branch =
        coldStakeScript(keyHashScript(true, regtest_key), keyHashScript(false, foreign_key));
    munit_assert_true(stakeKeyMatchesScript(stake_branch, regtest_key));

    const std::vector<unsigned char> op_return{0x6a, 0x04, 0x01, 0x02, 0x03, 0x04};
    munit_assert_false(stakeKeyMatchesScript(op_return, regtest_key));
    munit_assert_false(stakeKeyMatchesScript({}, regtest_key));
    std::vector<unsigned char> uncompressed(65, 0x04);
    munit_assert_false(stakeKeyMatchesScript(keyHashScript(false, uncompressed), uncompressed));

    return MUNIT_OK;
}

MunitResult test_stake_target(const MunitParameter params[], void *data)
{
    const bsx::part::ChainParams regtest(bsx::ChainParams::REGTEST);
    const size_t count = sizeof(PART_REGTEST_TARGETS) / sizeof(PART_REGTEST_TARGETS[0]);
    for (size_t h = 1; h < count; h++) {
        const int64_t prev_prev_time = h >= 2 ? PART_REGTEST_TARGETS[h - 2][0] : 0;
        const uint32_t expect =
            bsx::part::nextTargetRequired((int)h, PART_REGTEST_TARGETS[h - 1][1],
                                          PART_REGTEST_TARGETS[h - 1][0], prev_prev_time, regtest);
        if (expect != PART_REGTEST_TARGETS[h][1]) {
            munit_errorf("regtest block %zu: bits %08x, expected %08x", h,
                         PART_REGTEST_TARGETS[h][1], expect);
        }
    }

    const bsx::part::ChainParams mainnet(bsx::ChainParams::MAINNET);
    munit_assert_uint32(bsx::part::nextTargetRequired(67, 0x1a0d0b00, 1000, 880, mainnet), ==, 0);
    munit_assert_uint32(bsx::part::nextTargetRequired(69, 0x1a0d0b00, 1000, 880, mainnet), !=, 0);

    return MUNIT_OK;
}

MunitResult test_stake_block_time(const MunitParameter params[], void *data)
{
    using bsx::part::medianTime;
    using bsx::part::stakeBlockTimeValid;
    munit_assert_int64(medianTime({5, 1, 3}), ==, 3);
    munit_assert_int64(medianTime({4, 1, 3, 2}), ==, 3);
    munit_assert_int64(medianTime({7}), ==, 7);

    const int64_t mtp = 1000, now = 2000;
    if (stakeBlockTimeValid(mtp, mtp, mtp, now, 60, 0)) {
        munit_error("a block at the median time past passes");
    }
    munit_assert_true(stakeBlockTimeValid(mtp + 1, mtp, mtp, now, 60, 0));
    munit_assert_true(stakeBlockTimeValid(now + 60, mtp, mtp, now, 60, 0));
    if (stakeBlockTimeValid(now + 61, mtp, mtp, now, 60, 0)) {
        munit_error("a block past the future limit passes");
    }
    if (stakeBlockTimeValid(1012, mtp, mtp, now, 60, 15)) {
        munit_error("a block off the stake timestamp mask passes");
    }
    munit_assert_true(stakeBlockTimeValid(1024, mtp, mtp, now, 60, 15));

    const int64_t parent = 1010;
    if (stakeBlockTimeValid(1005, mtp, parent, now, 60, 0)) {
        munit_error("a block before its parent passes");
    }
    if (stakeBlockTimeValid(parent, mtp, parent, now, 60, 0)) {
        munit_error("a block at its parent's time passes");
    }
    munit_assert_true(stakeBlockTimeValid(parent + 1, mtp, parent, now, 60, 0));
    if (stakeBlockTimeValid(mtp, mtp, 990, now, 60, 0)) {
        munit_error("a block at the median time past passes when the parent is older");
    }

    return MUNIT_OK;
}

MunitResult test_stake_consensus_guards(const MunitParameter params[], void *data)
{
    using bsx::part::checkStakeKernel;
    using bsx::part::stakeSourceDeepEnough;
    const uint32_t bits = 0x207fffff, from_time = 1789774799;
    unsigned char modifier[32], prevout[32];
    memset(modifier, 0x5a, 32);
    memset(prevout, 0xa5, 32);
    munit_assert_true(checkStakeKernel(bits, 2, modifier, from_time, prevout, 1, from_time));
    munit_assert_true(checkStakeKernel(bits, 2, modifier, from_time, prevout, 1, from_time + 16));
    if (checkStakeKernel(bits, 2, modifier, from_time, prevout, 1, from_time - 1)) {
        munit_error("a block older than its kernel source passes");
    }

    munit_assert_true(stakeSourceDeepEnough(1000, 775, 225));
    if (stakeSourceDeepEnough(1000, 776, 225)) {
        munit_error("a mainnet source one block too shallow passes");
    }
    munit_assert_true(stakeSourceDeepEnough(101, 50, 225));
    munit_assert_false(stakeSourceDeepEnough(101, 51, 225));
    munit_assert_true(stakeSourceDeepEnough(189, 177, 12));
    munit_assert_false(stakeSourceDeepEnough(189, 178, 12));
    munit_assert_true(stakeSourceDeepEnough(1, 0, 12));
    munit_assert_false(stakeSourceDeepEnough(189, 188, 12));
    munit_assert_false(stakeSourceDeepEnough(189, 189, 12));
    munit_assert_false(stakeSourceDeepEnough(189, 190, 12));

    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"stake_target", test_stake_target, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"stake_block_time", test_stake_block_time, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"stake_consensus_guards", test_stake_consensus_guards, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"stake_key_binding", test_stake_key_binding, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"stake_history", test_stake_history, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"particl", test_particl, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"ringct_txs", test_ringct_txs, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"merkle_frontier", test_merkle_frontier, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"stake_kernel", test_stake_kernel, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_particl_tests() { return tests; }
