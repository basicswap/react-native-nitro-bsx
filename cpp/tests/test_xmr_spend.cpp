/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "BSXContext.h"
#include "coins/xmr/xmr.h"
#include "wallet/xmr/builder.h"
#include "wallet/xmr/daemon.h"
#include "wallet/xmr/decoys.h"
#include "wallet/xmr/fee.h"
#include "xmr_test_helpers.h"

#include "crypto/crypto.h"
#include "cryptonote_config.h"
#include "ringct/rctOps.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <set>
#include <vector>

namespace {

std::vector<uint64_t> uniformOffsets(size_t blocks, uint64_t per_block)
{
    std::vector<uint64_t> offsets;
    for (size_t i = 0; i < blocks; ++i) {
        offsets.push_back(per_block * (i + 1));
    }
    return offsets;
}

std::array<unsigned char, 32> toArray(const rct::key &k)
{
    std::array<unsigned char, 32> out;
    memcpy(out.data(), k.bytes, 32);
    return out;
}

} // namespace

MunitResult test_xmr_fee_rules(const MunitParameter params[], void *data)
{
    munit_assert_uint64(bsx::xmr::feeFromWeight(20003, 1001, 10000), ==, 20030000);
    munit_assert_uint64(bsx::xmr::feeFromWeight(20000, 1000, 10000), ==, 20000000);

    // A daemon's numbers cannot wrap the fee: the product and the rounding
    // saturate at MAX_FEE, and twice that still fits int64.
    munit_assert_uint64(bsx::xmr::feeFromWeight(UINT64_MAX, 2, 1), ==, bsx::xmr::MAX_FEE);
    munit_assert_uint64(bsx::xmr::feeFromWeight(UINT64_MAX / 2, 3, 1), ==, bsx::xmr::MAX_FEE);
    munit_assert_uint64(bsx::xmr::feeFromWeight(1, bsx::xmr::MAX_FEE - 5, UINT64_MAX / 2), ==,
                        bsx::xmr::MAX_FEE);
    munit_assert_uint64(bsx::xmr::feeFromWeight(1, 7, 0), ==, 7);
    munit_assert_uint64(2 * bsx::xmr::MAX_FEE, <=, (uint64_t)INT64_MAX);

    // A rate or mask past MAX_FEE_PER_BYTE is not an estimate to use.
    bsx::xmr::FeeEstimate huge;
    huge.fees = {20000, bsx::xmr::MAX_FEE_PER_BYTE + 1};
    huge.quantization_mask = 10000;
    munit_assert_false(bsx::xmr::feeEstimateSane(huge));
    huge.fees = {20000};
    huge.quantization_mask = bsx::xmr::MAX_FEE_PER_BYTE + 1;
    munit_assert_false(bsx::xmr::feeEstimateSane(huge));
    huge.quantization_mask = 0;
    munit_assert_false(bsx::xmr::feeEstimateSane(huge));
    huge.quantization_mask = 10000;
    munit_assert_true(bsx::xmr::feeEstimateSane(huge));
    munit_assert_false(bsx::xmr::feeEstimateSane(bsx::xmr::FeeEstimate()));
    // Same shape a daemon sends: numbers in a parsed object, not C++ ints.
    munit_assert_int(
        0, ==,
        bsx::xmr::parseFeeEstimate(
            huge, nlohmann::json::parse(
                      R"({"fees":[20000,18446744073709551615],"quantization_mask":10000})")));
    munit_assert_size(huge.fees.size(), ==, 1);
    munit_assert_uint64(huge.fees[0], ==, 20000);
    munit_assert_int(
        0, !=,
        bsx::xmr::parseFeeEstimate(
            huge,
            nlohmann::json::parse(R"({"fees":[20000],"quantization_mask":18446744073709551615})")));
    munit_assert_int(
        0, ==,
        bsx::xmr::parseFeeEstimate(
            huge, nlohmann::json::parse(R"({"fees":[20000,80000],"quantization_mask":10000})")));
    munit_assert_uint64(huge.fees[1], ==, 80000);

    // Two daemons: the higher of each tier and of the mask is kept, so one
    // that under-reports cannot lower the sweep's fee, and a tier past twice
    // the other's is capped there and reported as a dispute.
    bsx::xmr::FeeEstimate a, b;
    a.fees = {10, 50, 30};
    a.quantization_mask = 100;
    b.fees = {20, 40, 60, 80};
    b.quantization_mask = 10;
    bsx::xmr::FeeEstimate merged;
    munit_assert_false(bsx::xmr::mergeFeeEstimates(merged, {a, b}));
    munit_assert_size(merged.fees.size(), ==, 3);
    munit_assert_uint64(merged.fees[0], ==, 20);
    munit_assert_uint64(merged.fees[1], ==, 50);
    munit_assert_uint64(merged.fees[2], ==, 60);
    munit_assert_uint64(merged.quantization_mask, ==, 100);
    bsx::xmr::FeeEstimate low, liar;
    low.fees = {10, 50};
    low.quantization_mask = 10;
    liar.fees = {30, 50};
    liar.quantization_mask = 10;
    munit_assert_true(bsx::xmr::mergeFeeEstimates(merged, {low, liar}));
    munit_assert_uint64(merged.fees[0], ==, 20);
    munit_assert_uint64(merged.fees[1], ==, 50);
    // Below what monerod relays at the tail reward, a tier is raised to it
    munit_assert_uint64(bsx::xmr::RELAY_FLOOR_PER_BYTE, ==, 19000);
    merged.fees = {20, 50000};
    bsx::xmr::floorFees(merged);
    munit_assert_uint64(merged.fees[0], ==, 19000);
    munit_assert_uint64(merged.fees[1], ==, 50000);

    bsx::xmr::FeeEstimate estimate;
    estimate.fees = {10, 20, 30, 40};
    uint64_t base_fee = 0;
    const std::vector<std::pair<uint32_t, uint64_t>> tiers = {
        {0, 10}, {1, 10}, {2, 20}, {4, 40}, {9, 40}};
    for (const auto &[priority, expected] : tiers) {
        munit_assert_int(0, ==, bsx::xmr::baseFee(base_fee, estimate, priority));
        munit_assert_uint64(base_fee, ==, expected);
    }
    bsx::xmr::FeeEstimate short_estimate;
    short_estimate.fees = {10};
    munit_assert_int(0, !=, bsx::xmr::baseFee(base_fee, short_estimate, 3));
    munit_assert_int(0, !=, bsx::xmr::baseFee(base_fee, bsx::xmr::FeeEstimate(), 1));

    estimate.fees = {100, 200, 300, 400};
    const uint64_t limit = 600000;
    const std::vector<uint64_t> quiet(10, 1000);
    munit_assert_uint32(bsx::xmr::adjustPriority(3, estimate, {}, limit, quiet), ==, 3);
    munit_assert_uint32(bsx::xmr::adjustPriority(0, estimate, {}, limit, quiet), ==, 1);
    munit_assert_uint32(bsx::xmr::adjustPriority(
                            0, estimate, {{150000, 15000000}, {150000, 15000000}}, limit, quiet),
                        ==, 2);
    munit_assert_uint32(bsx::xmr::adjustPriority(
                            0, estimate, {{150000, 14850000}, {150000, 14850000}}, limit, quiet),
                        ==, 1);
    munit_assert_uint32(bsx::xmr::adjustPriority(0, estimate, {{100000, 10000000}}, limit, quiet),
                        ==, 1);
    munit_assert_uint32(
        bsx::xmr::adjustPriority(0, estimate, {}, limit, std::vector<uint64_t>(10, 250000)), ==, 2);
    munit_assert_uint32(
        bsx::xmr::adjustPriority(0, estimate, {}, limit, std::vector<uint64_t>(10, 240000)), ==, 1);
    munit_assert_uint32(
        bsx::xmr::adjustPriority(0, estimate, {}, limit, std::vector<uint64_t>(9, 290000)), ==, 1);
    munit_assert_uint32(bsx::xmr::adjustPriority(0, bsx::xmr::FeeEstimate(), {}, limit, quiet), ==,
                        1);
    munit_assert_uint32(bsx::xmr::adjustPriority(0, estimate, {}, 0, quiet), ==, 1);

    munit_assert_uint64(bsx::xmr::estimateTxWeight(1, 3, 44), >,
                        bsx::xmr::estimateTxWeight(1, 2, 44));
    munit_assert_uint64(bsx::xmr::estimateTxWeight(2, 2, 44), >,
                        bsx::xmr::estimateTxWeight(1, 2, 44));

    std::vector<bsx::xmr::BacklogEntry> backlog;
    std::vector<unsigned char> blob(48, 0);
    blob[0] = 0x76;
    blob[1] = 0x08;
    blob[9] = 0xa5;
    blob[10] = 0xec;
    blob[11] = 0x9a;
    blob[24] = 1;
    munit_assert_int(0, ==, bsx::xmr::parseBacklog(backlog, blob));
    munit_assert_size(backlog.size(), ==, 2);
    munit_assert_uint64(backlog[0].weight, ==, 2166);
    munit_assert_uint64(backlog[0].fee, ==, 2599200000);
    munit_assert_uint64(backlog[1].weight, ==, 1);
    blob.pop_back();
    munit_assert_int(0, !=, bsx::xmr::parseBacklog(backlog, blob));
    return MUNIT_OK;
}

MunitResult test_xmr_gamma_picker(const MunitParameter params[], void *data)
{
    bsx::xmr::GammaPicker picker;
    const std::vector<uint64_t> offsets_1 = uniformOffsets(10, 4);
    munit_assert_int(0, !=, picker.init(offsets_1));
    // Four years, so the gamma's tail beyond the oldest output is ~0.7% of picks
    const size_t blocks = 4 * 262800;
    const std::vector<uint64_t> offsets_2 = uniformOffsets(blocks, 4);
    munit_assert_int(0, ==, picker.init(offsets_2));
    const uint64_t num_outs = picker.numRctOuts();
    munit_assert_uint64(num_outs, ==, (blocks - 9) * 4);

    std::vector<uint64_t> ages;
    for (int i = 0; i < 20000; ++i) {
        const uint64_t pick = picker.pick();
        if (pick == UINT64_MAX) {
            continue;
        }
        munit_assert_uint64(pick, <, num_outs);
        ages.push_back((num_outs - 1 - pick) / 4);
    }
    munit_assert_size(ages.size(), >, 19500);
    // 3.9% of picks fall under 10 blocks old, 1.4% if the 1200 s unlock weren't subtracted
    const auto young =
        std::count_if(ages.begin(), ages.end(), [](uint64_t age) { return age < 10; });
    munit_assert_int64(young, >, 600);
    munit_assert_int64(young, <, 950);
    std::nth_element(ages.begin(), ages.begin() + ages.size() / 2, ages.end());
    // Gamma(19.28, 1/1.61) has median ~11.77, so e^11.77 s less the 1200 s unlock is ~1065 blocks
    const uint64_t median = ages[ages.size() / 2];
    munit_assert_uint64(median, >, 950);
    munit_assert_uint64(median, <, 1180);
    return MUNIT_OK;
}

MunitResult test_xmr_ring_building(const MunitParameter params[], void *data)
{
    bsx::xmr::GammaPicker picker;
    const std::vector<uint64_t> offsets_3 = uniformOffsets(2000, 4);
    munit_assert_int(0, ==, picker.init(offsets_3));
    const uint64_t real_index = 5000;
    std::vector<uint64_t> request, order;
    munit_assert_int(0, ==, bsx::xmr::pickRingCandidates(request, order, picker, real_index));
    munit_assert_size(request.size(), ==, 75);
    munit_assert_uint64(order[0], ==, real_index);
    munit_assert_true(std::is_sorted(request.begin(), request.end()));
    munit_assert_size(std::set<uint64_t>(request.begin(), request.end()).size(), ==, 75);
    munit_assert_true(std::set<uint64_t>(request.begin(), request.end()) ==
                      std::set<uint64_t>(order.begin(), order.end()));
    munit_assert_int(0, !=,
                     bsx::xmr::pickRingCandidates(request, order, picker, picker.numRctOuts()));
    munit_assert_int(0, ==, bsx::xmr::pickRingCandidates(request, order, picker, real_index));

    std::map<uint64_t, bsx::xmr::OutsEntry> chain;
    for (const uint64_t index : request) {
        bsx::xmr::OutsEntry out;
        out.key = toArray(rct::pkGen());
        out.mask = toArray(rct::pkGen());
        out.unlocked = true;
        chain[index] = out;
    }
    const bsx::xmr::RingMember real{real_index, chain[real_index].key, chain[real_index].mask};
    auto outsFor = [&](const std::map<uint64_t, bsx::xmr::OutsEntry> &c) {
        std::vector<bsx::xmr::OutsEntry> outs;
        for (const uint64_t index : request) {
            outs.push_back(c.at(index));
        }
        return outs;
    };

    std::vector<bsx::xmr::RingMember> ring;
    size_t position = 0;
    munit_assert_int(0, ==,
                     bsx::xmr::buildRing(ring, position, request, outsFor(chain), order, real));
    munit_assert_size(ring.size(), ==, bsx::xmr::RING_SIZE);
    munit_assert_true(ring[position] == real);
    std::set<uint64_t> expected(order.begin(), order.begin() + bsx::xmr::RING_SIZE);
    std::set<uint64_t> members;
    for (size_t i = 0; i < ring.size(); ++i) {
        members.insert(ring[i].global_index);
        if (i > 0) {
            munit_assert_uint64(ring[i - 1].global_index, <, ring[i].global_index);
        }
    }
    munit_assert_true(members == expected);

    std::map<uint64_t, bsx::xmr::OutsEntry> skipping = chain;
    skipping[order[1]].unlocked = false;
    rct::key torsioned, key;
    memcpy(key.bytes, skipping[order[2]].key.data(), 32);
    rct::key order_two;
    memset(order_two.bytes, 0xff, 32);
    order_two.bytes[0] = 0xec;
    order_two.bytes[31] = 0x7f;
    rct::addKeys(torsioned, key, order_two);
    munit_assert_false(rct::isInMainSubgroup(torsioned));
    skipping[order[2]].key = toArray(torsioned);
    rct::key commitment;
    memcpy(commitment.bytes, skipping[order[3]].mask.data(), 32);
    rct::addKeys(torsioned, commitment, order_two);
    skipping[order[3]].mask = toArray(torsioned);
    munit_assert_int(0, ==,
                     bsx::xmr::buildRing(ring, position, request, outsFor(skipping), order, real));
    members.clear();
    for (const auto &m : ring) {
        members.insert(m.global_index);
    }
    munit_assert_false(members.count(order[1]));
    munit_assert_false(members.count(order[2]));
    munit_assert_false(members.count(order[3]));
    munit_assert_true(members.count(order[17]) && members.count(order[18]));

    std::map<uint64_t, bsx::xmr::OutsEntry> tampered = chain;
    tampered[real_index].key = toArray(rct::pkGen());
    munit_assert_int(0, !=,
                     bsx::xmr::buildRing(ring, position, request, outsFor(tampered), order, real));
    tampered = chain;
    tampered[real_index].mask = toArray(rct::pkGen());
    munit_assert_int(0, !=,
                     bsx::xmr::buildRing(ring, position, request, outsFor(tampered), order, real));
    tampered = chain;
    tampered[real_index].unlocked = false;
    munit_assert_int(0, !=,
                     bsx::xmr::buildRing(ring, position, request, outsFor(tampered), order, real));
    tampered = chain;
    for (size_t i = 10; i < order.size(); ++i) {
        tampered[order[i]].unlocked = false;
    }
    munit_assert_int(0, !=,
                     bsx::xmr::buildRing(ring, position, request, outsFor(tampered), order, real));
    std::vector<bsx::xmr::OutsEntry> short_outs = outsFor(chain);
    short_outs.pop_back();
    munit_assert_int(0, !=, bsx::xmr::buildRing(ring, position, request, short_outs, order, real));

    bsx::xmr::GammaPicker small;
    const std::vector<uint64_t> offsets_4 = uniformOffsets(20, 2);
    munit_assert_int(0, ==, small.init(offsets_4));
    munit_assert_uint64(small.numRctOuts(), ==, 22);
    munit_assert_int(0, ==, bsx::xmr::pickRingCandidates(request, order, small, 7));
    munit_assert_size(request.size(), ==, 75);
    for (uint64_t i = 0; i < 22; ++i) {
        munit_assert_uint64(request[i], ==, i);
    }
    munit_assert_uint64(request.back(), ==, 21);

    // A jump in the last nine blocks puts nearly every pick past the outputs
    std::vector<uint64_t> skewed{100, 200, 300};
    for (uint64_t i = 0; i < 9; ++i) {
        skewed.push_back(1000000000000000ULL + i);
    }
    bsx::xmr::GammaPicker hostile;
    munit_assert_int(0, ==, hostile.init(skewed));
    munit_assert_uint64(hostile.numRctOuts(), ==, 300);
    munit_assert_int(0, !=, bsx::xmr::pickRingCandidates(request, order, hostile, 7));
    munit_assert_size(request.size(), ==, 0);
    munit_assert_size(order.size(), ==, 0);

    bsx::xmr::GammaPicker tiny;
    const std::vector<uint64_t> offsets_5 = uniformOffsets(21, 1);
    munit_assert_int(0, ==, tiny.init(offsets_5));
    munit_assert_uint64(tiny.numRctOuts(), ==, 12);
    munit_assert_int(0, ==, bsx::xmr::pickRingCandidates(request, order, tiny, 3));
    std::map<uint64_t, bsx::xmr::OutsEntry> tiny_chain;
    for (uint64_t index = 0; index < 12; ++index) {
        tiny_chain[index] = {toArray(rct::pkGen()), toArray(rct::pkGen()), true};
    }
    std::vector<bsx::xmr::OutsEntry> tiny_outs;
    for (const uint64_t index : request) {
        tiny_outs.push_back(tiny_chain.at(index));
    }
    const bsx::xmr::RingMember tiny_real{3, tiny_chain[3].key, tiny_chain[3].mask};
    munit_assert_int(0, !=,
                     bsx::xmr::buildRing(ring, position, request, tiny_outs, order, tiny_real));
    return MUNIT_OK;
}

MunitResult test_xmr_distribution_checks(const MunitParameter params[], void *data)
{
    munit_assert_int(0, ==, bsx::xmr::checkDistribution(uniformOffsets(100, 3), 299));
    munit_assert_int(0, !=, bsx::xmr::checkDistribution(uniformOffsets(100, 3), 300));
    munit_assert_int(0, !=, bsx::xmr::checkDistribution(uniformOffsets(10, 3), 1));
    std::vector<uint64_t> unsorted = uniformOffsets(100, 3);
    unsorted[50] = 0;
    munit_assert_int(0, !=, bsx::xmr::checkDistribution(unsorted, 1));
    return MUNIT_OK;
}

bsx::xmr::SpendSource fundedSource(bsx::xmr::Interface &ci, const TestWallet &w, bool to_sub,
                                   uint64_t amount, uint64_t global_index)
{
    const bsx::xmr::Tx tx = sendTx({toDest(to_sub ? w.sub_dest : w.std_dest, amount)}, false);
    std::vector<bsx::xmr::OwnedOutput> owned;
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, w.a, w.spend_pubkeys));
    munit_assert_size(owned.size(), ==, 1);
    bsx::xmr::SpendSource src;
    src.owned = owned[0];
    src.real_position = 7;
    for (size_t i = 0; i < bsx::xmr::RING_SIZE; ++i) {
        bsx::xmr::RingMember member{global_index - 7 + i, toArray(rct::pkGen()),
                                    toArray(rct::pkGen())};
        if (i == src.real_position) {
            member.key = tx.outputs[owned[0].index].key;
            member.mask = tx.commitments[owned[0].index];
        }
        src.ring.push_back(member);
    }
    munit_assert_int(0, ==, ci.subaddressSpendKey(src.spend_key, w.a, w.b, 0, to_sub ? 1 : 0));
    return src;
}

uint64_t ownedAmount(bsx::xmr::Interface &ci, const bsx::xmr::Tx &tx, const TestWallet &w,
                     size_t &count)
{
    std::vector<bsx::xmr::OwnedOutput> owned;
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, w.a, w.spend_pubkeys));
    count = owned.size();
    uint64_t total = 0;
    for (const auto &o : owned) {
        total += o.amount;
    }
    return total;
}

MunitResult test_xmr_build_transfer(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci), to = testWallet(ci);
    const bsx::xmr::SpendAccount account{w.std_dest, w.a};
    const std::vector<bsx::xmr::SpendSource> sources = {
        fundedSource(ci, w, false, 3000000000000, 5000),
        fundedSource(ci, w, true, 2000000000000, 9000)};
    const uint64_t base_fee = 20000, mask = 10000;

    for (const auto *dest : {&to.std_dest, &to.sub_dest}) {
        bsx::xmr::BuiltTx built;
        munit_assert_int(0, ==,
                         bsx::xmr::buildTransfer(built, ci, account, sources,
                                                 {{*dest, 4000000000000}}, base_fee, mask));
        const bsx::xmr::Tx &tx = built.tx;
        munit_assert_size(tx.inputs.size(), ==, 2);
        munit_assert_size(tx.outputs.size(), ==, 2);
        munit_assert_uint64(tx.unlock_time, ==, 0);
        munit_assert_uint64(tx.fee % mask, ==, 0);
        munit_assert_uint64(tx.fee, >=, bsx::xmr::feeFromWeight(base_fee, built.data.size(), mask));
        munit_assert_uint64(tx.fee, <,
                            bsx::xmr::feeFromWeight(base_fee, built.data.size() + 16, mask));
        munit_assert_uint64(built.change, ==, 5000000000000 - 4000000000000 - tx.fee);
        munit_assert_true(memcmp(tx.inputs[0].key_image.data(), tx.inputs[1].key_image.data(), 32) >
                          0);

        munit_assert_size(tx.extra.size(), ==, 44);
        munit_assert_uint8(tx.extra[0], ==, 0x01);
        munit_assert_memory_equal(3, &tx.extra[33], "\x02\x09\x01");
        crypto::public_key R;
        memcpy(R.data, &tx.extra[1], 32);
        crypto::secret_key a;
        for (size_t i = 0; i < 32; ++i) {
            a.data[i] = to.a[31 - i];
        }
        crypto::key_derivation derivation;
        munit_assert_true(crypto::generate_key_derivation(R, a, derivation));
        char hash_data[33];
        memcpy(hash_data, &derivation, 32);
        hash_data[32] = config::HASH_KEY_ENCRYPTED_PAYMENT_ID;
        crypto::hash hash;
        crypto::cn_fast_hash(hash_data, sizeof(hash_data), hash);
        for (size_t i = 0; i < 8; ++i) {
            munit_assert_uint8(tx.extra[36 + i] ^ (unsigned char)hash.data[i], ==, 0);
        }

        size_t count = 0;
        munit_assert_uint64(ownedAmount(ci, tx, to, count), ==, 4000000000000);
        munit_assert_size(count, ==, 1);
        munit_assert_uint64(ownedAmount(ci, tx, w, count), ==, built.change);
        munit_assert_size(count, ==, 1);

        std::vector<unsigned char> txid;
        bsx::xmr::Tx parsed;
        munit_assert_int(0, ==, ci.parseTx(parsed, built.data, &txid));
        munit_assert_true(txid == built.txid);
        for (const auto &input : tx.inputs) {
            std::vector<uint64_t> indices;
            uint64_t index = 0;
            for (const uint64_t offset : input.key_offsets) {
                index += offset;
                indices.push_back(index);
            }
            const auto &src =
                indices[0] == sources[0].ring[0].global_index ? sources[0] : sources[1];
            for (size_t n = 0; n < indices.size(); ++n) {
                munit_assert_uint64(indices[n], ==, src.ring[n].global_index);
            }
        }
    }

    // Each payment is its own output; past one destination and change there's no dummy payment
    // id, and the fee is on the weight, the proof's clawback included
    const TestWallet fee_to = testWallet(ci);
    bsx::xmr::BuiltTx paid;
    munit_assert_int(0, ==,
                     bsx::xmr::buildTransfer(paid, ci, account, sources,
                                             {{to.std_dest, 4000000000000},
                                              {fee_to.std_dest, 20000000000},
                                              {fee_to.sub_dest, 10000000000}},
                                             base_fee, mask));
    const bsx::xmr::Tx &tx = paid.tx;
    munit_assert_size(tx.outputs.size(), ==, 4);
    munit_assert_uint64(paid.amount, ==, 4030000000000);
    const uint64_t weight = bsx::xmr::txWeight(paid.data.size(), 4);
    munit_assert_uint64(weight, >, paid.data.size());
    munit_assert_uint64(tx.fee, >=, bsx::xmr::feeFromWeight(base_fee, weight, mask));
    munit_assert_uint64(tx.fee, <, bsx::xmr::feeFromWeight(base_fee, weight + 16, mask));
    munit_assert_uint64(paid.change, ==, 5000000000000 - 4030000000000 - tx.fee);
    munit_assert_size(tx.extra.size(), ==, 33 + 2 + 4 * 32);
    munit_assert_uint8(tx.extra[0], ==, 0x01);
    munit_assert_memory_equal(2, &tx.extra[33], "\x04\x04");
    size_t count = 0;
    munit_assert_uint64(ownedAmount(ci, tx, to, count), ==, 4000000000000);
    munit_assert_size(count, ==, 1);
    munit_assert_uint64(ownedAmount(ci, tx, fee_to, count), ==, 30000000000);
    munit_assert_size(count, ==, 2);
    munit_assert_uint64(ownedAmount(ci, tx, w, count), ==, paid.change);
    munit_assert_size(count, ==, 1);
    // One address paid twice, and change: three outputs, so still no payment id
    bsx::xmr::BuiltTx twice;
    munit_assert_int(
        0, ==,
        bsx::xmr::buildTransfer(twice, ci, account, sources,
                                {{to.std_dest, 1000000000000}, {to.std_dest, 2000000000000}},
                                base_fee, mask));
    munit_assert_size(twice.tx.outputs.size(), ==, 3);
    munit_assert_size(twice.tx.extra.size(), ==, 33);
    munit_assert_uint64(ownedAmount(ci, twice.tx, to, count), ==, 3000000000000);
    munit_assert_size(count, ==, 2);
    return MUNIT_OK;
}

MunitResult test_xmr_build_sweep(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci), to = testWallet(ci);
    const bsx::xmr::SpendAccount account{w.std_dest, w.a};
    const std::vector<bsx::xmr::SpendSource> sources = {
        fundedSource(ci, w, false, 1000000000000, 700)};
    const uint64_t base_fee = 20000, mask = 10000;

    for (const auto *dest : {&to.std_dest, &to.sub_dest}) {
        bsx::xmr::BuiltTx built;
        munit_assert_int(0, ==,
                         bsx::xmr::buildSweep(built, ci, account, sources, *dest, base_fee, mask));
        munit_assert_size(built.tx.outputs.size(), ==, 2);
        munit_assert_uint64(built.change, ==, 0);
        munit_assert_uint64(built.amount, ==, 1000000000000 - built.tx.fee);
        munit_assert_uint64(built.tx.fee, >=,
                            bsx::xmr::feeFromWeight(base_fee, built.data.size(), mask));
        size_t count = 0;
        munit_assert_uint64(ownedAmount(ci, built.tx, to, count), ==, built.amount);
        munit_assert_size(count, ==, 1);
        munit_assert_uint64(ownedAmount(ci, built.tx, w, count), ==, 0);
        munit_assert_size(count, ==, 0);
    }

    std::set<size_t> positions;
    for (int i = 0; i < 20; ++i) {
        bsx::xmr::BuiltTx built;
        munit_assert_int(
            0, ==, bsx::xmr::buildSweep(built, ci, account, sources, to.std_dest, base_fee, mask));
        std::vector<bsx::xmr::OwnedOutput> owned;
        munit_assert_int(0, ==, ci.findOwnedOutputs(owned, built.tx, to.a, to.spend_pubkeys));
        munit_assert_size(owned.size(), ==, 1);
        positions.insert(owned[0].index);
    }
    munit_assert_size(positions.size(), ==, 2);
    return MUNIT_OK;
}

MunitResult test_xmr_build_refusals(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci), to = testWallet(ci);
    const bsx::xmr::SpendAccount account{w.std_dest, w.a};
    const uint64_t base_fee = 20000, mask = 10000;
    const bsx::xmr::SpendSource good = fundedSource(ci, w, true, 1000000000000, 700);
    bsx::xmr::BuiltTx built;
    auto sweep = [&](const bsx::xmr::SpendAccount &acc, const bsx::xmr::SpendSource &src,
                     const std::vector<unsigned char> &dest) {
        return bsx::xmr::buildSweep(built, ci, acc, {src}, dest, base_fee, mask);
    };
    munit_assert_int(0, ==, sweep(account, good, to.std_dest));

    munit_assert_int(0, !=,
                     bsx::xmr::buildTransfer(built, ci, account, {good},
                                             {{to.std_dest, 1000000000000}}, base_fee, mask));
    munit_assert_int(
        0, !=,
        bsx::xmr::buildTransfer(built, ci, account, {good}, {{to.std_dest, 0}}, base_fee, mask));
    munit_assert_int(0, !=,
                     bsx::xmr::buildSweep(built, ci, account, {}, to.std_dest, base_fee, mask));

    bsx::xmr::SpendSource bad = good;
    bad.spend_key = w.b;
    munit_assert_int(0, !=, sweep(account, bad, to.std_dest));
    bad = good;
    bad.ring[good.real_position].mask = toArray(rct::pkGen());
    munit_assert_int(0, !=, sweep(account, bad, to.std_dest));
    bad = good;
    std::swap(bad.ring[2].global_index, bad.ring[3].global_index);
    munit_assert_int(0, !=, sweep(account, bad, to.std_dest));
    bad = good;
    bad.ring.pop_back();
    munit_assert_int(0, !=, sweep(account, bad, to.std_dest));
    bad = good;
    bad.real_position = bsx::xmr::RING_SIZE;
    munit_assert_int(0, !=, sweep(account, bad, to.std_dest));

    munit_assert_int(0, !=, sweep({to.std_dest, w.a}, good, to.std_dest));
    munit_assert_int(0, !=, sweep({w.sub_dest, w.a}, good, to.std_dest));
    std::vector<unsigned char> integrated = to.std_dest;
    integrated[0] = bsx::xmr::DestKinds::INTEGRATED;
    munit_assert_int(0, !=, sweep(account, good, integrated));
    munit_assert_int(0, !=,
                     sweep(account, good,
                           std::vector<unsigned char>(to.std_dest.begin(), to.std_dest.end() - 1)));
    return MUNIT_OK;
}

MunitResult test_xmr_build_weight_limit(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci), to = testWallet(ci);
    const bsx::xmr::SpendAccount account{w.std_dest, w.a};
    std::vector<bsx::xmr::SpendSource> sources;
    for (uint64_t i = 0; i < 230; ++i) {
        sources.push_back(fundedSource(ci, w, false, 10000000000, 100 + 20 * i));
    }
    bsx::xmr::BuiltTx built;
    munit_assert_int(0, !=,
                     bsx::xmr::buildSweep(built, ci, account, sources, to.std_dest, 20000, 10000));
    return MUNIT_OK;
}

MunitResult test_xmr_can_spend(const MunitParameter params[], void *data)
{
    const uint64_t base_fee = 20000;
    const uint64_t threshold = bsx::xmr::fractionalThreshold(base_fee);
    munit_assert_uint64(
        threshold, ==,
        base_fee * (bsx::xmr::estimateTxWeight(2, 2, 0) - bsx::xmr::estimateTxWeight(1, 2, 0)));
    bsx::xmr::ScannedOutput out;
    out.m_height = 100;
    out.m_output.amount = threshold;
    munit_assert_true(bsx::xmr::canSpend(out, 110, base_fee));
    munit_assert_false(bsx::xmr::canSpend(out, 109, base_fee));
    out.m_output.amount = threshold - 1;
    munit_assert_false(bsx::xmr::canSpend(out, 110, base_fee));
    out.m_output.amount = threshold;
    out.m_unlock_time = out.m_height + CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW;
    munit_assert_true(bsx::xmr::canSpend(out, 160, base_fee));
    munit_assert_false(bsx::xmr::canSpend(out, 159, base_fee));
    out.m_unlock_time = CRYPTONOTE_MAX_BLOCK_NUMBER;
    munit_assert_false(bsx::xmr::canSpend(out, UINT64_MAX, base_fee));
    return MUNIT_OK;
}

MunitResult test_xmr_subaddress_spend_key(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci);
    bsx::secure_bytes key;
    std::vector<unsigned char> pubkey;
    munit_assert_int(0, ==, ci.subaddressSpendKey(key, w.a, w.b, 0, 0));
    munit_assert_true(key == w.b);
    munit_assert_int(0, ==, ci.subaddressSpendKey(key, w.a, w.b, 0, 1));
    munit_assert_int(0, ==, ci.getPubkey(pubkey, key));
    munit_assert_true(pubkey == w.spend_pubkeys[1]);
    std::vector<unsigned char> dest;
    munit_assert_int(0, ==, ci.subaddressDest(dest, w.a, w.spend_pubkeys[0], 3, 7));
    munit_assert_int(0, ==, ci.subaddressSpendKey(key, w.a, w.b, 3, 7));
    munit_assert_int(0, ==, ci.getPubkey(pubkey, key));
    munit_assert_true(std::equal(pubkey.begin(), pubkey.end(), dest.begin() + 1));
    bsx::secure_bytes zero(32, 0);
    munit_assert_int(0, !=, ci.subaddressSpendKey(key, w.a, zero, 0, 1));
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"xmr_fee_rules", test_xmr_fee_rules, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_gamma_picker", test_xmr_gamma_picker, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_ring_building", test_xmr_ring_building, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_distribution_checks", test_xmr_distribution_checks, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_build_transfer", test_xmr_build_transfer, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_build_sweep", test_xmr_build_sweep, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_build_refusals", test_xmr_build_refusals, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"xmr_build_weight_limit", test_xmr_build_weight_limit, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_can_spend", test_xmr_can_spend, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_subaddress_spend_key", test_xmr_subaddress_spend_key, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_xmr_spend_tests() { return tests; }
