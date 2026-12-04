/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "glue_config.h"
#include "munit.h"

#include "BSXModule.h"
#include "bsx/types.h"
#include "coins/ltc/ltc.h"
#include "coins/types.h"
#include "util/log.h"
#include "util/str.h"

#include <cmath>
#include <limits>
#include <string>
#include <vector>

static bsx::BSXModule module;

void *setup_test_verify_sc_lock_tx(const MunitParameter params[], void *user_data)
{
    module.setDataDir("/tmp/mbsx_unittests");
    module.setDataChainType(bsx::ChainParams::REGTEST);
    module.m_bridge_enabled = false;
    writeGlueKey("/tmp/mbsx_unittests");
    munit_assert(0 == module.initialise(false));
    return nullptr;
}

void teardown_test_verify_sc_lock_tx(void *fixture) { module.finalise(); }

static void append_outpoint(std::vector<unsigned char> &utxo_data,
                            std::shared_ptr<bsx::CoinInterface> c_i,
                            const std::vector<unsigned char> &txid, int n)
{
    auto outpoint = c_i->getOutpoint();
    memcpy(outpoint->txid_data(), txid.data(), 32);
    outpoint->setVout(n);
    munit_assert(36 == outpoint->to_bytes(utxo_data, true));
}

// A distinct p2wpkh-shaped scriptPubKey per tag
static std::vector<unsigned char> make_script(unsigned char tag)
{
    std::vector<unsigned char> script(22, tag);
    script[0] = 0x00;
    script[1] = 0x14;
    return script;
}

static bsx::SwapInput make_request_output(std::shared_ptr<bsx::CoinInterface> c_i,
                                          const std::vector<unsigned char> &txid, int n,
                                          int64_t value)
{
    bsx::SwapInput swap_input;
    swap_input.m_outpoint = c_i->getOutpoint();
    memcpy(swap_input.m_outpoint->txid_data(), txid.data(), 32);
    swap_input.m_outpoint->setVout(n);
    swap_input.m_output = c_i->getOutput();
    swap_input.m_output->setValue(value);
    *swap_input.m_output->script() = make_script(0x11);
    return swap_input;
}

static bsx::SwapFeeOutput make_fee_output(const std::vector<unsigned char> &script, int64_t value)
{
    bsx::SwapFeeOutput fee_output;
    fee_output.m_script = script;
    fee_output.m_value = value;
    return fee_output;
}

// Builds a lock tx a spending swap_inputs and paying outs, then fills in the
// swap_info fields verifySCLockTxOutputs reads. lock_script identifies which of
// outs is the lock output, as verifySCLockTx would have done.
static void build_lock_tx_a(bsx::SwapInfo &swap_info, std::shared_ptr<bsx::CoinInterface> c_i,
                            const std::vector<bsx::SwapInput> &swap_inputs,
                            const std::vector<std::pair<int64_t, std::vector<unsigned char>>> &outs,
                            const std::vector<unsigned char> &lock_script,
                            const std::vector<unsigned char> &change_script, int64_t fee_rate)
{
    auto tx = c_i->getTransaction();
    for (const auto &swap_input : swap_inputs) {
        auto txin = tx->makeInput();
        munit_assert(0 == txin->setPrevout(swap_input.m_outpoint.get()));
        txin->setSequence(0xffffffff);
        tx->m_vin.push_back(std::move(txin));
    }
    swap_info.m_lock_a_txo_n = -1;
    for (size_t i = 0; i < outs.size(); i++) {
        auto txout = tx->makeOutput();
        txout->setValue(outs[i].first);
        *txout->script() = outs[i].second;
        tx->m_vout.push_back(std::move(txout));
        if (outs[i].second == lock_script) {
            swap_info.m_lock_a_txo_n = i;
        }
    }
    swap_info.m_lock_tx_a.clear();
    munit_assert(0 < tx->to_bytes(swap_info.m_lock_tx_a, false, false));
    swap_info.m_change_script = change_script;
    swap_info.m_fee_rate_from = fee_rate;
}

// Output values don't change the vsize, so placeholders serve
static int64_t network_fee(std::shared_ptr<bsx::CoinInterface> c_i,
                           const std::vector<bsx::SwapInput> &swap_inputs, size_t num_outputs,
                           int64_t fee_rate)
{
    bsx::SwapInfo swap_info;
    std::vector<std::pair<int64_t, std::vector<unsigned char>>> outs(num_outputs,
                                                                     {0, make_script(0x11)});
    build_lock_tx_a(swap_info, c_i, swap_inputs, outs, {}, {}, fee_rate);

    auto tx = c_i->getTransaction();
    munit_assert(0 <
                 tx->from_bytes(swap_info.m_lock_tx_a.data(), swap_info.m_lock_tx_a.size(), false));
    std::vector<std::vector<std::vector<unsigned char>>> witness_stacks;
    for (size_t i = 0; i < swap_inputs.size(); i++) {
        std::vector<std::vector<unsigned char>> witness_stack;
        c_i->getP2WPKHDummyWitness(witness_stack);
        witness_stacks.push_back(std::move(witness_stack));
    }
    size_t vsize =
        c_i->getTxVSize(tx.get(), 0, c_i->getWitnessStackSerialisedLength(witness_stacks));
    return static_cast<int64_t>(std::ceil(fee_rate * vsize / 1000.0));
}

MunitResult test_verify_sc_lock_tx_inputs(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));

    auto ci_from = module.ci(bsx::Coins::LTC);
    munit_assert(ci_from != nullptr);

    std::string str_error;
    bsx::SwapInfo swap_info;

    std::vector<unsigned char> txid_0, txid_1;
    munit_assert(
        0 == bsx::decode_hex(txid_0,
                             "0101010101010101010101010101010101010101010101010101010101010101"));
    munit_assert(
        0 == bsx::decode_hex(txid_1,
                             "0202020202020202020202020202020202020202020202020202020202020202"));

    // Build a lock tx spending two known prevouts
    auto tx = ci_from->getTransaction();
    for (size_t i = 0; i < 2; ++i) {
        auto txin = tx->makeInput();
        auto txinp = dynamic_cast<bsx::ltc::Input *>(txin.get());
        munit_assert(txinp != nullptr);
        memcpy(txinp->m_prevout.m_txid, (i == 0 ? txid_0 : txid_1).data(), 32);
        txinp->m_prevout.m_n = i;
        txinp->m_sequence = 0xffffffff;
        tx->m_vin.push_back(std::move(txin));
    }
    {
        auto txout = tx->makeOutput();
        txout->setValue(1000);
        tx->m_vout.push_back(std::move(txout));
    }
    munit_assert(0 < tx->to_bytes(swap_info.m_lock_tx_a, false, false));

    std::vector<unsigned char> utxo_data;
    append_outpoint(utxo_data, ci_from, txid_0, 0);
    append_outpoint(utxo_data, ci_from, txid_1, 1);

    // Exact match
    munit_assert(0 == ci_from->verifySCLockTxInputs(swap_info, utxo_data, str_error));

    // Order of the encoded utxos doesn't matter
    std::vector<unsigned char> utxo_data_reversed;
    append_outpoint(utxo_data_reversed, ci_from, txid_1, 1);
    append_outpoint(utxo_data_reversed, ci_from, txid_0, 0);
    munit_assert(0 == ci_from->verifySCLockTxInputs(swap_info, utxo_data_reversed, str_error));

    // Missing input
    std::vector<unsigned char> utxo_data_missing;
    append_outpoint(utxo_data_missing, ci_from, txid_0, 0);
    munit_assert(0 != ci_from->verifySCLockTxInputs(swap_info, utxo_data_missing, str_error));

    // Extra utxo
    std::vector<unsigned char> utxo_data_extra = utxo_data;
    append_outpoint(utxo_data_extra, ci_from, txid_0, 2);
    munit_assert(0 != ci_from->verifySCLockTxInputs(swap_info, utxo_data_extra, str_error));

    // Wrong vout
    std::vector<unsigned char> utxo_data_bad_vout;
    append_outpoint(utxo_data_bad_vout, ci_from, txid_0, 0);
    append_outpoint(utxo_data_bad_vout, ci_from, txid_1, 0);
    munit_assert(0 != ci_from->verifySCLockTxInputs(swap_info, utxo_data_bad_vout, str_error));

    // Odd sized utxo data
    std::vector<unsigned char> utxo_data_truncated = utxo_data;
    utxo_data_truncated.resize(utxo_data_truncated.size() - 4);
    munit_assert(0 != ci_from->verifySCLockTxInputs(swap_info, utxo_data_truncated, str_error));

    // Empty utxo data
    std::vector<unsigned char> utxo_data_empty;
    munit_assert(0 != ci_from->verifySCLockTxInputs(swap_info, utxo_data_empty, str_error));

    // Undecodable tx
    bsx::SwapInfo swap_info_bad_tx;
    swap_info_bad_tx.m_lock_tx_a.resize(4);
    munit_assert(0 != ci_from->verifySCLockTxInputs(swap_info_bad_tx, utxo_data, str_error));

    // A BIP68 relative lock keeps the signed tx out of every mempool while the
    // counterparty holds it.
    {
        bsx::SwapInfo swap_info_bip68 = swap_info;
        auto tx = ci_from->getTransaction();
        munit_assert(0 < tx->from_bytes(swap_info_bip68.m_lock_tx_a.data(),
                                        swap_info_bip68.m_lock_tx_a.size(), false));
        tx->m_vin[0]->setSequence(0x00400001);
        swap_info_bip68.m_lock_tx_a.clear();
        munit_assert(0 < tx->to_bytes(swap_info_bip68.m_lock_tx_a, false, false));
        munit_assert(0 != ci_from->verifySCLockTxInputs(swap_info_bip68, utxo_data, str_error));
    }

    return MUNIT_OK;
}

MunitResult test_verify_sc_lock_tx_outputs(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));

    auto ci_from = module.ci(bsx::Coins::LTC);
    munit_assert(ci_from != nullptr);

    std::string str_error;

    std::vector<unsigned char> txid_0, txid_1;
    munit_assert(
        0 == bsx::decode_hex(txid_0,
                             "0101010101010101010101010101010101010101010101010101010101010101"));
    munit_assert(
        0 == bsx::decode_hex(txid_1,
                             "0202020202020202020202020202020202020202020202020202020202020202"));

    const std::vector<unsigned char> lock_script = make_script(0x01);
    const std::vector<unsigned char> change_script = make_script(0x02);
    const std::vector<unsigned char> fee_script_0 = make_script(0x03);
    const std::vector<unsigned char> fee_script_1 = make_script(0x04);
    const std::vector<unsigned char> other_script = make_script(0x05);

    const int64_t input_value = 1000000;
    const int64_t lock_value = 900000;
    const int64_t fee_value = 4500;
    const int64_t fee_rate = ci_from->minFeeRate();

    std::vector<bsx::SwapInput> request_outputs;
    request_outputs.push_back(make_request_output(ci_from, txid_0, 0, input_value));

    std::vector<bsx::SwapFeeOutput> fee_outputs;
    fee_outputs.push_back(make_fee_output(fee_script_0, fee_value));
    fee_outputs.push_back(make_fee_output(fee_script_1, fee_value));

    const int64_t dust = ci_from->dustThreshold();
    const int64_t miner_fee_2 = network_fee(ci_from, request_outputs, 2, fee_rate);
    const int64_t miner_fee_3 = network_fee(ci_from, request_outputs, 3, fee_rate);
    const int64_t miner_fee_4 = network_fee(ci_from, request_outputs, 4, fee_rate);
    const int64_t change_value = input_value - lock_value - (fee_value * 2) - miner_fee_4;

    // Lock, change and both fees present, exactly the network fee to miners
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(swap_info, ci_from, request_outputs,
                        {{lock_value, lock_script},
                         {fee_value, fee_script_0},
                         {change_value, change_script},
                         {fee_value, fee_script_1}},
                        lock_script, change_script, fee_rate);
        munit_assert(0 == ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // No fees owed, lock and change only
    {
        bsx::SwapInfo swap_info;
        std::vector<bsx::SwapFeeOutput> no_fees;
        build_lock_tx_a(
            swap_info, ci_from, request_outputs,
            {{lock_value, lock_script}, {input_value - lock_value - miner_fee_2, change_script}},
            lock_script, change_script, fee_rate);
        munit_assert(0 == ci_from->verifySCLockTxOutputs(swap_info, no_fees, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // An output paying somewhere else entirely
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(swap_info, ci_from, request_outputs,
                        {{lock_value, lock_script},
                         {fee_value, fee_script_0},
                         {fee_value, fee_script_1},
                         {change_value, other_script}},
                        lock_script, change_script, fee_rate);
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // Fee output paying more than is owed
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(swap_info, ci_from, request_outputs,
                        {{lock_value, lock_script},
                         {fee_value * 2, fee_script_0},
                         {fee_value, fee_script_1},
                         {change_value - fee_value, change_script}},
                        lock_script, change_script, fee_rate);
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // A fee output that is owed but missing
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(swap_info, ci_from, request_outputs,
                        {{lock_value, lock_script},
                         {fee_value, fee_script_0},
                         {change_value + fee_value, change_script}},
                        lock_script, change_script, fee_rate);
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // Two change outputs
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(swap_info, ci_from, request_outputs,
                        {{lock_value, lock_script},
                         {fee_value, fee_script_0},
                         {fee_value, fee_script_1},
                         {change_value / 2, change_script},
                         {change_value - (change_value / 2), change_script}},
                        lock_script, change_script, fee_rate);
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // Change output shrunk, the difference burnt to miners
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(swap_info, ci_from, request_outputs,
                        {{lock_value, lock_script},
                         {fee_value, fee_script_0},
                         {fee_value, fee_script_1},
                         {change_value - (dust * 10), change_script}},
                        lock_script, change_script, fee_rate);
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // No change output, but it would only have held dust
    {
        bsx::SwapInfo swap_info;
        std::vector<bsx::SwapInput> dust_change_inputs;
        dust_change_inputs.push_back(make_request_output(
            ci_from, txid_0, 0, lock_value + (fee_value * 2) + miner_fee_3 + dust));
        build_lock_tx_a(
            swap_info, ci_from, dust_change_inputs,
            {{lock_value, lock_script}, {fee_value, fee_script_0}, {fee_value, fee_script_1}},
            lock_script, change_script, fee_rate);
        munit_assert(0 == ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, dust_change_inputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // Nor the fee that change output would have paid, and not a satoshi more
    auto change_out = ci_from->getTransaction()->makeOutput();
    *change_out->script() = change_script;
    const int64_t change_fee =
        static_cast<int64_t>(std::ceil(fee_rate * change_out->get_bytes_size() / 1000.0));
    munit_assert(change_fee > 0);
    for (int64_t over : {int64_t(0), int64_t(1)}) {
        bsx::SwapInfo swap_info;
        std::vector<bsx::SwapInput> dropped_change_inputs;
        dropped_change_inputs.push_back(make_request_output(
            ci_from, txid_0, 0,
            lock_value + (fee_value * 2) + miner_fee_3 + dust + change_fee + over));
        build_lock_tx_a(
            swap_info, ci_from, dropped_change_inputs,
            {{lock_value, lock_script}, {fee_value, fee_script_0}, {fee_value, fee_script_1}},
            lock_script, change_script, fee_rate);
        const int rv = ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, dropped_change_inputs,
                                                      swap_info.m_fee_rate_from, str_error);
        munit_assert_int(rv == 0, ==, over == 0);
    }

    // With a change output kept, none was dropped to pay for
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(swap_info, ci_from, request_outputs,
                        {{lock_value, lock_script},
                         {fee_value, fee_script_0},
                         {fee_value, fee_script_1},
                         {change_value - dust - change_fee, change_script}},
                        lock_script, change_script, fee_rate);
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // No change output, burning more than dust
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(
            swap_info, ci_from, request_outputs,
            {{lock_value, lock_script}, {fee_value, fee_script_0}, {fee_value, fee_script_1}},
            lock_script, change_script, fee_rate);
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // A satoshi under the relay floor
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(swap_info, ci_from, request_outputs,
                        {{lock_value, lock_script},
                         {fee_value, fee_script_0},
                         {change_value + 1, change_script},
                         {fee_value, fee_script_1}},
                        lock_script, change_script, fee_rate);
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // The same tx passes once the fee rate makes that miner fee expected
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(
            swap_info, ci_from, request_outputs,
            {{lock_value, lock_script}, {fee_value, fee_script_0}, {fee_value, fee_script_1}},
            lock_script, change_script, 1000000);
        munit_assert(0 == ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // Or once the lock is held to a rate of its own, above the swap's
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(
            swap_info, ci_from, request_outputs,
            {{lock_value, lock_script}, {fee_value, fee_script_0}, {fee_value, fee_script_1}},
            lock_script, change_script, fee_rate);
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
        munit_assert(0 == ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         1000000, str_error));
    }

    // Spending an input the swap request never offered
    {
        bsx::SwapInfo swap_info;
        std::vector<bsx::SwapInput> unknown_inputs;
        unknown_inputs.push_back(make_request_output(ci_from, txid_1, 0, input_value));
        build_lock_tx_a(swap_info, ci_from, unknown_inputs,
                        {{lock_value, lock_script},
                         {fee_value, fee_script_0},
                         {fee_value, fee_script_1},
                         {change_value, change_script}},
                        lock_script, change_script, fee_rate);
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // Outputs worth more than the inputs
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(swap_info, ci_from, request_outputs,
                        {{lock_value, lock_script},
                         {fee_value, fee_script_0},
                         {fee_value, fee_script_1},
                         {change_value + input_value, change_script}},
                        lock_script, change_script, fee_rate);
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // Lock output index not set by verifySCLockTx
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(swap_info, ci_from, request_outputs,
                        {{lock_value, lock_script},
                         {fee_value, fee_script_0},
                         {fee_value, fee_script_1},
                         {change_value, change_script}},
                        lock_script, change_script, fee_rate);
        swap_info.m_lock_a_txo_n = -1;
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // No change script to compare against
    {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(swap_info, ci_from, request_outputs,
                        {{lock_value, lock_script},
                         {fee_value, fee_script_0},
                         {fee_value, fee_script_1},
                         {change_value, change_script}},
                        lock_script, change_script, fee_rate);
        swap_info.m_change_script.clear();
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    // A change value no chain accepts: negative, or one that overflows the sum
    for (const int64_t bad_change : {int64_t{-1}, std::numeric_limits<int64_t>::max()}) {
        bsx::SwapInfo swap_info;
        build_lock_tx_a(swap_info, ci_from, request_outputs,
                        {{lock_value, lock_script},
                         {fee_value, fee_script_0},
                         {bad_change, change_script},
                         {fee_value, fee_script_1}},
                        lock_script, change_script, fee_rate);
        str_error.clear();
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
        munit_assert(str_error.find("out of range") != std::string::npos);
    }

    // Undecodable tx
    {
        bsx::SwapInfo swap_info;
        swap_info.m_lock_tx_a.resize(4);
        swap_info.m_lock_a_txo_n = 0;
        swap_info.m_change_script = change_script;
        munit_assert(0 != ci_from->verifySCLockTxOutputs(swap_info, fee_outputs, request_outputs,
                                                         swap_info.m_fee_rate_from, str_error));
    }

    return MUNIT_OK;
}

static std::vector<unsigned char>
make_tx(std::shared_ptr<bsx::CoinInterface> c_i, const bsx::SwapInput &input,
        const std::vector<std::pair<int64_t, std::vector<unsigned char>>> &outs)
{
    auto tx = c_i->getTransaction();
    auto txin = tx->makeInput();
    munit_assert(0 == txin->setPrevout(input.m_outpoint.get()));
    tx->m_vin.push_back(std::move(txin));
    for (const auto &out : outs) {
        auto txout = tx->makeOutput();
        txout->setValue(out.first);
        *txout->script() = out.second;
        tx->m_vout.push_back(std::move(txout));
    }
    std::vector<unsigned char> data;
    munit_assert(0 < tx->to_bytes(data, false, false));
    return data;
}

MunitResult test_verify_tx_fee_outputs(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    auto c_i = module.ci(bsx::Coins::LTC);
    std::vector<unsigned char> txid(32, 0x01);
    const auto input = make_request_output(c_i, txid, 0, 1000000);
    const auto lock_script = make_script(0x01);
    bsx::SwapFeeOutput fee;
    fee.m_script = make_script(0x03);
    fee.m_value = 4500;
    std::string str_error;

    const auto with_fee = make_tx(c_i, input, {{900000, lock_script}, {4500, fee.m_script}});
    const auto without = make_tx(c_i, input, {{900000, lock_script}});
    const auto short_fee = make_tx(c_i, input, {{900000, lock_script}, {4499, fee.m_script}});
    munit_assert(0 == c_i->verifyTxFeeOutputs(with_fee, {fee}, str_error));
    munit_assert(1 == c_i->verifyTxFeeOutputs(without, {fee}, str_error));
    munit_assert(1 == c_i->verifyTxFeeOutputs(short_fee, {fee}, str_error));
    munit_assert(1 == c_i->verifyTxFeeOutputs(with_fee, {fee, fee}, str_error));
    munit_assert(0 == c_i->verifyTxFeeOutputs(without, {}, str_error));
    return MUNIT_OK;
}

MunitResult test_lock_b_fee_error(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    auto c_i = module.ci(bsx::Coins::LTC);
    std::vector<unsigned char> txid(32, 0x01);
    const auto input = make_request_output(c_i, txid, 0, 1000000);
    const auto lock_script = make_script(0x01);
    const auto fee_script = make_script(0x03);
    std::string fee_address;
    munit_assert(0 == c_i->getAddressForScript(fee_address, fee_script));

    std::vector<bsx::npb::FeeOutput> outputs(2);
    outputs[0].payer = bsx::npb::FEE_PARTY_PROVIDER;
    outputs[0].lock = bsx::npb::FEE_LOCK_B;
    outputs[0].coin = bsx::Coins::LTC;
    outputs[0].address = fee_address;
    outputs[0].amount = 4500;
    outputs[1].payer = bsx::npb::FEE_PARTY_APP;
    outputs[1].lock = bsx::npb::FEE_LOCK_A;
    outputs[1].coin = bsx::Coins::BTC;
    outputs[1].address = "not checked here";
    outputs[1].amount = 1000;

    BSX_SCOPED_LOCK lock(module.m_mtx_db);
    munit_assert(0 == module.openDB());
    auto make_offer = [&](unsigned char n, const std::vector<bsx::npb::FeeOutput> &fees) {
        bsx::OfferData offer;
        offer.m_offer_id.assign(28, n);
        offer.m_request_id.assign(28, n);
        munit_assert(0 == bsx::npb::packFeeOutputs(offer.m_fee_outputs, fees));
        return offer;
    };
    auto swap = [&](unsigned char n, const std::vector<unsigned char> &offer_id,
                    const std::vector<unsigned char> *lock_tx_b) {
        bsx::SwapInfo swap_info;
        swap_info.m_swap_id.assign(28, n);
        swap_info.m_offer_id = offer_id;
        swap_info.m_coin_to = bsx::Coins::LTC;
        if (lock_tx_b) {
            bsx::SwapTx stx;
            stx.m_swap_id = swap_info.m_swap_id;
            stx.m_tx_type = bsx::TxTypes::B_LOCK;
            stx.m_coin_type = bsx::Coins::LTC;
            stx.m_txid.assign(32, n);
            stx.m_tx_data = *lock_tx_b;
            int64_t rowid;
            munit_assert(0 == module.saveSwapTx(rowid, stx));
        }
        return swap_info;
    };
    std::string str_error;
    const auto paid = make_tx(c_i, input, {{900000, lock_script}, {4500, fee_script}});
    const auto unpaid = make_tx(c_i, input, {{900000, lock_script}});

    const auto no_fees = make_offer(0x60, {});
    munit_assert(0 == module.saveOffer(no_fees));
    munit_assert(0 == module.lockBFeeError(str_error, swap(0x70, no_fees.m_offer_id, nullptr)));

    const auto no_lock_b_fees = make_offer(0x61, {outputs[1]});
    munit_assert(0 == module.saveOffer(no_lock_b_fees));
    munit_assert(0 ==
                 module.lockBFeeError(str_error, swap(0x71, no_lock_b_fees.m_offer_id, nullptr)));

    const auto offer = make_offer(0x62, outputs);
    munit_assert(0 == module.saveOffer(offer));
    const auto &offer_id = offer.m_offer_id;
    munit_assert(2 == module.lockBFeeError(str_error, swap(0x72, offer_id, nullptr)));
    munit_assert(1 == module.lockBFeeError(str_error, swap(0x73, offer_id, &unpaid)));
    munit_assert(0 == module.lockBFeeError(str_error, swap(0x74, offer_id, &paid)));
    munit_assert(0 == module.closeDB());
    return MUNIT_OK;
}

MunitResult test_verify_sc_lock_spend_tx_payout(const MunitParameter params[], void *data)
{
    munit_assert(0 == module.addCi(bsx::Coins::LTC));
    auto ci_from = module.ci(bsx::Coins::LTC);
    munit_assert(ci_from != nullptr);

    bsx::SwapInfo swap_info;
    swap_info.m_participating = true;
    swap_info.m_Kal.assign(33, 0x02);
    swap_info.m_Kaf.assign(33, 0x03);
    std::vector<unsigned char> lock_script, lock_dest;
    munit_assert(0 == ci_from->getScriptLockTxScript(lock_script, swap_info.m_Kal.data(),
                                                     swap_info.m_Kaf.data()));
    munit_assert(0 == ci_from->getScriptDest(lock_dest, lock_script));
    const std::vector<unsigned char> txid(32, 0x01);
    build_lock_tx_a(swap_info, ci_from, {make_request_output(ci_from, txid, 0, 1001000)},
                    {{1000000, lock_dest}}, lock_dest, make_script(0x33), 1000);
    swap_info.m_amount_from = 1000000;
    swap_info.m_script_to = make_script(0x22);

    auto set_payout = [&](const std::vector<unsigned char> &script) {
        auto txout = ci_from->getOutput();
        txout->setValue(990000);
        *txout->script() = script;
        swap_info.m_lock_tx_spend_a_vout.clear();
        munit_assert(0 < txout->to_bytes(swap_info.m_lock_tx_spend_a_vout));
    };
    const std::vector<bsx::SwapFeeOutput> fee_to_dest = {
        make_fee_output(swap_info.m_script_to, 1000)};
    std::string str_error;

    set_payout(make_script(0x44));
    munit_assert(1 == ci_from->verifySCLockSpendTx(swap_info, fee_to_dest, str_error));
    munit_assert_string_equal(str_error.c_str(), "Lock spend payout does not pay the destination");

    set_payout(swap_info.m_script_to);
    str_error.clear();
    ci_from->verifySCLockSpendTx(swap_info, fee_to_dest, str_error);
    munit_assert(str_error != "Lock spend payout does not pay the destination");
    return MUNIT_OK;
}

// The watches take txids from a setup's txs as stored, so each must be the whole of its field
MunitResult test_verify_sc_lock_txs_refuse_trailing_bytes(const MunitParameter params[], void *data)
{
    for (int coin : {bsx::Coins::LTC, bsx::Coins::PART}) {
        munit_assert(module.ci(coin) || 0 == module.addCi(coin));
        auto c_i = module.ci(coin);
        auto tx = c_i->getTransaction();
        tx->m_vin.push_back(tx->makeInput());
        auto txout = tx->makeOutput();
        txout->setValue(1000);
        tx->m_vout.push_back(std::move(txout));
        std::vector<unsigned char> exact;
        munit_assert(0 < tx->to_bytes(exact));
        std::vector<unsigned char> longer(exact);
        longer.push_back(0);
        const auto refused_at_decode = [](const std::string &str_error) {
            return str_error.find("decode failed") != std::string::npos;
        };

        bsx::SwapInfo swap_info;
        swap_info.m_lock_tx_a = exact;
        swap_info.m_lock_refund_tx_a = exact;
        swap_info.m_lock_refund_spend_tx_a = exact;
        std::string str_error;
        c_i->verifySCLockTx(swap_info, str_error);
        munit_assert_false(refused_at_decode(str_error));
        str_error.clear();
        c_i->verifySCLockRefundTx(swap_info, str_error);
        munit_assert_false(refused_at_decode(str_error));
        str_error.clear();
        c_i->verifySCLockRefundSpendTx(swap_info, str_error);
        munit_assert_false(refused_at_decode(str_error));

        swap_info.m_lock_tx_a = longer;
        munit_assert(0 != c_i->verifySCLockTx(swap_info, str_error));
        munit_assert_string_equal(str_error.c_str(), "tx decode failed");
        swap_info.m_lock_tx_a = exact;

        swap_info.m_lock_refund_tx_a = longer;
        munit_assert(0 != c_i->verifySCLockRefundTx(swap_info, str_error));
        munit_assert(str_error.starts_with("tx_refund decode failed"));
        swap_info.m_lock_refund_tx_a = exact;

        swap_info.m_lock_refund_spend_tx_a = longer;
        munit_assert(0 != c_i->verifySCLockRefundSpendTx(swap_info, str_error));
        munit_assert(str_error.starts_with("tx_refund_spend decode failed"));
    }
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"verify_sc_lock_tx_inputs", test_verify_sc_lock_tx_inputs,
     setup_test_verify_sc_lock_tx, teardown_test_verify_sc_lock_tx, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"verify_sc_lock_tx_outputs", test_verify_sc_lock_tx_outputs,
     setup_test_verify_sc_lock_tx, teardown_test_verify_sc_lock_tx, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"verify_tx_fee_outputs", test_verify_tx_fee_outputs, setup_test_verify_sc_lock_tx,
     teardown_test_verify_sc_lock_tx, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"lock_b_fee_error", test_lock_b_fee_error, setup_test_verify_sc_lock_tx,
     teardown_test_verify_sc_lock_tx, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"verify_sc_lock_spend_tx_payout", test_verify_sc_lock_spend_tx_payout,
     setup_test_verify_sc_lock_tx, teardown_test_verify_sc_lock_tx, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"verify_sc_lock_txs_refuse_trailing_bytes",
     test_verify_sc_lock_txs_refuse_trailing_bytes, setup_test_verify_sc_lock_tx,
     teardown_test_verify_sc_lock_tx, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_verify_sc_lock_tx_tests() { return tests; }
