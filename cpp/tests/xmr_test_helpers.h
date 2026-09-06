/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "munit.h"

#include "coins/xmr/xmr.h"
#include "crypto/crypto.h"
#include "ringct/rctOps.h"
#include "util/random.h"

#include <array>
#include <cstring>
#include <vector>

struct Recipient {
    crypto::public_key spend;
    crypto::public_key view;
    bool subaddress;
    uint64_t amount;
};

inline void pushPubkey(std::vector<unsigned char> &extra, const crypto::public_key &K)
{
    extra.insert(extra.end(), (const unsigned char *)K.data, (const unsigned char *)K.data + 32);
}

// Pays each recipient the way Monero's generate_output_ephemeral_keys does
inline bsx::xmr::Tx sendTx(const std::vector<Recipient> &to, bool coinbase)
{
    bsx::xmr::Tx tx;
    tx.version = 2;
    bsx::xmr::TxInput in;
    if (coinbase) {
        in.coinbase = true;
        in.height = 100;
    } else {
        for (uint64_t k = 0; k < 16; ++k) {
            in.key_offsets.push_back(1000 + k);
        }
        memcpy(in.key_image.data(), rct::pkGen().bytes, 32);
    }
    tx.inputs.push_back(in);

    crypto::public_key R;
    crypto::secret_key r;
    crypto::generate_keys(R, r);
    std::vector<crypto::public_key> additional;
    for (size_t i = 0; i < to.size(); ++i) {
        crypto::public_key R_i;
        crypto::secret_key r_i;
        crypto::generate_keys(R_i, r_i);
        if (to[i].subaddress) {
            R_i = rct::rct2pk(rct::scalarmultKey(rct::pk2rct(to[i].spend), rct::sk2rct(r_i)));
        }
        additional.push_back(R_i);

        crypto::key_derivation derivation;
        munit_assert_true(
            crypto::generate_key_derivation(to[i].view, to[i].subaddress ? r_i : r, derivation));
        bsx::xmr::TxOutput out;
        crypto::public_key P;
        munit_assert_true(crypto::derive_public_key(derivation, i, to[i].spend, P));
        memcpy(out.key.data(), P.data, 32);
        crypto::view_tag view_tag;
        crypto::derive_view_tag(derivation, i, view_tag);
        out.view_tag = (unsigned char)view_tag.data;

        if (coinbase) {
            out.amount = to[i].amount;
        } else {
            crypto::ec_scalar amount_key;
            crypto::derivation_to_scalar(derivation, i, amount_key);
            rct::key shared_secret;
            memcpy(shared_secret.bytes, &amount_key, 32);
            rct::ecdhTuple ecdh;
            ecdh.mask = rct::genCommitmentMask(shared_secret);
            ecdh.amount = rct::d2h(to[i].amount);
            const rct::key commitment = rct::commit(to[i].amount, ecdh.mask);
            rct::ecdhEncode(ecdh, shared_secret, true);
            std::array<unsigned char, 8> ecdh_amount;
            memcpy(ecdh_amount.data(), ecdh.amount.bytes, 8);
            tx.ecdh_amounts.push_back(ecdh_amount);
            std::array<unsigned char, 32> c;
            memcpy(c.data(), commitment.bytes, 32);
            tx.commitments.push_back(c);
        }
        tx.outputs.push_back(out);
    }

    tx.extra.push_back(0x01);
    pushPubkey(tx.extra, R);
    tx.extra.push_back(0x04);
    tx.extra.push_back((unsigned char)additional.size());
    for (const auto &R_i : additional) {
        pushPubkey(tx.extra, R_i);
    }
    if (!coinbase) {
        tx.rct_type = 6;
        tx.fee = 30000000;
        tx.prunable.resize(64);
        munit_assert_int(0, ==,
                         bsx::get_strong_random_bytes(tx.prunable.data(), tx.prunable.size()));
    }
    return tx;
}

struct TestWallet {
    bsx::secure_bytes b, a;
    std::vector<unsigned char> std_dest, sub_dest;
    std::vector<std::vector<unsigned char>> spend_pubkeys;
};

inline TestWallet testWallet(bsx::xmr::Interface &ci)
{
    TestWallet w;
    unsigned char secret[32];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(secret, sizeof(secret)));
    munit_assert_int(0, ==, ci.walletKeysFromSecret(w.b, w.a, secret));
    std::vector<unsigned char> B;
    munit_assert_int(0, ==, ci.getPubkey(B, w.b));
    munit_assert_int(0, ==, ci.subaddressDest(w.std_dest, w.a, B, 0, 0));
    munit_assert_int(0, ==, ci.subaddressDest(w.sub_dest, w.a, B, 0, 1));
    w.spend_pubkeys = {std::vector<unsigned char>(w.std_dest.begin() + 1, w.std_dest.begin() + 33),
                       std::vector<unsigned char>(w.sub_dest.begin() + 1, w.sub_dest.begin() + 33)};
    return w;
}

inline Recipient toDest(const std::vector<unsigned char> &dest, uint64_t amount)
{
    Recipient rc;
    memcpy(rc.spend.data, &dest[1], 32);
    memcpy(rc.view.data, &dest[33], 32);
    rc.subaddress = dest[0] == bsx::xmr::DestKinds::SUBADDRESS;
    rc.amount = amount;
    return rc;
}

inline std::array<unsigned char, 32> txidOf(bsx::xmr::Interface &ci, const bsx::xmr::Tx &tx)
{
    std::vector<unsigned char> bytes, txid;
    bsx::xmr::Tx parsed;
    munit_assert_int(0, ==, ci.serializeTx(bytes, tx));
    munit_assert_int(0, ==, ci.parseTx(parsed, bytes, &txid));
    std::array<unsigned char, 32> out;
    memcpy(out.data(), txid.data(), out.size());
    return out;
}

inline bsx::xmr::Block testBlock(const TestWallet &w, uint64_t height,
                                 const std::vector<std::array<unsigned char, 32>> &tx_hashes)
{
    bsx::xmr::Block block;
    block.major_version = 16;
    block.minor_version = 16;
    block.timestamp = 1700000000 + height * 120;
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(block.prev_id.data(), 32));
    block.nonce = 12345;
    block.miner_tx = sendTx({toDest(w.std_dest, 600000000000)}, true);
    block.miner_tx.inputs[0].height = height;
    block.tx_hashes = tx_hashes;
    return block;
}
