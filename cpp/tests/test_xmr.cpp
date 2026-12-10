/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "BSXContext.h"
#include "coin_config.h"
#include "coins/xmr/xmr.h"
#include "common/base58.h"
#include "common/varint.h"
#include "crypto/crypto.h"
#include "cryptonote_config.h"
#include "ringct/rctOps.h"
#include "util/random.h"
#if BSX_WALLET_XMR
#include "device/device_default.hpp"
#include "ringct/bulletproofs_plus.h"
#include "ringct/rctSigs.h"
#endif

#include <secp256k1.h>
#include <secp256k1_ed25519.h>

#include <array>
#include <cstring>
#include <functional>
#include <span>

#include "xmr_test_helpers.h"

MunitResult test_xmr_keys_match_ed25519_module(const MunitParameter params[], void *data)
{
    for (int i = 0; i < 16; ++i) {
        crypto::public_key pk;
        crypto::secret_key sk;
        crypto::generate_keys(pk, sk);
        unsigned char pk_module[32];
        munit_assert_int(0, ==,
                         crypto_scalarmult_ed25519_base_noclamp(
                             pk_module, reinterpret_cast<const unsigned char *>(sk.data)));
        munit_assert_memory_equal(32, pk_module, pk.data);

        unsigned char wide[64], k[32];
        munit_assert_int(0, ==, bsx::get_strong_random_bytes(wide, sizeof(wide)));
        crypto_core_ed25519_scalar_reduce(k, wide);
        crypto::secret_key k_monero;
        memcpy(k_monero.data, k, 32);
        crypto::public_key pk_monero;
        munit_assert_true(crypto::secret_key_to_public_key(k_monero, pk_monero));
        munit_assert_int(0, ==, crypto_scalarmult_ed25519_base_noclamp(pk_module, k));
        munit_assert_memory_equal(32, pk_module, pk_monero.data);
    }
    return MUNIT_OK;
}

static std::vector<unsigned char> randomKey()
{
    unsigned char wide[64], k_le[32];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(wide, sizeof(wide)));
    crypto_core_ed25519_scalar_reduce(k_le, wide);
    std::vector<unsigned char> k(32);
    reverse32(k.data(), k_le);
    return k;
}

MunitResult test_xmr_swap_keys(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);

    std::vector<unsigned char> k(32, 0);
    munit_assert_false(ci.verifyKey(k));
    k[31] = 8;
    munit_assert_false(ci.verifyKey(k));
    k[31] = 9;
    munit_assert_true(ci.verifyKey(k));
    std::vector<unsigned char> l(ed25519_sc_group_order_be, ed25519_sc_group_order_be + 32);
    munit_assert_false(ci.verifyKey(l));
    l[31] -= 1;
    munit_assert_true(ci.verifyKey(l));

    const std::vector<unsigned char> a = randomKey(), b = randomKey();
    std::vector<unsigned char> A, B, S, AB;
    munit_assert_int(0, ==, ci.getPubkey(A, a));
    munit_assert_int(0, ==, ci.getPubkey(B, b));
    crypto::secret_key a_monero;
    reverse32((unsigned char *)a_monero.data, a.data());
    crypto::public_key A_monero;
    munit_assert_true(crypto::secret_key_to_public_key(a_monero, A_monero));
    munit_assert_memory_equal(32, A.data(), A_monero.data);

    bsx::secure_bytes s;
    munit_assert_int(0, ==, ci.sumKeys(s, a, b));
    munit_assert_int(0, ==, ci.getPubkey(S, s));
    munit_assert_int(0, ==, ci.sumPubkeys(AB, A, B));
    munit_assert_memory_equal(32, S.data(), AB.data());

    munit_assert_true(ci.verifyPubkey(A));
    std::vector<unsigned char> identity(32, 0);
    identity[0] = 1;
    munit_assert_false(ci.verifyPubkey(identity));
    munit_assert_false(ci.verifyPubkey(std::vector<unsigned char>(32, 0xff)));
    munit_assert_int(0, !=, ci.getPubkey(A, std::vector<unsigned char>(32, 0)));
    return MUNIT_OK;
}

MunitResult test_xmr_dleag(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);

    const std::vector<unsigned char> k = randomKey(), msg32 = randomKey();
    std::vector<unsigned char> other32 = msg32;
    other32[31] ^= 1;
    std::vector<unsigned char> proof;
    munit_assert_int(0, ==, ci.proveDLEAG(proof, k, msg32.data()));
    munit_assert_size(proof.size(), ==, bsx::xmr::Interface::dleagSize());
    munit_assert_true(ci.verifyDLEAG(proof, msg32.data()));
    munit_assert_false(ci.verifyDLEAG(proof, other32.data()));
    munit_assert_false(ci.verifyDLEAG(proof, nullptr));

    std::vector<unsigned char> pk_secp256k1, pk_ed25519, K;
    munit_assert_int(0, ==, ci.dleagPubkeys(pk_secp256k1, pk_ed25519, proof, msg32.data()));
    secp256k1_pubkey pubkey;
    munit_assert_int(1, ==, secp256k1_ec_pubkey_create(context.m_ctx, &pubkey, k.data()));
    unsigned char compressed[33];
    size_t compressed_len = sizeof(compressed);
    munit_assert_int(1, ==,
                     secp256k1_ec_pubkey_serialize(context.m_ctx, compressed, &compressed_len,
                                                   &pubkey, SECP256K1_EC_COMPRESSED));
    munit_assert_memory_equal(33, pk_secp256k1.data(), compressed);
    munit_assert_int(0, ==, ci.getPubkey(K, k));
    munit_assert_memory_equal(32, pk_ed25519.data(), K.data());

    std::vector<unsigned char> unbound;
    munit_assert_int(0, ==, ci.proveDLEAG(unbound, k, nullptr));
    munit_assert_true(ci.verifyDLEAG(unbound, nullptr));
    munit_assert_false(ci.verifyDLEAG(unbound, msg32.data()));

    // The proof's signatures don't cover its commitments, so anyone can swap one to make their
    // weighted sum infinity, which has no encoding to compare with the proven key
    std::vector<unsigned char> infinite = proof;
    const size_t commitments = 65 + 64 + 64;
    std::vector<secp256k1_pubkey> terms(251);
    std::vector<const secp256k1_pubkey *> term_ptrs;
    for (size_t i = 1; i < 252; ++i) {
        unsigned char weight[32] = {};
        weight[31 - i / 8] = (unsigned char)(1 << (i % 8));
        munit_assert_int(1, ==,
                         secp256k1_ec_pubkey_parse(context.m_ctx, &terms[i - 1],
                                                   &infinite[commitments + i * 33], 33));
        munit_assert_int(1, ==,
                         secp256k1_ec_pubkey_tweak_mul(context.m_ctx, &terms[i - 1], weight));
        term_ptrs.push_back(&terms[i - 1]);
    }
    secp256k1_pubkey sum;
    munit_assert_int(
        1, ==,
        secp256k1_ec_pubkey_combine(context.m_ctx, &sum, term_ptrs.data(), term_ptrs.size()));
    munit_assert_int(1, ==, secp256k1_ec_pubkey_negate(context.m_ctx, &sum));
    compressed_len = sizeof(compressed);
    munit_assert_int(1, ==,
                     secp256k1_ec_pubkey_serialize(context.m_ctx, &infinite[commitments],
                                                   &compressed_len, &sum, SECP256K1_EC_COMPRESSED));
    munit_assert_false(ci.verifyDLEAG(infinite, msg32.data()));

    proof[proof.size() / 2] ^= 1;
    munit_assert_false(ci.verifyDLEAG(proof, msg32.data()));
    munit_assert_int(0, !=, ci.dleagPubkeys(pk_secp256k1, pk_ed25519, proof, msg32.data()));
    return MUNIT_OK;
}

MunitResult test_xmr_addresses(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::MAINNET);

    std::vector<unsigned char> Ks, Kv;
    munit_assert_int(0, ==, ci.getPubkey(Ks, randomKey()));
    munit_assert_int(0, ==, ci.getPubkey(Kv, randomKey()));
    for (unsigned char kind : {bsx::xmr::DestKinds::STANDARD, bsx::xmr::DestKinds::SUBADDRESS}) {
        std::vector<unsigned char> dest{kind};
        dest.insert(dest.end(), Ks.begin(), Ks.end());
        dest.insert(dest.end(), Kv.begin(), Kv.end());
        std::string address;
        munit_assert_int(0, ==, ci.getAddressForScript(address, dest));
        munit_assert_char(address[0], ==, kind == bsx::xmr::DestKinds::STANDARD ? '4' : '8');
        std::vector<unsigned char> script;
        munit_assert_int(0, ==, ci.getScriptForAddress(script, address));
        munit_assert_true(script == dest);

        std::string corrupt = address;
        corrupt[corrupt.size() - 1] = corrupt.back() == '1' ? '2' : '1';
        munit_assert_int(0, !=, ci.getScriptForAddress(script, corrupt));
    }

    std::string keys(Ks.begin(), Ks.end());
    keys.append(Kv.begin(), Kv.end());
    const std::string integrated = tools::base58::encode_addr(
        config::CRYPTONOTE_PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX, keys + std::string(8, '\x01'));
    int address_type;
    std::vector<unsigned char> address_data, script;
    munit_assert_int(0, ==, ci.decodeAddress(address_type, address_data, integrated));
    munit_assert_int(address_type, ==, bsx::xmr::DestKinds::INTEGRATED);
    munit_assert_size(address_data.size(), ==, 72);
    munit_assert_int(0, !=, ci.getScriptForAddress(script, integrated));
    munit_assert(ci.addressRefusal(integrated) == "integrated");

    const std::string stagenet =
        tools::base58::encode_addr(config::stagenet::CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX, keys);
    munit_assert_int(0, !=, ci.decodeAddress(address_type, address_data, stagenet));
    return MUNIT_OK;
}

MunitResult test_xmr_subaddresses(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);

    unsigned char secret[32];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(secret, sizeof(secret)));
    bsx::secure_bytes b, a, b2, a2;
    munit_assert_int(0, ==, ci.walletKeysFromSecret(b, a, secret));
    munit_assert_int(0, ==, ci.walletKeysFromSecret(b2, a2, secret));
    munit_assert_true(b == b2 && a == a2);
    munit_assert_true(ci.verifyKey(b) && ci.verifyKey(a));
    std::vector<unsigned char> B, A;
    munit_assert_int(0, ==, ci.getPubkey(B, b));
    munit_assert_int(0, ==, ci.getPubkey(A, a));

    std::vector<unsigned char> dest;
    munit_assert_int(0, ==, ci.subaddressDest(dest, a, B, 0, 0));
    munit_assert_int(dest[0], ==, bsx::xmr::DestKinds::STANDARD);
    munit_assert_memory_equal(32, &dest[1], B.data());
    munit_assert_memory_equal(32, &dest[33], A.data());

    crypto::secret_key a_monero;
    reverse32((unsigned char *)a_monero.data, a.data());
    std::vector<std::vector<unsigned char>> seen;
    for (auto [major, minor] : {std::pair<uint32_t, uint32_t>{0, 1}, {1, 0}, {3, 7}}) {
        munit_assert_int(0, ==, ci.subaddressDest(dest, a, B, major, minor));
        munit_assert_int(dest[0], ==, bsx::xmr::DestKinds::SUBADDRESS);
        for (const auto &other : seen) {
            munit_assert_false(other == dest);
        }
        seen.push_back(dest);

        crypto::public_key D, C;
        memcpy(D.data, &dest[1], 32);
        memcpy(C.data, &dest[33], 32);
        crypto::public_key R_unused;
        crypto::secret_key r;
        crypto::generate_keys(R_unused, r);
        const crypto::public_key R =
            rct::rct2pk(rct::scalarmultKey(rct::pk2rct(D), rct::sk2rct(r)));
        crypto::key_derivation sender_derivation, receiver_derivation;
        munit_assert_true(crypto::generate_key_derivation(C, r, sender_derivation));
        crypto::public_key P, recovered;
        munit_assert_true(crypto::derive_public_key(sender_derivation, 2, D, P));
        munit_assert_true(crypto::generate_key_derivation(R, a_monero, receiver_derivation));
        munit_assert_true(
            crypto::derive_subaddress_public_key(P, receiver_derivation, 2, recovered));
        munit_assert_memory_equal(32, recovered.data, D.data);
    }
    return MUNIT_OK;
}

MunitResult test_xmr_tx(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);

    unsigned char secret[32];
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(secret, sizeof(secret)));
    bsx::secure_bytes b, a;
    munit_assert_int(0, ==, ci.walletKeysFromSecret(b, a, secret));
    std::vector<unsigned char> B, std_dest, sub_dest;
    munit_assert_int(0, ==, ci.getPubkey(B, b));
    munit_assert_int(0, ==, ci.subaddressDest(std_dest, a, B, 0, 0));
    munit_assert_int(0, ==, ci.subaddressDest(sub_dest, a, B, 0, 1));
    auto recipient = [](const std::vector<unsigned char> &dest, uint64_t amount) {
        Recipient rc;
        memcpy(rc.spend.data, &dest[1], 32);
        memcpy(rc.view.data, &dest[33], 32);
        rc.subaddress = dest[0] == bsx::xmr::DestKinds::SUBADDRESS;
        rc.amount = amount;
        return rc;
    };
    const std::vector<std::vector<unsigned char>> spend_pubkeys{
        std::vector<unsigned char>(std_dest.begin() + 1, std_dest.begin() + 33),
        std::vector<unsigned char>(sub_dest.begin() + 1, sub_dest.begin() + 33)};

    const bsx::xmr::Tx tx =
        sendTx({recipient(std_dest, 1500000000000), recipient(sub_dest, 250000000000)}, false);
    std::vector<unsigned char> bytes, bytes2, txid, txid2;
    munit_assert_int(0, ==, ci.serializeTx(bytes, tx));
    bsx::xmr::Tx parsed;
    munit_assert_int(0, ==, ci.parseTx(parsed, bytes, &txid));
    munit_assert_true(parsed == tx);
    munit_assert_int(0, ==, ci.serializeTx(bytes2, parsed));
    munit_assert_true(bytes2 == bytes);
    munit_assert_int(0, ==, ci.parseTx(parsed, bytes, &txid2));
    munit_assert_true(txid2 == txid);
    bytes2 = bytes;
    bytes2.back() ^= 1;
    munit_assert_int(0, ==, ci.parseTx(parsed, bytes2, &txid2));
    munit_assert_false(txid2 == txid);
    bsx::xmr::Tx later = tx;
    later.unlock_time = 10;
    munit_assert_int(0, ==, ci.serializeTx(bytes2, later));
    munit_assert_int(0, ==, ci.parseTx(parsed, bytes2, &txid2));
    munit_assert_false(txid2 == txid);

    std::vector<bsx::xmr::OwnedOutput> owned;
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, a, spend_pubkeys));
    munit_assert_size(owned.size(), ==, 2);
    for (size_t i = 0; i < 2; ++i) {
        munit_assert_size(owned[i].index, ==, i);
        munit_assert_size(owned[i].spend_pubkey_index, ==, i);
        rct::key mask, commitment;
        memcpy(mask.bytes, owned[i].mask.data(), 32);
        memcpy(commitment.bytes, tx.commitments[i].data(), 32);
        munit_assert_true(rct::equalKeys(rct::commit(owned[i].amount, mask), commitment));
    }
    munit_assert_uint64(owned[0].amount, ==, 1500000000000);
    munit_assert_uint64(owned[1].amount, ==, 250000000000);

#if BSX_WALLET_XMR
    rct::rctSig rv;
    rv.type = rct::RCTTypeBulletproofPlus;
    for (size_t i = 0; i < tx.outputs.size(); ++i) {
        rct::ecdhTuple ecdh;
        memset(&ecdh, 0, sizeof(ecdh));
        memcpy(ecdh.amount.bytes, tx.ecdh_amounts[i].data(), 8);
        rv.ecdhInfo.push_back(ecdh);
        rct::ctkey out_pk;
        memcpy(out_pk.mask.bytes, tx.commitments[i].data(), 32);
        rv.outPk.push_back(out_pk);
    }
    hw::core::device_default dev;
    for (const auto &o : owned) {
        crypto::key_derivation derivation;
        memcpy(&derivation, o.derivation.data(), 32);
        crypto::ec_scalar amount_key;
        crypto::derivation_to_scalar(derivation, o.index, amount_key);
        rct::key shared_secret, mask;
        memcpy(shared_secret.bytes, &amount_key, 32);
        munit_assert_uint64(rct::decodeRctSimple(rv, shared_secret, o.index, mask, dev), ==,
                            o.amount);
    }
#endif

    bsx::secure_bytes b_other, a_other;
    munit_assert_int(0, ==, bsx::get_strong_random_bytes(secret, sizeof(secret)));
    munit_assert_int(0, ==, ci.walletKeysFromSecret(b_other, a_other, secret));
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, a_other, spend_pubkeys));
    munit_assert_size(owned.size(), ==, 0);

    bsx::xmr::Tx forged = tx;
    memcpy(forged.commitments[1].data(), rct::pkGen().bytes, 32);
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, forged, a, spend_pubkeys));
    munit_assert_size(owned.size(), ==, 1);
    munit_assert_size(owned[0].index, ==, 0);
    forged = tx;
    *forged.outputs[0].view_tag ^= 1;
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, forged, a, spend_pubkeys));
    munit_assert_size(owned.size(), ==, 1);
    munit_assert_size(owned[0].index, ==, 1);

    bytes2 = bytes;
    bytes2[0] = 1;
    munit_assert_int(0, !=, ci.parseTx(parsed, bytes2));
    bytes2.assign(bytes.begin(), bytes.begin() + bytes.size() / 2);
    munit_assert_int(0, !=, ci.parseTx(parsed, bytes2));
    forged = tx;
    forged.rct_type = 5;
    munit_assert_int(0, !=, ci.serializeTx(bytes2, forged));

    const bsx::xmr::Tx coinbase = sendTx({recipient(std_dest, 600000000000000)}, true);
    munit_assert_int(0, ==, ci.serializeTx(bytes, coinbase));
    munit_assert_int(0, ==, ci.parseTx(parsed, bytes, &txid));
    munit_assert_true(parsed == coinbase);
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, parsed, a, spend_pubkeys));
    munit_assert_size(owned.size(), ==, 1);
    munit_assert_uint64(owned[0].amount, ==, 600000000000000);
    const rct::key identity = rct::identity();
    munit_assert_memory_equal(32, owned[0].mask.data(), identity.bytes);
    return MUNIT_OK;
}

MunitResult test_xmr_pruned_tx(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci);
    const bsx::xmr::Tx tx =
        sendTx({toDest(w.std_dest, 1500000000000), toDest(w.sub_dest, 250000000000)}, false);
    std::vector<unsigned char> bytes, pruned_txid;
    munit_assert_int(0, ==, ci.serializeTx(bytes, tx));
    const std::array<unsigned char, 32> txid = txidOf(ci, tx);

    const std::vector<unsigned char> pruned(bytes.begin(), bytes.end() - tx.prunable.size());
    const crypto::hash prunable_hash = crypto::cn_fast_hash(tx.prunable.data(), tx.prunable.size());
    const std::span<const unsigned char> hash_span((const unsigned char *)prunable_hash.data, 32);
    bsx::xmr::Tx pruned_tx;
    munit_assert_int(0, ==, ci.parsePrunedTx(pruned_tx, pruned, hash_span, &pruned_txid));
    munit_assert_memory_equal(32, pruned_txid.data(), txid.data());
    bsx::xmr::Tx expected = tx;
    expected.prunable.clear();
    munit_assert_true(pruned_tx == expected);

    std::vector<bsx::xmr::OwnedOutput> owned;
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, pruned_tx, w.a, w.spend_pubkeys));
    munit_assert_size(owned.size(), ==, 2);
    munit_assert_uint64(owned[0].amount, ==, 1500000000000);
    munit_assert_uint64(owned[1].amount, ==, 250000000000);

    crypto::hash other_hash = prunable_hash;
    other_hash.data[0] ^= 1;
    munit_assert_int(
        0, ==,
        ci.parsePrunedTx(pruned_tx, pruned,
                         std::span<const unsigned char>((const unsigned char *)other_hash.data, 32),
                         &pruned_txid));
    munit_assert_memory_not_equal(32, pruned_txid.data(), txid.data());
    munit_assert_int(0, !=, ci.parsePrunedTx(pruned_tx, bytes, hash_span));
    munit_assert_int(0, !=, ci.parsePrunedTx(pruned_tx, pruned, hash_span.first(31)));
    return MUNIT_OK;
}

MunitResult test_xmr_version_1_tx(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci);
    // A pre-RingCT sweep as monerod prunes it: its prefix, with ring size 1 and a clear amount
    const bsx::xmr::Tx paid = sendTx({toDest(w.std_dest, 70000000000)}, true);
    std::vector<unsigned char> v1;
    auto varint = [&v1](uint64_t v) { tools::write_varint(std::back_inserter(v1), v); };
    varint(1);
    varint(0);
    varint(1);
    v1.push_back(0x02);
    varint(2016727327);
    varint(1);
    varint(5000);
    const rct::key key_image = rct::pkGen();
    v1.insert(v1.end(), key_image.bytes, key_image.bytes + 32);
    varint(paid.outputs.size());
    for (const auto &out : paid.outputs) {
        varint(out.amount);
        v1.push_back(0x03);
        v1.insert(v1.end(), out.key.begin(), out.key.end());
        v1.push_back(*out.view_tag);
    }
    varint(paid.extra.size());
    v1.insert(v1.end(), paid.extra.begin(), paid.extra.end());

    munit_assert_true(ci.isVersion1Tx(v1));
    bsx::xmr::Tx tx;
    const std::vector<unsigned char> unknown(32, 0);
    munit_assert_int(0, !=, ci.parsePrunedTx(tx, v1, unknown));

    std::vector<unsigned char> v2;
    munit_assert_int(0, ==, ci.serializeTx(v2, sendTx({toDest(w.std_dest, 1000000000000)}, false)));
    munit_assert_false(ci.isVersion1Tx(v2));
    munit_assert_false(ci.isVersion1Tx({}));
    const std::vector<unsigned char> unterminated{0x81};
    munit_assert_false(ci.isVersion1Tx(unterminated));
    const std::vector<unsigned char> non_canonical{0x81, 0x00};
    munit_assert_false(ci.isVersion1Tx(non_canonical));
    return MUNIT_OK;
}

static std::vector<unsigned char> blockId(bsx::xmr::Interface &ci, const bsx::xmr::Block &block)
{
    std::vector<unsigned char> bytes, bytes2, id;
    bsx::xmr::Block parsed;
    munit_assert_int(0, ==, ci.serializeBlock(bytes, block));
    munit_assert_int(0, ==, ci.parseBlock(parsed, bytes, &id));
    munit_assert_true(parsed == block);
    munit_assert_int(0, ==, ci.serializeBlock(bytes2, parsed));
    munit_assert_true(bytes2 == bytes);
    munit_assert_size(id.size(), ==, 32);
    return id;
}

MunitResult test_xmr_blocks(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet w = testWallet(ci);
    const bsx::xmr::Tx tx1 = sendTx({toDest(w.std_dest, 1000000000000)}, false);
    const bsx::xmr::Tx tx2 = sendTx({toDest(w.sub_dest, 2000000000000)}, false);
    const bsx::xmr::Block block = testBlock(w, 1000, {txidOf(ci, tx1), txidOf(ci, tx2)});
    const std::vector<unsigned char> id = blockId(ci, block);
    munit_assert_true(blockId(ci, block) == id);

    const std::vector<std::function<void(bsx::xmr::Block &)>> changes = {
        [](bsx::xmr::Block &b) { b.minor_version++; },
        [](bsx::xmr::Block &b) { b.timestamp++; },
        [](bsx::xmr::Block &b) { b.prev_id[0] ^= 1; },
        [](bsx::xmr::Block &b) { b.nonce++; },
        [](bsx::xmr::Block &b) { b.miner_tx.inputs[0].height++; },
        [](bsx::xmr::Block &b) { b.miner_tx.outputs[0].amount++; },
        [](bsx::xmr::Block &b) { std::swap(b.tx_hashes[0], b.tx_hashes[1]); },
        [](bsx::xmr::Block &b) { b.tx_hashes[1][31] ^= 1; },
        [](bsx::xmr::Block &b) { b.tx_hashes.pop_back(); },
    };
    for (const auto &change : changes) {
        bsx::xmr::Block changed = block;
        change(changed);
        munit_assert_false(blockId(ci, changed) == id);
    }

    std::vector<std::array<unsigned char, 32>> tx_hashes(6);
    for (auto &tx_hash : tx_hashes) {
        munit_assert_int(0, ==, bsx::get_strong_random_bytes(tx_hash.data(), tx_hash.size()));
    }
    std::vector<std::vector<unsigned char>> ids;
    bsx::xmr::Block counted = block;
    for (size_t count = 0; count <= tx_hashes.size(); ++count) {
        counted.tx_hashes.assign(tx_hashes.begin(), tx_hashes.begin() + count);
        const std::vector<unsigned char> counted_id = blockId(ci, counted);
        for (const auto &earlier : ids) {
            munit_assert_false(earlier == counted_id);
        }
        ids.push_back(counted_id);
    }

    std::vector<unsigned char> bytes, crafted;
    bsx::xmr::Block parsed;
    munit_assert_int(0, ==, ci.serializeBlock(bytes, block));
    crafted = bytes;
    crafted.push_back(0);
    munit_assert_int(0, !=, ci.parseBlock(parsed, crafted));
    crafted.assign(bytes.begin(), bytes.end() - 1);
    munit_assert_int(0, !=, ci.parseBlock(parsed, crafted));

    bsx::xmr::Block not_coinbase = block;
    not_coinbase.miner_tx = tx1;
    munit_assert_int(0, !=, ci.serializeBlock(crafted, not_coinbase));
    std::vector<unsigned char> miner_bytes, tx1_bytes;
    munit_assert_int(0, ==, ci.serializeTx(miner_bytes, block.miner_tx));
    munit_assert_int(0, ==, ci.serializeTx(tx1_bytes, tx1));
    const size_t header_size = bytes.size() - miner_bytes.size() - 1 - 32 * block.tx_hashes.size();
    crafted.assign(bytes.begin(), bytes.begin() + header_size);
    crafted.insert(crafted.end(), tx1_bytes.begin(), tx1_bytes.end());
    crafted.push_back(0);
    munit_assert_int(0, !=, ci.parseBlock(parsed, crafted));
    return MUNIT_OK;
}

#if BSX_WALLET_XMR
MunitResult test_xmr_ringct_proofs_verify(const MunitParameter params[], void *data)
{
    const std::vector<uint64_t> amounts{0, 123456789012, 0xffffffffffffffff};
    rct::keyV masks;
    for (size_t i = 0; i < amounts.size(); ++i)
        masks.push_back(rct::skGen());
    rct::BulletproofPlus proof = rct::bulletproof_plus_PROVE(amounts, masks);
    munit_assert_true(rct::bulletproof_plus_VERIFY(proof));
    proof.d1 = rct::skGen();
    munit_assert_false(rct::bulletproof_plus_VERIFY(proof));

    hw::core::device_default dev;
    const size_t ring_size = 16, index = 7;
    const uint64_t amount = 50000;
    rct::ctkeyV ring(ring_size);
    for (auto &member : ring) {
        member.dest = rct::pkGen();
        member.mask = rct::pkGen();
    }
    rct::ctkey in_sk;
    rct::skpkGen(in_sk.dest, ring[index].dest);
    in_sk.mask = rct::skGen();
    ring[index].mask = rct::commit(amount, in_sk.mask);
    const rct::key a = rct::skGen();
    const rct::key pseudo_out = rct::commit(amount, a);
    const rct::key message = rct::skGen();
    rct::clsag sig = rct::proveRctCLSAGSimple(message, ring, in_sk, a, pseudo_out, index, dev);
    munit_assert_true(rct::verRctCLSAGSimple(message, sig, ring, pseudo_out));
    munit_assert_false(rct::verRctCLSAGSimple(rct::skGen(), sig, ring, pseudo_out));
    return MUNIT_OK;
}
#endif

MunitResult test_xmr_scan_follows_consensus_limits(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::xmr::Interface ci(&context, bsx::ChainParams::REGTEST);
    const TestWallet user = testWallet(ci);
    std::vector<bsx::xmr::OwnedOutput> owned;
    const auto found = [&](const bsx::xmr::Tx &tx, uint8_t block_version) -> int {
        return 0 == ci.findOwnedOutputs(owned, tx, user.a, user.spend_pubkeys, block_version)
                   ? (int)owned.size()
                   : -1;
    };

    std::vector<Recipient> to(16, toDest(user.std_dest, 1000000));
    munit_assert_int(found(sendTx(to, false), 16), ==, 16);
    to.push_back(toDest(user.std_dest, 1000000));
    munit_assert_int(found(sendTx(to, false), 16), ==, -1);
    munit_assert_int(found(sendTx(to, true), 16), ==, 17);

    bsx::xmr::Tx untagged = sendTx({toDest(user.std_dest, 1000000)}, false);
    untagged.outputs[0].view_tag.reset();
    munit_assert_int(found(untagged, 16), ==, -1);
    munit_assert_int(found(untagged, 15), ==, 1);
    munit_assert_int(found(untagged, 0), ==, 1);

    // The tx key in a later field than a relayable extra holds isn't tried
    const bsx::xmr::Tx paid = sendTx({toDest(user.std_dest, 1000000)}, false);
    const auto keyed = [&](size_t before) {
        bsx::xmr::Tx tx = paid;
        tx.extra.clear();
        for (size_t k = 0; k < before; ++k) {
            crypto::public_key K;
            crypto::secret_key x;
            crypto::generate_keys(K, x);
            tx.extra.push_back(0x01);
            pushPubkey(tx.extra, K);
        }
        tx.extra.insert(tx.extra.end(), paid.extra.begin(), paid.extra.end());
        return tx;
    };
    munit_assert_int(found(keyed(31), 16), ==, 1);
    munit_assert_int(found(keyed(32), 16), ==, 0);
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"xmr_keys_match_ed25519_module", test_xmr_keys_match_ed25519_module, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_scan_follows_consensus_limits", test_xmr_scan_follows_consensus_limits, NULL,
     NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_swap_keys", test_xmr_swap_keys, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_dleag", test_xmr_dleag, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_addresses", test_xmr_addresses, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_subaddresses", test_xmr_subaddresses, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_tx", test_xmr_tx, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_pruned_tx", test_xmr_pruned_tx, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_version_1_tx", test_xmr_version_1_tx, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"xmr_blocks", test_xmr_blocks, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#if BSX_WALLET_XMR
    {(char *)"xmr_ringct_proofs_verify", test_xmr_ringct_proofs_verify, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
#endif
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_xmr_tests() { return tests; }
