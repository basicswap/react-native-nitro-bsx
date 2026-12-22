/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "xmr.h"

#include "util/log.h"
#include "util/str.h"

#include "common/varint.h"
#include "crypto/crypto.h"
#include "crypto/hash.h"
#include "cryptonote_config.h"
#include "ringct/rctOps.h"
#include "ringct/rctTypes.h"
#include "serialization/binary_archive.h"
#include "serialization/crypto.h"
#include "span.h"

#include <secp256k1.h>
#include <secp256k1_ed25519.h>

#include <cstring>
#include <iterator>
#include <limits>
#include <sstream>

namespace bsx {
namespace xmr {

namespace {

// The variant tags and tx extra tags of cryptonote_basic.h and tx_extra.h
constexpr uint8_t TAG_TXIN_GEN = 0xff;
constexpr uint8_t TAG_TXIN_TO_KEY = 0x2;
constexpr uint8_t TAG_TXOUT_TO_KEY = 0x2;
constexpr uint8_t TAG_TXOUT_TO_TAGGED_KEY = 0x3;
constexpr uint8_t TX_EXTRA_TAG_PUBKEY = 0x01;
constexpr uint8_t TX_EXTRA_NONCE = 0x02;
constexpr uint8_t TX_EXTRA_MERGE_MINING_TAG = 0x03;
constexpr uint8_t TX_EXTRA_TAG_ADDITIONAL_PUBKEYS = 0x04;
constexpr uint8_t TX_EXTRA_MYSTERIOUS_MINERGATE_TAG = 0xDE;
constexpr size_t TX_EXTRA_NONCE_MAX_COUNT = 255;
// Tag, amount, ring size and key image; tag, amount and key
constexpr size_t MIN_KEY_INPUT_BYTES = 1 + 1 + 1 + 32;
constexpr size_t MIN_OUTPUT_BYTES = 1 + 1 + 32;
// monerod's CRYPTONOTE_MAX_TX_SIZE, above which it refuses to parse a tx blob
constexpr size_t MAX_TX_SIZE = 1000000;

bool readPrefix(binary_archive<false> &ar, Tx &tx, bool coinbase_v1 = false)
{
    ar.serialize_varint(tx.version);
    if (!ar.good() ||
        (tx.version != CURRENT_TRANSACTION_VERSION && !(coinbase_v1 && tx.version == 1))) {
        return false;
    }
    ar.serialize_varint(tx.unlock_time);

    size_t count = 0;
    ar.begin_array(count);
    // Only a lone input can be the miner tx's gen input, any other is a key input
    if (!ar.good() || count == 0 ||
        count > ar.remaining_bytes() / (1 == count ? 1 : MIN_KEY_INPUT_BYTES)) {
        return false;
    }
    // Consensus gives a miner tx exactly one input, a txin_gen
    if (coinbase_v1 && 1 != count) {
        return false;
    }
    tx.inputs.resize(count);
    for (auto &in : tx.inputs) {
        uint8_t tag = 0;
        ar.read_variant_tag(tag);
        if (coinbase_v1 && tag != TAG_TXIN_GEN) {
            return false;
        }
        if (tag == TAG_TXIN_GEN) {
            if (count != 1) {
                return false;
            }
            in.coinbase = true;
            ar.serialize_varint(in.height);
        } else if (tag == TAG_TXIN_TO_KEY) {
            ar.serialize_varint(in.amount);
            size_t num_offsets = 0;
            ar.begin_array(num_offsets);
            if (!ar.good() || num_offsets > ar.remaining_bytes()) {
                return false;
            }
            in.key_offsets.resize(num_offsets);
            for (auto &offset : in.key_offsets) {
                ar.serialize_varint(offset);
            }
            ar.serialize_blob(in.key_image.data(), in.key_image.size());
        } else {
            return false;
        }
        if (!ar.good()) {
            return false;
        }
    }
    if (tx.version != CURRENT_TRANSACTION_VERSION && !tx.inputs[0].coinbase) {
        return false;
    }

    ar.begin_array(count);
    if (!ar.good() || count > ar.remaining_bytes() / MIN_OUTPUT_BYTES) {
        return false;
    }
    tx.outputs.resize(count);
    for (auto &out : tx.outputs) {
        ar.serialize_varint(out.amount);
        uint8_t tag = 0;
        ar.read_variant_tag(tag);
        if (tag != TAG_TXOUT_TO_KEY && tag != TAG_TXOUT_TO_TAGGED_KEY) {
            return false;
        }
        ar.serialize_blob(out.key.data(), out.key.size());
        if (tag == TAG_TXOUT_TO_TAGGED_KEY) {
            unsigned char view_tag = 0;
            ar.serialize_blob(&view_tag, 1);
            out.view_tag = view_tag;
        }
        if (!ar.good()) {
            return false;
        }
    }

    ar.begin_array(count);
    if (!ar.good() || count > ar.remaining_bytes()) {
        return false;
    }
    tx.extra.resize(count);
    if (count > 0) {
        ar.serialize_blob(tx.extra.data(), count);
    }
    return ar.good();
}

bool writePrefix(binary_archive<true> &ar, const Tx &tx)
{
    uint64_t version = tx.version, unlock_time = tx.unlock_time;
    ar.serialize_varint(version);
    ar.serialize_varint(unlock_time);
    ar.begin_array(tx.inputs.size());
    for (const auto &in : tx.inputs) {
        if (in.coinbase) {
            ar.write_variant_tag(TAG_TXIN_GEN);
            uint64_t height = in.height;
            ar.serialize_varint(height);
            continue;
        }
        ar.write_variant_tag(TAG_TXIN_TO_KEY);
        uint64_t amount = in.amount;
        ar.serialize_varint(amount);
        ar.begin_array(in.key_offsets.size());
        for (uint64_t offset : in.key_offsets) {
            ar.serialize_varint(offset);
        }
        ar.serialize_blob((void *)in.key_image.data(), in.key_image.size());
    }
    ar.begin_array(tx.outputs.size());
    for (const auto &out : tx.outputs) {
        uint64_t amount = out.amount;
        ar.serialize_varint(amount);
        ar.write_variant_tag(out.view_tag ? TAG_TXOUT_TO_TAGGED_KEY : TAG_TXOUT_TO_KEY);
        ar.serialize_blob((void *)out.key.data(), out.key.size());
        if (out.view_tag) {
            unsigned char view_tag = *out.view_tag;
            ar.serialize_blob(&view_tag, 1);
        }
    }
    ar.begin_array(tx.extra.size());
    if (!tx.extra.empty()) {
        ar.serialize_blob((void *)tx.extra.data(), tx.extra.size());
    }
    return ar.good();
}

bool rctTypeAllowed(const Tx &tx)
{
    return tx.inputs[0].coinbase ? tx.rct_type == rct::RCTTypeNull
                                 : tx.rct_type == rct::RCTTypeBulletproofPlus;
}

// Stops at a field it can't read, keeping those before it, as Monero's parse_tx_extra does.
void parseExtra(const std::vector<unsigned char> &extra, std::vector<crypto::public_key> &pubkeys,
                std::vector<crypto::public_key> &additional_pubkeys)
{
    auto it = extra.begin();
    auto end = extra.end();
    while (it != end) {
        const uint8_t tag = *it++;
        if (tag == TX_EXTRA_TAG_PUBKEY) {
            if (end - it < 32) {
                return;
            }
            crypto::public_key R;
            memcpy(R.data, &*it, 32);
            pubkeys.push_back(R);
            it += 32;
        } else if (tag == TX_EXTRA_NONCE || tag == TX_EXTRA_MERGE_MINING_TAG ||
                   tag == TX_EXTRA_MYSTERIOUS_MINERGATE_TAG) {
            uint64_t len = 0;
            if (tools::read_varint(it, end, len) <= 0 || (uint64_t)(end - it) < len ||
                (tag == TX_EXTRA_NONCE && len > TX_EXTRA_NONCE_MAX_COUNT)) {
                return;
            }
            it += len;
        } else if (tag == TX_EXTRA_TAG_ADDITIONAL_PUBKEYS) {
            uint64_t count = 0;
            if (tools::read_varint(it, end, count) <= 0 || (uint64_t)(end - it) / 32 < count) {
                return;
            }
            for (uint64_t i = 0; i < count; ++i) {
                crypto::public_key R;
                memcpy(R.data, &*it, 32);
                additional_pubkeys.push_back(R);
                it += 32;
            }
        } else {
            return;
        }
    }
}

// Reads a tx prefix and its rct base from the archive's position, hashing each as the txid does.
bool readTxBase(binary_archive<false> &ar, std::span<const unsigned char> data, Tx &tx,
                crypto::hash &prefix_hash, crypto::hash &base_hash, bool coinbase_v1 = false)
{
    const size_t start = ar.getpos();
    if (!readPrefix(ar, tx, coinbase_v1)) {
        LOGE("readTxBase: malformed or unsupported prefix");
        return false;
    }
    const size_t prefix_end = ar.getpos();
    // A v1 coinbase has no rct section and no signatures, so its blob is its prefix
    if (tx.version == 1) {
        crypto::cn_fast_hash(data.data() + start, prefix_end - start, prefix_hash);
        return true;
    }

    rct::rctSigBase rv;
    if (!rv.serialize_rctsig_base(ar, tx.inputs.size(), tx.outputs.size()) || !ar.good()) {
        LOGE("readTxBase: malformed rct signatures");
        return false;
    }
    tx.rct_type = rv.type;
    if (!rctTypeAllowed(tx)) {
        LOGE("readTxBase: rct type %d is not allowed", (int)tx.rct_type);
        return false;
    }
    const size_t base_end = ar.getpos();
    tx.fee = rv.txnFee;
    tx.ecdh_amounts.resize(rv.ecdhInfo.size());
    for (size_t i = 0; i < rv.ecdhInfo.size(); ++i) {
        memcpy(tx.ecdh_amounts[i].data(), rv.ecdhInfo[i].amount.bytes, 8);
    }
    tx.commitments.resize(rv.outPk.size());
    for (size_t i = 0; i < rv.outPk.size(); ++i) {
        memcpy(tx.commitments[i].data(), rv.outPk[i].mask.bytes, 32);
    }
    crypto::cn_fast_hash(data.data() + start, prefix_end - start, prefix_hash);
    crypto::cn_fast_hash(data.data() + prefix_end, base_end - prefix_end, base_hash);
    return true;
}

void assignTxid(std::vector<unsigned char> &txid, const crypto::hash (&hashes)[3])
{
    const crypto::hash h = crypto::cn_fast_hash(hashes, sizeof(hashes));
    txid.assign((const unsigned char *)h.data, (const unsigned char *)h.data + sizeof(h));
}

// cryptonote_format_utils.cpp keeps block 202612's historical id, which its blob doesn't hash to
const char *BLOB_HASH_202612 = "3a8a2b3a29b50fc86ff73dd087ea43c6f0d6b8f936c849194d5c84c737903966";
const char *BLOCK_ID_202612 = "bbd604d2ba11ba27935e006ed39c9bfdd99b76bf4a50654bc1e1e61217962698";

} // namespace

int Interface::parseTx(Tx &tx, std::span<const unsigned char> data,
                       std::vector<unsigned char> *txid) const
{
    tx = Tx();
    if (data.size() > MAX_TX_SIZE) {
        LOGE("parseTx: tx blob of %zu bytes", data.size());
        return 1;
    }
    binary_archive<false> ar(epee::span<const uint8_t>(data.data(), data.size()));
    crypto::hash hashes[3];
    if (!readTxBase(ar, data, tx, hashes[0], hashes[1])) {
        LOGE("parseTx: malformed tx");
        return 1;
    }
    tx.prunable.assign(data.begin() + ar.getpos(), data.end());
    if (tx.inputs[0].coinbase != tx.prunable.empty()) {
        LOGE("parseTx: the prunable part doesn't match the rct type");
        return 1;
    }
    if (txid) {
        if (tx.inputs[0].coinbase) {
            hashes[2] = crypto::null_hash;
        } else {
            crypto::cn_fast_hash(tx.prunable.data(), tx.prunable.size(), hashes[2]);
        }
        assignTxid(*txid, hashes);
    }
    return 0;
}

int Interface::parsePrunedTx(Tx &tx, std::span<const unsigned char> data,
                             std::span<const unsigned char> prunable_hash,
                             std::vector<unsigned char> *txid, bool miner_tx) const
{
    tx = Tx();
    if (prunable_hash.size() != sizeof(crypto::hash)) {
        return 1;
    }
    if (data.size() > MAX_TX_SIZE) {
        LOGE("parsePrunedTx: tx blob of %zu bytes", data.size());
        return 1;
    }
    binary_archive<false> ar(epee::span<const uint8_t>(data.data(), data.size()));
    crypto::hash hashes[3];
    if (!readTxBase(ar, data, tx, hashes[0], hashes[1], miner_tx) || ar.remaining_bytes() != 0) {
        LOGE("parsePrunedTx: malformed pruned tx");
        return 1;
    }
    if (txid && tx.version == 1) {
        txid->assign((const unsigned char *)hashes[0].data,
                     (const unsigned char *)hashes[0].data + sizeof(hashes[0]));
    } else if (txid) {
        if (tx.inputs[0].coinbase) {
            hashes[2] = crypto::null_hash;
        } else {
            memcpy(hashes[2].data, prunable_hash.data(), sizeof(crypto::hash));
        }
        assignTxid(*txid, hashes);
    }
    return 0;
}

bool Interface::isVersion1Tx(std::span<const unsigned char> data) const
{
    // The version is a varint, and Monero's parser takes 1 only as the single byte 1
    return !data.empty() && data[0] == 1;
}

int Interface::serializeTx(std::vector<unsigned char> &out, const Tx &tx) const
{
    if (tx.inputs.empty() || !rctTypeAllowed(tx) || tx.inputs[0].coinbase != tx.prunable.empty()) {
        return 1;
    }
    rct::rctSigBase rv;
    rv.type = tx.rct_type;
    rv.txnFee = tx.fee;
    rv.ecdhInfo.resize(tx.ecdh_amounts.size());
    for (size_t i = 0; i < tx.ecdh_amounts.size(); ++i) {
        memset(&rv.ecdhInfo[i], 0, sizeof(rv.ecdhInfo[i]));
        memcpy(rv.ecdhInfo[i].amount.bytes, tx.ecdh_amounts[i].data(), 8);
    }
    rv.outPk.resize(tx.commitments.size());
    for (size_t i = 0; i < tx.commitments.size(); ++i) {
        memcpy(rv.outPk[i].mask.bytes, tx.commitments[i].data(), 32);
    }

    std::ostringstream ss;
    binary_archive<true> ar(ss);
    if (!writePrefix(ar, tx) ||
        !rv.serialize_rctsig_base(ar, tx.inputs.size(), tx.outputs.size()) || !ar.good()) {
        return 1;
    }
    const std::string unprunable = ss.str();
    out.assign(unprunable.begin(), unprunable.end());
    out.insert(out.end(), tx.prunable.begin(), tx.prunable.end());
    return 0;
}

void Interface::prunableHash(std::vector<unsigned char> &hash, const Tx &tx) const
{
    crypto::hash h;
    crypto::cn_fast_hash(tx.prunable.data(), tx.prunable.size(), h);
    hash.assign(h.data, h.data + sizeof(h.data));
}

int Interface::prefixHash(std::vector<unsigned char> &hash, const Tx &tx) const
{
    std::ostringstream ss;
    binary_archive<true> ar(ss);
    if (tx.inputs.empty() || !writePrefix(ar, tx) || !ar.good()) {
        return 1;
    }
    const std::string prefix = ss.str();
    crypto::hash h;
    crypto::cn_fast_hash(prefix.data(), prefix.size(), h);
    hash.assign(h.data, h.data + sizeof(h.data));
    return 0;
}

int Interface::parseBlock(Block &block, std::span<const unsigned char> data,
                          std::vector<unsigned char> *block_id,
                          std::vector<unsigned char> *miner_txid) const
{
    block = Block();
    binary_archive<false> ar(epee::span<const uint8_t>(data.data(), data.size()));
    ar.serialize_varint(block.major_version);
    ar.serialize_varint(block.minor_version);
    ar.serialize_varint(block.timestamp);
    ar.serialize_blob(block.prev_id.data(), block.prev_id.size());
    ar.serialize_int(block.nonce);
    if (!ar.good()) {
        LOGE("parseBlock: malformed header");
        return 1;
    }
    const size_t header_size = ar.getpos();

    crypto::hash hashes[3];
    if (!readTxBase(ar, data, block.miner_tx, hashes[0], hashes[1], true) ||
        !block.miner_tx.inputs[0].coinbase) {
        LOGE("parseBlock: malformed miner tx");
        return 1;
    }
    hashes[2] = crypto::null_hash;
    const crypto::hash miner_hash =
        block.miner_tx.version == 1 ? hashes[0] : crypto::cn_fast_hash(hashes, sizeof(hashes));
    if (miner_txid) {
        miner_txid->assign((const unsigned char *)miner_hash.data,
                           (const unsigned char *)miner_hash.data + sizeof(miner_hash));
    }

    size_t count = 0;
    ar.begin_array(count);
    if (!ar.good() || count > ar.remaining_bytes() / sizeof(crypto::hash)) {
        LOGE("parseBlock: malformed tx hashes");
        return 1;
    }
    block.tx_hashes.resize(count);
    for (auto &tx_hash : block.tx_hashes) {
        ar.serialize_blob(tx_hash.data(), tx_hash.size());
    }
    if (!ar.good() || ar.remaining_bytes() != 0) {
        LOGE("parseBlock: malformed tx hashes");
        return 1;
    }

    if (block_id) {
        std::vector<crypto::hash> txids(count + 1);
        txids[0] = miner_hash;
        for (size_t i = 0; i < count; ++i) {
            memcpy(txids[i + 1].data, block.tx_hashes[i].data(), sizeof(crypto::hash));
        }
        crypto::hash root;
        crypto::tree_hash(txids.data(), txids.size(), root);

        std::string hashing_blob((const char *)data.data(), header_size);
        hashing_blob.append((const char *)root.data, sizeof(root));
        tools::write_varint(std::back_inserter(hashing_blob), txids.size());
        std::string blob;
        tools::write_varint(std::back_inserter(blob), hashing_blob.size());
        blob += hashing_blob;
        crypto::hash id = crypto::cn_fast_hash(blob.data(), blob.size());

        const crypto::hash blob_hash = crypto::cn_fast_hash(data.data(), data.size());
        const std::string blob_hash_hex = hex_str((const unsigned char *)blob_hash.data, 32);
        if (block.miner_tx.inputs[0].height == 202612 && blob_hash_hex == BLOB_HASH_202612) {
            std::vector<unsigned char> known;
            decode_hex(known, BLOCK_ID_202612);
            memcpy(id.data, known.data(), sizeof(id));
        } else if (hex_str((const unsigned char *)id.data, sizeof(id)) == BLOCK_ID_202612) {
            LOGE("parseBlock: block 202612's id without its blob");
            return 1;
        }
        block_id->assign((const unsigned char *)id.data,
                         (const unsigned char *)id.data + sizeof(id));
    }
    return 0;
}

int Interface::serializeBlock(std::vector<unsigned char> &out, const Block &block) const
{
    if (block.miner_tx.inputs.size() != 1 || !block.miner_tx.inputs[0].coinbase) {
        return 1;
    }
    std::vector<unsigned char> miner_tx;
    if (0 != serializeTx(miner_tx, block.miner_tx)) {
        return 1;
    }
    std::ostringstream ss;
    binary_archive<true> ar(ss);
    uint8_t major_version = block.major_version, minor_version = block.minor_version;
    uint64_t timestamp = block.timestamp;
    uint32_t nonce = block.nonce;
    ar.serialize_varint(major_version);
    ar.serialize_varint(minor_version);
    ar.serialize_varint(timestamp);
    ar.serialize_blob((void *)block.prev_id.data(), block.prev_id.size());
    ar.serialize_int(nonce);
    if (!ar.good()) {
        return 1;
    }
    const std::string header = ss.str();
    out.assign(header.begin(), header.end());
    out.insert(out.end(), miner_tx.begin(), miner_tx.end());
    tools::write_varint(std::back_inserter(out), block.tx_hashes.size());
    for (const auto &tx_hash : block.tx_hashes) {
        out.insert(out.end(), tx_hash.begin(), tx_hash.end());
    }
    return 0;
}

void Interface::txPubkeys(std::vector<std::array<unsigned char, 32>> &pubkeys,
                          std::vector<std::array<unsigned char, 32>> &additional,
                          const Tx &tx) const
{
    std::vector<crypto::public_key> main_keys, additional_keys;
    parseExtra(tx.extra, main_keys, additional_keys);
    pubkeys.clear();
    additional.clear();
    for (const auto &R : main_keys) {
        pubkeys.emplace_back();
        memcpy(pubkeys.back().data(), R.data, 32);
    }
    for (const auto &R : additional_keys) {
        additional.emplace_back();
        memcpy(additional.back().data(), R.data, 32);
    }
}

int Interface::decodeAmount(uint64_t &amount, std::array<unsigned char, 32> &mask, const Tx &tx,
                            size_t index, const std::array<unsigned char, 32> &derivation) const
{
    if (index >= tx.ecdh_amounts.size() || index >= tx.commitments.size()) {
        return 1;
    }
    crypto::key_derivation d;
    memcpy(&d, derivation.data(), 32);
    crypto::ec_scalar amount_key;
    crypto::derivation_to_scalar(d, index, amount_key);
    rct::key shared_secret;
    memcpy(shared_secret.bytes, &amount_key, 32);
    rct::ecdhTuple ecdh;
    memset(&ecdh, 0, sizeof(ecdh));
    memcpy(ecdh.amount.bytes, tx.ecdh_amounts[index].data(), 8);
    rct::ecdhDecode(ecdh, shared_secret, true);
    rct::key commitment;
    memcpy(commitment.bytes, tx.commitments[index].data(), 32);
    if (!rct::equalKeys(rct::commit(rct::h2d(ecdh.amount), ecdh.mask), commitment)) {
        return 1;
    }
    amount = rct::h2d(ecdh.amount);
    memcpy(mask.data(), ecdh.mask.bytes, 32);
    return 0;
}

int Interface::findOwnedOutputs(std::vector<OwnedOutput> &owned, const Tx &tx,
                                std::span<const unsigned char> view_key,
                                const std::vector<std::vector<unsigned char>> &spend_pubkeys,
                                uint8_t block_version) const
{
    owned.clear();
    if (!verifyKey(view_key) || tx.inputs.empty() || !rctTypeAllowed(tx)) {
        return 1;
    }
    const bool coinbase = tx.inputs[0].coinbase;
    if (!coinbase && (tx.ecdh_amounts.size() != tx.outputs.size() ||
                      tx.commitments.size() != tx.outputs.size() ||
                      tx.outputs.size() > BULLETPROOF_PLUS_MAX_OUTPUTS)) {
        return 1;
    }
    if (block_version > HF_VERSION_VIEW_TAGS &&
        std::any_of(tx.outputs.begin(), tx.outputs.end(),
                    [](const TxOutput &out) { return !out.view_tag; })) {
        return 1;
    }
    crypto::secret_key a;
    reverse32((unsigned char *)a.data, view_key.data());

    std::vector<crypto::public_key> pubkeys, additional_pubkeys;
    parseExtra(tx.extra, pubkeys, additional_pubkeys);
    // As many keys as a relayable extra holds; wallet2 tries every one
    pubkeys.resize(std::min<size_t>(pubkeys.size(), MAX_TX_EXTRA_SIZE / (1 + 32)));
    additional_pubkeys.resize(std::min(additional_pubkeys.size(), tx.outputs.size()));
    using Derived = std::pair<crypto::key_derivation, crypto::public_key>;
    std::vector<Derived> derivations;
    for (const auto &R : pubkeys) {
        crypto::key_derivation derivation;
        if (crypto::generate_key_derivation(R, a, derivation)) {
            derivations.emplace_back(derivation, R);
        }
    }
    std::vector<std::optional<Derived>> additional_derivations;
    for (const auto &R : additional_pubkeys) {
        crypto::key_derivation derivation;
        additional_derivations.push_back(crypto::generate_key_derivation(R, a, derivation)
                                             ? std::optional(Derived(derivation, R))
                                             : std::nullopt);
    }

    for (size_t i = 0; i < tx.outputs.size(); ++i) {
        const TxOutput &out = tx.outputs[i];
        std::vector<Derived> candidates = derivations;
        if (i < additional_derivations.size() && additional_derivations[i]) {
            candidates.push_back(*additional_derivations[i]);
        }
        for (const auto &[derivation, tx_pubkey] : candidates) {
            if (out.view_tag) {
                crypto::view_tag derived_view_tag;
                crypto::derive_view_tag(derivation, i, derived_view_tag);
                if ((unsigned char)derived_view_tag.data != *out.view_tag) {
                    continue;
                }
            }
            crypto::public_key out_key, spend_pubkey;
            memcpy(out_key.data, out.key.data(), 32);
            if (!crypto::derive_subaddress_public_key(out_key, derivation, i, spend_pubkey)) {
                continue;
            }
            size_t spend_pubkey_index = spend_pubkeys.size();
            for (size_t j = 0; j < spend_pubkeys.size(); ++j) {
                if (spend_pubkeys[j].size() == 32 &&
                    0 == memcmp(spend_pubkeys[j].data(), spend_pubkey.data, 32)) {
                    spend_pubkey_index = j;
                    break;
                }
            }
            if (spend_pubkey_index == spend_pubkeys.size()) {
                continue;
            }

            OwnedOutput found;
            found.index = i;
            found.spend_pubkey_index = spend_pubkey_index;
            memcpy(found.derivation.data(), &derivation, 32);
            memcpy(found.tx_pubkey.data(), tx_pubkey.data, 32);
            if (coinbase) {
                found.amount = out.amount;
                memcpy(found.mask.data(), rct::identity().bytes, 32);
                // A coinbase carries no outPk; monerod commits its outputs as zeroCommit(amount)
                const rct::key commitment = rct::zeroCommit(found.amount);
                memcpy(found.commitment.data(), commitment.bytes, 32);
            } else {
                if (out.amount != 0) {
                    LOGE("findOwnedOutputs: output %zu of a RingCT tx has a clear amount", i);
                    break;
                }
                if (0 != decodeAmount(found.amount, found.mask, tx, i, found.derivation)) {
                    LOGE("findOwnedOutputs: output %zu's amount doesn't open its commitment", i);
                    break;
                }
                found.commitment = tx.commitments[i];
            }
            if (found.amount > (uint64_t)std::numeric_limits<int64_t>::max()) {
                LOGE("findOwnedOutputs: output %zu's amount is too large", i);
                break;
            }
            owned.push_back(found);
            break;
        }
    }
    return 0;
}

namespace {

constexpr size_t MIXIN = RING_SIZE - 1;

size_t estimateRctTxSize(size_t n_inputs, size_t mixin, size_t n_outputs, size_t extra_size)
{
    size_t size = 0;
    size += 1 + 6;
    size += n_inputs * (1 + 6 + (mixin + 1) * 2 + 32);
    size += n_outputs * (6 + 32);
    size += extra_size;
    size += 1;
    size_t log_padded_outputs = 0;
    while ((UINT64_C(1) << log_padded_outputs) < (uint64_t)n_outputs) {
        ++log_padded_outputs;
    }
    size += (2 * (6 + log_padded_outputs) + 6) * 32 + 3;
    size += n_inputs * (32 * (mixin + 1) + 64);
    size += n_outputs * sizeof(crypto::view_tag);
    size += 32 * n_inputs;
    size += 8 * n_outputs;
    size += 32 * n_outputs;
    size += 4;
    return size;
}

uint64_t bpClawback(size_t n_outputs)
{
    if (n_outputs <= 2) {
        return 0;
    }
    const uint64_t bp_base = (32 * (6 + 7 * 2)) / 2;
    size_t log_padded_outputs = 2;
    while ((UINT64_C(1) << log_padded_outputs) < (uint64_t)n_outputs) {
        ++log_padded_outputs;
    }
    const uint64_t nlr = 2 * (6 + log_padded_outputs);
    const uint64_t bp_size = 32 * (6 + nlr);
    return (bp_base * (UINT64_C(1) << log_padded_outputs) - bp_size) * 4 / 5;
}

} // namespace

uint64_t estimateTxWeight(size_t n_inputs, size_t n_outputs, size_t extra_size)
{
    return estimateRctTxSize(n_inputs, MIXIN, n_outputs, extra_size) + bpClawback(n_outputs);
}

uint64_t txWeight(size_t blob_size, size_t n_outputs) { return blob_size + bpClawback(n_outputs); }

} // namespace xmr
} // namespace bsx
