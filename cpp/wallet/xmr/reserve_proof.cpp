/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "wallet/xmr/reserve_proof.h"

#include "support/cleanse.h"
#include "util/log.h"

#include "common/base58.h"
#include "crypto/crypto.h"
#include "crypto/hash.h"
#include "ringct/rctOps.h"

#include <algorithm>
#include <cstring>
#include <set>

namespace bsx {
namespace xmr {

namespace {

struct Entry {
    crypto::hash txid;
    uint64_t index_in_tx{0};
    crypto::public_key shared_secret;
    crypto::key_image key_image;
    crypto::signature shared_secret_sig;
    crypto::signature key_image_sig;
};

void reverseKey(crypto::secret_key &out, std::span<const unsigned char> key)
{
    for (size_t i = 0; i < 32; ++i) {
        out.data[i] = key[31 - i];
    }
}

void appendVarint(std::string &out, uint64_t v)
{
    while (v >= 0x80) {
        out.push_back((char)((v & 0x7f) | 0x80));
        v >>= 7;
    }
    out.push_back((char)v);
}

template <class T> void appendPod(std::string &out, const T &v)
{
    out.append((const char *)&v, sizeof(v));
}

} // namespace

int reserveProof(std::string &proof, const secure_bytes &spend_key, const secure_bytes &view_key,
                 const std::vector<ScannedOutput> &outputs,
                 const std::vector<secure_bytes> &spend_keys, const std::string &message)
{
    if (outputs.empty() || spend_keys.size() != outputs.size() || spend_key.size() != 32 ||
        view_key.size() != 32 ||
        std::any_of(spend_keys.begin(), spend_keys.end(),
                    [](const secure_bytes &key) { return key.size() != 32; })) {
        return 1;
    }
    crypto::secret_key b, a;
    reverseKey(b, spend_key);
    reverseKey(a, view_key);
    std::vector<crypto::secret_key> ephemeral(outputs.size());
    // Each address that signs, the main one first: its spend pubkey and secret
    std::vector<std::pair<crypto::public_key, crypto::secret_key>> signers(1);
    const auto cleanse = [&]() {
        memory_cleanse(&b, sizeof(b));
        memory_cleanse(&a, sizeof(a));
        memory_cleanse(ephemeral.data(), ephemeral.size() * sizeof(crypto::secret_key));
        for (auto &signer : signers) {
            memory_cleanse(&signer.second, sizeof(signer.second));
        }
    };
    crypto::public_key B, A;
    if (!crypto::secret_key_to_public_key(b, B) || !crypto::secret_key_to_public_key(a, A)) {
        cleanse();
        return 1;
    }
    signers[0] = {B, b};
    std::vector<Entry> entries(outputs.size());
    std::vector<crypto::public_key> output_keys(outputs.size());
    for (size_t i = 0; i < outputs.size(); ++i) {
        const ScannedOutput &output = outputs[i];
        crypto::secret_key paid_to;
        reverseKey(paid_to, spend_keys[i]);
        crypto::public_key paid_to_pub;
        if (!crypto::secret_key_to_public_key(paid_to, paid_to_pub)) {
            memory_cleanse(&paid_to, sizeof(paid_to));
            cleanse();
            return 1;
        }
        crypto::key_derivation derivation;
        memcpy(&derivation, output.m_output.derivation.data(), 32);
        crypto::derive_secret_key(derivation, output.m_output.index, paid_to, ephemeral[i]);
        if (std::none_of(signers.begin(), signers.end(),
                         [&](const auto &signer) { return signer.first == paid_to_pub; })) {
            signers.emplace_back(paid_to_pub, paid_to);
        }
        memory_cleanse(&paid_to, sizeof(paid_to));
        if (!crypto::secret_key_to_public_key(ephemeral[i], output_keys[i]) ||
            memcmp(output_keys[i].data, output.m_key.data(), 32) != 0) {
            LOGE("reserveProof: output %zu isn't its address's", i);
            cleanse();
            return 1;
        }
        crypto::generate_key_image(output_keys[i], ephemeral[i], entries[i].key_image);
        memcpy(entries[i].txid.data, output.m_txid.data(), 32);
        entries[i].index_in_tx = output.m_output.index;
    }
    std::string prefix_data = message;
    appendPod(prefix_data, B);
    appendPod(prefix_data, A);
    for (const auto &entry : entries) {
        appendPod(prefix_data, entry.key_image);
    }
    crypto::hash prefix_hash;
    crypto::cn_fast_hash(prefix_data.data(), prefix_data.size(), prefix_hash);
    for (size_t i = 0; i < outputs.size(); ++i) {
        Entry &entry = entries[i];
        crypto::public_key tx_pubkey;
        memcpy(tx_pubkey.data, outputs[i].m_output.tx_pubkey.data(), 32);
        const crypto::public_key used = crypto::pubkey_clear_torsion(tx_pubkey);
        entry.shared_secret = rct::rct2pk(rct::scalarmultKey(rct::pk2rct(used), rct::sk2rct(a)));
        crypto::generate_tx_proof(prefix_hash, A, used, std::nullopt, entry.shared_secret, a,
                                  entry.shared_secret_sig);
        const crypto::public_key *pubs[] = {&output_keys[i]};
        crypto::generate_ring_signature(prefix_hash, entry.key_image, pubs, 1, ephemeral[i], 0,
                                        &entry.key_image_sig);
    }
    std::vector<crypto::signature> signatures(signers.size());
    for (size_t i = 0; i < signers.size(); ++i) {
        crypto::generate_signature(prefix_hash, signers[i].first, signers[i].second, signatures[i]);
    }
    cleanse();
    // wallet2's binary archive: the entries, then each address's key and signature as a pair
    std::string data;
    appendVarint(data, entries.size());
    for (const auto &entry : entries) {
        appendVarint(data, 0);
        appendPod(data, entry.txid);
        appendVarint(data, entry.index_in_tx);
        appendPod(data, entry.shared_secret);
        appendPod(data, entry.key_image);
        appendPod(data, entry.shared_secret_sig);
        appendPod(data, entry.key_image_sig);
    }
    appendVarint(data, signers.size());
    for (size_t i = 0; i < signers.size(); ++i) {
        appendVarint(data, 2);
        appendPod(data, signers[i].first);
        appendPod(data, signatures[i]);
    }
    proof = "ReserveProofV2" + tools::base58::encode(data);
    return 0;
}

int reserveProof(std::string &proof, const secure_bytes &spend_key, const secure_bytes &view_key,
                 const std::vector<ScannedOutput> &outputs, const std::string &message)
{
    return reserveProof(proof, spend_key, view_key, outputs,
                        std::vector<secure_bytes>(outputs.size(), spend_key), message);
}

namespace {

bool readVarint(uint64_t &v, const std::string &data, size_t &at)
{
    v = 0;
    for (int shift = 0; shift < 64 && at < data.size(); shift += 7) {
        const unsigned char c = (unsigned char)data[at++];
        v |= (uint64_t)(c & 0x7f) << shift;
        if (!(c & 0x80)) {
            return true;
        }
    }
    return false;
}

template <size_t N>
bool readBytes(std::array<unsigned char, N> &v, const std::string &data, size_t &at)
{
    if (data.size() - at < N) {
        return false;
    }
    memcpy(v.data(), data.data() + at, N);
    at += N;
    return true;
}

} // namespace

int parseReserveProof(ReserveProof &proof, std::string &error, const std::string &text)
{
    proof = ReserveProof();
    const auto fail = [&](const std::string &reason) {
        error = reason;
        return 1;
    };
    static const std::string header = "ReserveProofV2";
    if (text.rfind(header, 0) != 0) {
        return fail(text.rfind("ReserveProofV1", 0) == 0 ? "Only V2 reserve proofs are read"
                                                         : "Signature header check error");
    }
    std::string data;
    if (!tools::base58::decode(text.substr(header.size()), data)) {
        return fail("Signature decoding error");
    }
    const std::string unreadable = "Failed to parse reserve proof signature data";
    // Version, txid, index, shared secret, key image and their signatures
    constexpr size_t MIN_ENTRY_BYTES = 1 + 32 + 1 + 32 + 32 + 64 + 64;
    size_t at = 0;
    uint64_t count{0};
    if (!readVarint(count, data, at) || count > (data.size() - at) / MIN_ENTRY_BYTES) {
        return fail(unreadable);
    }
    proof.entries.resize(count);
    for (auto &entry : proof.entries) {
        uint64_t version{0};
        if (!readVarint(version, data, at) || version != 0 || !readBytes(entry.txid, data, at) ||
            !readVarint(entry.index, data, at) || !readBytes(entry.shared_secret, data, at) ||
            !readBytes(entry.key_image, data, at) ||
            !readBytes(entry.shared_secret_sig, data, at) ||
            !readBytes(entry.key_image_sig, data, at)) {
            return fail(unreadable);
        }
    }
    if (!readVarint(count, data, at) || count > (data.size() - at) / (1 + 32 + 64)) {
        return fail(unreadable);
    }
    proof.signers.resize(count);
    for (auto &[key, signature] : proof.signers) {
        uint64_t pair{0};
        if (!readVarint(pair, data, at) || pair != 2 || !readBytes(key, data, at) ||
            !readBytes(signature, data, at)) {
            return fail(unreadable);
        }
    }
    if (at != data.size()) {
        return fail(unreadable);
    }
    std::set<std::array<unsigned char, 32>> keys, key_images;
    std::set<std::pair<std::array<unsigned char, 32>, uint64_t>> outputs;
    for (const auto &[key, signature] : proof.signers) {
        if (!keys.insert(key).second) {
            return fail(unreadable);
        }
    }
    for (const auto &entry : proof.entries) {
        if (!key_images.insert(entry.key_image).second) {
            return fail("Duplicate key image in reserve proof");
        }
        if (!outputs.emplace(entry.txid, entry.index).second) {
            return fail("Duplicate output in reserve proof");
        }
        rct::key image;
        memcpy(image.bytes, entry.key_image.data(), 32);
        if (rct::equalKeys(image, rct::identity()) || !rct::isInMainSubgroup(image)) {
            return fail("Invalid key image in reserve proof");
        }
    }
    return 0;
}

int checkReserveProof(ReserveProofResult &result, std::string &error, const Interface &ci,
                      const ReserveProof &proof, std::span<const unsigned char> spend_pubkey,
                      std::span<const unsigned char> view_pubkey, const std::string &message,
                      const std::vector<Tx> &txs, const std::vector<bool> &spent)
{
    result = ReserveProofResult();
    const auto fail = [&](const std::string &reason) {
        error = reason;
        return 1;
    };
    if (spend_pubkey.size() != 32 || view_pubkey.size() != 32 ||
        txs.size() != proof.entries.size() || spent.size() != proof.entries.size()) {
        return fail("The proof's answers don't match its outputs");
    }
    crypto::public_key B, A;
    memcpy(B.data, spend_pubkey.data(), 32);
    memcpy(A.data, view_pubkey.data(), 32);
    const auto signer = [&](const crypto::public_key &key) {
        return std::any_of(proof.signers.begin(), proof.signers.end(), [&](const auto &s) {
            return 0 == memcmp(s.first.data(), key.data, 32);
        });
    };
    if (!signer(B)) {
        return fail("The given address isn't found in the proof");
    }

    std::string prefix_data = message;
    appendPod(prefix_data, B);
    appendPod(prefix_data, A);
    for (const auto &entry : proof.entries) {
        prefix_data.append((const char *)entry.key_image.data(), 32);
    }
    crypto::hash prefix_hash;
    crypto::cn_fast_hash(prefix_data.data(), prefix_data.size(), prefix_hash);

    for (size_t i = 0; i < proof.entries.size(); ++i) {
        const ReserveProofEntry &entry = proof.entries[i];
        const Tx &tx = txs[i];
        if (entry.index >= tx.outputs.size()) {
            return fail("index_in_tx is out of bound");
        }
        crypto::public_key output_key, shared_secret;
        memcpy(output_key.data, tx.outputs[entry.index].key.data(), 32);
        memcpy(shared_secret.data, entry.shared_secret.data(), 32);
        crypto::signature shared_secret_sig, key_image_sig;
        memcpy(&shared_secret_sig, entry.shared_secret_sig.data(), 64);
        memcpy(&key_image_sig, entry.key_image_sig.data(), 64);
        crypto::key_image key_image;
        memcpy(&key_image, entry.key_image.data(), 32);

        std::vector<std::array<unsigned char, 32>> pubkeys, additional;
        ci.txPubkeys(pubkeys, additional, tx);
        if (pubkeys.empty()) {
            return fail("The tx public key isn't found");
        }
        const auto proves = [&](const std::array<unsigned char, 32> &R) {
            crypto::public_key tx_pubkey;
            memcpy(tx_pubkey.data, R.data(), 32);
            return crypto::check_tx_proof(prefix_hash, A, crypto::pubkey_clear_torsion(tx_pubkey),
                                          std::nullopt, shared_secret, shared_secret_sig, 2);
        };
        bool ok = std::any_of(pubkeys.begin(), pubkeys.end(), proves);
        if (!ok && entry.index < additional.size()) {
            ok = proves(additional[entry.index]);
        }
        if (!ok) {
            return 0;
        }
        const crypto::public_key *pubs[] = {&output_key};
        if (!crypto::check_ring_signature(prefix_hash, key_image, pubs, 1, &key_image_sig)) {
            return 0;
        }

        crypto::key_derivation derivation;
        if (!crypto::generate_key_derivation(shared_secret, rct::rct2sk(rct::I), derivation)) {
            return fail("Failed to generate key derivation");
        }
        crypto::public_key paid_to;
        if (!crypto::derive_subaddress_public_key(output_key, derivation, entry.index, paid_to)) {
            return fail("Failed to derive subaddress public key");
        }
        if (!signer(paid_to)) {
            return fail("The address doesn't seem to have received the fund");
        }
        uint64_t amount = tx.outputs[entry.index].amount;
        if (amount == 0) {
            std::array<unsigned char, 32> d, mask;
            memcpy(d.data(), &derivation, 32);
            if (0 != ci.decodeAmount(amount, mask, tx, entry.index, d)) {
                return fail("The amount doesn't open its commitment");
            }
        }
        result.total += amount;
        if (spent[i]) {
            result.spent += amount;
        }
    }
    for (const auto &[key, signature] : proof.signers) {
        crypto::public_key K;
        crypto::signature sig;
        memcpy(K.data, key.data(), 32);
        memcpy(&sig, signature.data(), 64);
        if (!crypto::check_signature(prefix_hash, K, sig)) {
            return 0;
        }
    }
    result.good = true;
    return 0;
}

int keyImages(std::vector<std::vector<unsigned char>> &images, const secure_bytes &spend_key,
              const std::vector<ScannedOutput> &outputs)
{
    images.clear();
    if (spend_key.size() != 32) {
        return 1;
    }
    crypto::secret_key b, ephemeral;
    reverseKey(b, spend_key);
    int rv = 0;
    for (const ScannedOutput &output : outputs) {
        crypto::key_derivation derivation;
        memcpy(&derivation, output.m_output.derivation.data(), 32);
        crypto::derive_secret_key(derivation, output.m_output.index, b, ephemeral);
        crypto::public_key key;
        if (!crypto::secret_key_to_public_key(ephemeral, key) ||
            memcmp(key.data, output.m_key.data(), 32) != 0) {
            LOGE("keyImages: an output isn't the address's");
            rv = 1;
            break;
        }
        crypto::key_image image;
        crypto::generate_key_image(key, ephemeral, image);
        images.emplace_back((const unsigned char *)&image, (const unsigned char *)&image + 32);
    }
    memory_cleanse(&b, sizeof(b));
    memory_cleanse(&ephemeral, sizeof(ephemeral));
    return rv;
}

} // namespace xmr
} // namespace bsx
