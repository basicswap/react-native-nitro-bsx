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
