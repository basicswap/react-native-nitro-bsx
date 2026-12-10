/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "xmr.h"

#include "BSXContext.h"
#include "support/cleanse.h"
#include "util/log.h"
#include "util/random.h"
#include "util/tinyformat.h"

#include "common/base58.h"
#include "crypto/crypto.h"
#include "cryptonote_config.h"
extern "C" {
#include "crypto/keccak.h"
}
#include "int-util.h"
#include "ringct/rctOps.h"

#include <secp256k1.h>
#include <secp256k1_dleag.h>
#include <secp256k1_ed25519.h>

#include <algorithm>
#include <cinttypes>
#include <cstring>

#define XMR_NOT_SUPPORTED(rv)                                                                      \
    do {                                                                                           \
        LOGE("xmr::Interface::%s: not supported", __func__);                                       \
        return rv;                                                                                 \
    } while (0)

namespace bsx {
namespace xmr {

namespace {

void subaddressSecret(crypto::secret_key &m, const crypto::secret_key &a, uint32_t major,
                      uint32_t minor)
{
    char data[sizeof(config::HASH_KEY_SUBADDRESS) + sizeof(crypto::secret_key) +
              2 * sizeof(uint32_t)];
    memcpy(data, config::HASH_KEY_SUBADDRESS, sizeof(config::HASH_KEY_SUBADDRESS));
    memcpy(data + sizeof(config::HASH_KEY_SUBADDRESS), a.data, sizeof(crypto::secret_key));
    uint32_t idx = SWAP32LE(major);
    memcpy(data + sizeof(config::HASH_KEY_SUBADDRESS) + sizeof(crypto::secret_key), &idx,
           sizeof(uint32_t));
    idx = SWAP32LE(minor);
    memcpy(data + sizeof(config::HASH_KEY_SUBADDRESS) + sizeof(crypto::secret_key) +
               sizeof(uint32_t),
           &idx, sizeof(uint32_t));
    crypto::hash_to_scalar(data, sizeof(data), m);
    memory_cleanse(data, sizeof(data));
}

} // namespace

bool Interface::verifyKey(std::span<const unsigned char> k)
{
    if (k.size() != 32 || !ed25519_less_than_l_be(k.data())) {
        return false;
    }
    for (size_t i = 0; i < 31; ++i) {
        if (k[i] != 0) {
            return true;
        }
    }
    return k[31] > 8;
}

bool Interface::verifyPubkey(std::span<const unsigned char> K) const
{
    if (K.size() != 32 || !m_context || !m_context->m_ctx) {
        return false;
    }
    return secp256k1_dleag_verify_ed25519_point(m_context->m_ctx, K.data()) == 1;
}

int Interface::getPubkey(std::vector<unsigned char> &out, std::span<const unsigned char> k) const
{
    if (!verifyKey(k)) {
        return 1;
    }
    unsigned char k_le[32];
    reverse32(k_le, k.data());
    out.resize(32);
    int rv = crypto_scalarmult_ed25519_base_noclamp(out.data(), k_le);
    memory_cleanse(k_le, sizeof(k_le));
    return rv == 0 ? 0 : 1;
}

int Interface::getPubkeyHash(std::vector<unsigned char> &out,
                             const std::vector<unsigned char> &pk) const
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::sumKeys(secure_bytes &out, std::span<const unsigned char> a,
                       std::span<const unsigned char> b) const
{
    if (a.size() != 32 || b.size() != 32) {
        return 1;
    }
    unsigned char a_le[32], b_le[32], s_le[32];
    reverse32(a_le, a.data());
    reverse32(b_le, b.data());
    crypto_core_ed25519_scalar_add(s_le, a_le, b_le);
    out.resize(32);
    reverse32(out.data(), s_le);
    memory_cleanse(a_le, sizeof(a_le));
    memory_cleanse(b_le, sizeof(b_le));
    memory_cleanse(s_le, sizeof(s_le));
    return 0;
}

int Interface::sumPubkeys(std::vector<unsigned char> &out, const std::vector<unsigned char> &A,
                          const std::vector<unsigned char> &B) const
{
    if (A.size() != 32 || B.size() != 32) {
        return 1;
    }
    out.resize(32);
    return crypto_core_ed25519_add(out.data(), A.data(), B.data()) == 0 ? 0 : 1;
}

size_t Interface::dleagSize() { return secp256k1_dleag_size(DLEAG_BITS); }

int Interface::proveDLEAG(std::vector<unsigned char> &proof, std::span<const unsigned char> key,
                          const unsigned char *msg32) const
{
    if (key.size() != 32 || !m_context || !m_context->m_ctx) {
        return 1;
    }
    unsigned char nonce[32];
    if (0 != get_strong_random_bytes(nonce, sizeof(nonce))) {
        return 1;
    }
    proof.resize(dleagSize());
    size_t proof_len = proof.size();
    int rv = secp256k1_ed25519_dleag_prove(m_context->m_ctx, proof.data(), &proof_len, key.data(),
                                           DLEAG_BITS, nonce, msg32);
    memory_cleanse(nonce, sizeof(nonce));
    if (rv != 1) {
        LOGE("proveDLEAG: secp256k1_ed25519_dleag_prove failed");
        proof.clear();
        return 1;
    }
    proof.resize(proof_len);
    return 0;
}

bool Interface::verifyDLEAG(const std::vector<unsigned char> &proof,
                            const unsigned char *msg32) const
{
    if (proof.size() != dleagSize() || !m_context || !m_context->m_ctx) {
        return false;
    }
    return secp256k1_ed25519_dleag_verify(m_context->m_ctx, proof.data(), proof.size(), msg32) == 1;
}

int Interface::dleagPubkeys(std::vector<unsigned char> &pk_secp256k1,
                            std::vector<unsigned char> &pk_ed25519,
                            const std::vector<unsigned char> &proof,
                            const unsigned char *msg32) const
{
    if (!verifyDLEAG(proof, msg32)) {
        return 1;
    }
    pk_secp256k1.assign(proof.begin(), proof.begin() + 33);
    pk_ed25519.assign(proof.begin() + 33, proof.begin() + 33 + 32);
    return 0;
}

int Interface::encodeAddress(std::string &address, const std::vector<unsigned char> &dest) const
{
    if (dest.size() != DEST_SIZE ||
        (dest[0] != DestKinds::STANDARD && dest[0] != DestKinds::SUBADDRESS)) {
        return 1;
    }
    if (!verifyPubkey(std::span(dest.data() + 1, 32)) ||
        !verifyPubkey(std::span(dest.data() + 33, 32))) {
        return 1;
    }
    const uint64_t tag = dest[0] == DestKinds::STANDARD ? xmrParams().m_address_prefix
                                                        : xmrParams().m_subaddress_prefix;
    address = tools::base58::encode_addr(tag, std::string(dest.begin() + 1, dest.end()));
    return 0;
}

int Interface::decodeAddress(int &address_type, std::vector<unsigned char> &address_data,
                             const std::string &address) const
{
    uint64_t tag;
    std::string data;
    if (!tools::base58::decode_addr(address, tag, data)) {
        return 1;
    }
    size_t expect_size = 64;
    if (tag == xmrParams().m_address_prefix) {
        address_type = DestKinds::STANDARD;
    } else if (tag == xmrParams().m_subaddress_prefix) {
        address_type = DestKinds::SUBADDRESS;
    } else if (tag == xmrParams().m_integrated_address_prefix) {
        address_type = DestKinds::INTEGRATED;
        expect_size = 72;
    } else {
        return 1;
    }
    if (data.size() != expect_size) {
        return 1;
    }
    address_data.assign(data.begin(), data.end());
    if (!verifyPubkey(std::span(address_data.data(), 32)) ||
        !verifyPubkey(std::span(address_data.data() + 32, 32))) {
        return 1;
    }
    return 0;
}

std::string Interface::addressRefusal(const std::string &address) const
{
    int address_type;
    std::vector<unsigned char> address_data;
    if (0 != decodeAddress(address_type, address_data, address)) {
        return "invalid";
    }
    return address_type == DestKinds::INTEGRATED ? "integrated" : "";
}

int Interface::getScriptForAddress(std::vector<unsigned char> &script_dest,
                                   const std::string &address) const
{
    int address_type;
    std::vector<unsigned char> address_data;
    if (0 != decodeAddress(address_type, address_data, address)) {
        return 1;
    }
    if (address_type == DestKinds::INTEGRATED) {
        LOGE("getScriptForAddress: an integrated address is not supported");
        return 1;
    }
    script_dest.assign(1, (unsigned char)address_type);
    script_dest.insert(script_dest.end(), address_data.begin(), address_data.end());
    return 0;
}

int Interface::getAddressForScript(std::string &address,
                                   const std::vector<unsigned char> &script) const
{
    return encodeAddress(address, script);
}

int Interface::subaddressDest(std::vector<unsigned char> &dest,
                              std::span<const unsigned char> view_key,
                              const std::vector<unsigned char> &spend_pubkey, uint32_t major,
                              uint32_t minor) const
{
    if (!verifyKey(view_key) || !verifyPubkey(spend_pubkey)) {
        return 1;
    }
    crypto::secret_key a;
    reverse32((unsigned char *)a.data, view_key.data());
    crypto::public_key B;
    memcpy(B.data, spend_pubkey.data(), 32);
    dest.assign(DEST_SIZE, 0);
    if (major == 0 && minor == 0) {
        crypto::public_key A;
        if (!crypto::secret_key_to_public_key(a, A)) {
            return 1;
        }
        dest[0] = DestKinds::STANDARD;
        memcpy(&dest[1], B.data, 32);
        memcpy(&dest[33], A.data, 32);
        return 0;
    }

    crypto::secret_key m;
    subaddressSecret(m, a, major, minor);
    crypto::public_key M;
    if (!crypto::secret_key_to_public_key(m, M)) {
        return 1;
    }
    const rct::key D = rct::addKeys(rct::pk2rct(B), rct::pk2rct(M));
    const rct::key C = rct::scalarmultKey(D, rct::sk2rct(a));
    dest[0] = DestKinds::SUBADDRESS;
    memcpy(&dest[1], D.bytes, 32);
    memcpy(&dest[33], C.bytes, 32);
    return 0;
}

int Interface::subaddressSpendKey(secure_bytes &spend_key, std::span<const unsigned char> view_key,
                                  std::span<const unsigned char> base_spend_key, uint32_t major,
                                  uint32_t minor) const
{
    if (!verifyKey(view_key) || !verifyKey(base_spend_key)) {
        return 1;
    }
    spend_key.assign(base_spend_key.begin(), base_spend_key.end());
    if (major == 0 && minor == 0) {
        return 0;
    }
    crypto::secret_key a, b, m;
    reverse32((unsigned char *)a.data, view_key.data());
    reverse32((unsigned char *)b.data, base_spend_key.data());
    subaddressSecret(m, a, major, minor);
    unsigned char s_le[32];
    crypto_core_ed25519_scalar_add(s_le, (const unsigned char *)b.data,
                                   (const unsigned char *)m.data);
    reverse32(spend_key.data(), s_le);
    memory_cleanse(s_le, sizeof(s_le));
    memory_cleanse(a.data, sizeof(a.data));
    memory_cleanse(b.data, sizeof(b.data));
    memory_cleanse(m.data, sizeof(m.data));
    return 0;
}

int Interface::walletKeysFromSecret(secure_bytes &spend_key, secure_bytes &view_key,
                                    std::span<const unsigned char> secret) const
{
    if (secret.size() != 32) {
        return 1;
    }
    crypto::secret_key recovery, spend, second, view;
    memcpy(recovery.data, secret.data(), 32);
    crypto::public_key pub;
    crypto::generate_keys(pub, spend, recovery, true);
    keccak((const uint8_t *)spend.data, sizeof(crypto::secret_key), (uint8_t *)second.data,
           sizeof(crypto::secret_key));
    crypto::generate_keys(pub, view, second, true);
    spend_key.resize(32);
    view_key.resize(32);
    reverse32(spend_key.data(), (const unsigned char *)spend.data);
    reverse32(view_key.data(), (const unsigned char *)view.data);
    return 0;
}

int Interface::viewKeyScript(std::vector<unsigned char> &script,
                             std::span<const unsigned char> view_key,
                             const std::vector<unsigned char> &spend_pubkey) const
{
    return subaddressDest(script, view_key, spend_pubkey, 0, 0);
}

int Interface::viewKeyWallet(secure_bytes &spend_key, secure_bytes &view_key,
                             std::vector<unsigned char> &script,
                             std::span<const unsigned char> secret) const
{
    std::vector<unsigned char> spend_pubkey, view_pubkey;
    if (0 != walletKeysFromSecret(spend_key, view_key, secret) ||
        0 != getPubkey(spend_pubkey, spend_key) || 0 != getPubkey(view_pubkey, view_key)) {
        return 1;
    }
    script = {DestKinds::STANDARD};
    script.insert(script.end(), spend_pubkey.begin(), spend_pubkey.end());
    script.insert(script.end(), view_pubkey.begin(), view_pubkey.end());
    return 0;
}

int Interface::getExpectedSequence(uint32_t &sequence, int lock_type, int lock_value,
                                   std::string &str_error) const
{
    str_error = "XMR has no sequence locks";
    XMR_NOT_SUPPORTED(1);
}

int Interface::decodeSequence(int &lock_value, uint32_t sequence) const { XMR_NOT_SUPPORTED(1); }

int Interface::getScriptDest(std::vector<unsigned char> &script_dest,
                             const std::vector<unsigned char> &script) const
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::getScriptForPubkeyHash(std::vector<unsigned char> &script_dest,
                                      const std::vector<unsigned char> &pkh) const
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::getPubkeyHashFromScript(std::vector<unsigned char> &pkh,
                                       const std::vector<unsigned char> &script) const
{
    pkh.clear();
    return 1;
}

int Interface::getScriptLockTxScript(std::vector<unsigned char> &lock_script,
                                     const unsigned char *Kal, const unsigned char *Kaf) const
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::getScriptLockRefundTxScript(std::vector<unsigned char> &refund_script,
                                           const unsigned char *Kal, const unsigned char *Kaf,
                                           int csv_val) const
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::getP2WPKHDummyWitness(std::vector<std::vector<unsigned char>> &witness_stack) const
{
    XMR_NOT_SUPPORTED(1);
}

size_t Interface::getWitnessStackSerialisedLength(
    std::vector<std::vector<std::vector<unsigned char>>> &witness_stacks) const
{
    XMR_NOT_SUPPORTED(0);
}

size_t Interface::getTxVSize(const bsx::Transaction *tx, size_t add_bytes,
                             size_t add_witness_bytes) const
{
    XMR_NOT_SUPPORTED(0);
}

// Weights, which a fee rate per 1000 bytes prices as vsizes: one input, and the lock or
// destination with change
size_t Interface::estLockTxVSize() const { return estimateTxWeight(1, 2, 0); }

size_t Interface::estLockASpendTxVSize() const { XMR_NOT_SUPPORTED(0); }

size_t Interface::estLockBSpendTxVSize() const { return estimateTxWeight(1, 2, 0); }

int Interface::getSignatureHash(unsigned char *out,
                                const std::vector<unsigned char> &prevout_script,
                                const bsx::Transaction *ptx, unsigned int input_n, int hash_type,
                                int64_t prevout_value, SignatureHashes &hashes) const
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::getTxSignature(std::vector<unsigned char> &sig, SignatureHashes &hash_cache,
                              std::span<const unsigned char> vk,
                              const std::vector<unsigned char> &txb, int input_n,
                              const std::vector<unsigned char> &prevout_script,
                              int64_t prevout_value) const
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::verifyTxSignature(const std::vector<unsigned char> &txb,
                                 const std::vector<unsigned char> &sig, const unsigned char *K,
                                 int input_n, const std::vector<unsigned char> &prevout_script,
                                 int64_t prevout_value) const
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::signTxOtVES(std::vector<unsigned char> &ct, const std::vector<unsigned char> &txb,
                           const unsigned char *ks, const unsigned char *Ke, int input_n,
                           const std::vector<unsigned char> &prevout_script,
                           int64_t prevout_value) const
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::verifyTxOtVES(const std::vector<unsigned char> &txb,
                             const std::vector<unsigned char> &esig, const unsigned char *Ks,
                             const unsigned char *Ke, int input_n,
                             const std::vector<unsigned char> &prevout_script,
                             int64_t prevout_value) const
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::decryptOtVES(std::vector<unsigned char> &sig, const unsigned char *ke,
                            const std::vector<unsigned char> &ct) const
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::recoverEncKey(secure_bytes &ke, const std::vector<unsigned char> &ct,
                             const std::vector<unsigned char> &sig, const unsigned char *Ke) const
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::signKeyProof(std::vector<unsigned char> &proof, std::span<const unsigned char> key,
                            std::string_view message, std::span<const unsigned char> context)
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::verifyKeyProof(std::vector<unsigned char> &pubkey,
                              const std::vector<unsigned char> &proof, std::string_view message,
                              std::span<const unsigned char> context)
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::signTx(std::vector<unsigned char> &txb, std::map<int, SwapInput> &mprevouts,
                      const std::vector<std::span<const unsigned char>> &vkeys)
{
    XMR_NOT_SUPPORTED(1);
}

int Interface::verifySCLockTx(SwapInfo &swap_info, std::string &str_error)
{
    str_error = "XMR can't hold lock A";
    XMR_NOT_SUPPORTED(1);
}

int Interface::verifySCLockTxInputs(SwapInfo &swap_info,
                                    const std::vector<unsigned char> &utxo_data,
                                    std::string &str_error)
{
    str_error = "XMR can't hold lock A";
    XMR_NOT_SUPPORTED(1);
}

int Interface::verifySCLockTxOutputs(SwapInfo &swap_info,
                                     const std::vector<SwapFeeOutput> &expected_fee_outputs,
                                     const std::vector<SwapInput> &request_outputs,
                                     int64_t lock_fee_rate, std::string &str_error)
{
    str_error = "XMR can't hold lock A";
    XMR_NOT_SUPPORTED(1);
}

int Interface::verifyTxFeeOutputs(const std::vector<unsigned char> &tx_data,
                                  const std::vector<SwapFeeOutput> &fee_outputs,
                                  std::string &str_error)
{
    Tx tx;
    if (tx_data.size() < 32 ||
        0 != parsePrunedTx(tx, std::span(tx_data.data(), tx_data.size() - 32),
                           std::span(tx_data.data() + tx_data.size() - 32, 32))) {
        str_error = "tx decode failed";
        return 1;
    }
    std::vector<bool> used(tx.outputs.size(), false);
    for (size_t i = 0; i < fee_outputs.size(); i++) {
        const SwapFeeOutput &fee_output = fee_outputs[i];
        const std::vector<unsigned char> &dest = fee_output.m_script;
        if (dest.size() != DEST_SIZE ||
            (dest[0] != DestKinds::STANDARD && dest[0] != DestKinds::SUBADDRESS) ||
            !verifyKey(fee_output.m_view_key)) {
            str_error = strprintf("Fee output %d has no address and view key", i);
            return 1;
        }
        // Another key would find outputs the address's owner never sees
        crypto::secret_key a;
        reverse32((unsigned char *)a.data, fee_output.m_view_key.data());
        crypto::public_key spend, view;
        memcpy(spend.data, &dest[1], 32);
        if (dest[0] == DestKinds::STANDARD) {
            crypto::secret_key_to_public_key(a, view);
        } else {
            view = rct::rct2pk(rct::scalarmultKey(rct::pk2rct(spend), rct::sk2rct(a)));
        }
        if (0 != memcmp(view.data, &dest[33], 32)) {
            str_error = strprintf("Fee output %d's view key isn't its address's", i);
            return 1;
        }
        std::vector<OwnedOutput> owned;
        if (0 !=
            findOwnedOutputs(owned, tx, fee_output.m_view_key,
                             {std::vector<unsigned char>(dest.begin() + 1, dest.begin() + 33)})) {
            str_error = "tx decode failed";
            return 1;
        }
        const auto found = std::find_if(owned.begin(), owned.end(), [&](const OwnedOutput &o) {
            return !used[o.index] && o.amount == (uint64_t)fee_output.m_value;
        });
        if (fee_output.m_value < 1 || found == owned.end()) {
            str_error = strprintf("Missing fee output %d, value %" PRId64, i, fee_output.m_value);
            return 1;
        }
        used[found->index] = true;
    }
    return 0;
}

int Interface::verifySCLockSpendTx(SwapInfo &swap_info,
                                   const std::vector<SwapFeeOutput> &fee_outputs,
                                   std::string &str_error)
{
    str_error = "XMR can't hold lock A";
    XMR_NOT_SUPPORTED(1);
}

int Interface::verifySCLockRefundTx(const SwapInfo &swap_info, std::string &str_error)
{
    str_error = "XMR can't hold lock A";
    XMR_NOT_SUPPORTED(1);
}

int Interface::verifySCLockRefundSpendTx(const SwapInfo &swap_info, std::string &str_error)
{
    str_error = "XMR can't hold lock A";
    XMR_NOT_SUPPORTED(1);
}

int Interface::extractTxSig(std::vector<unsigned char> &out, size_t witness_element,
                            const std::vector<unsigned char> &tx_data, std::string &str_error)
{
    str_error = "XMR txs carry no script signatures";
    XMR_NOT_SUPPORTED(1);
}

int Interface::setSCLockSpendTxSig(SwapTx &stx, const SwapInfo &swap_info,
                                   std::span<const unsigned char> ka,
                                   std::span<const unsigned char> kb, std::string &str_error) const
{
    str_error = "XMR can't hold lock A";
    XMR_NOT_SUPPORTED(1);
}

int Interface::setSCLockRefundTxSig(std::vector<unsigned char> &out, const SwapInfo &swap_info,
                                    std::string &str_error) const
{
    str_error = "XMR can't hold lock A";
    XMR_NOT_SUPPORTED(1);
}

int Interface::setSCLockRefundSpendTxSig(std::vector<unsigned char> &out, const SwapInfo &swap_info,
                                         std::span<const unsigned char> ka,
                                         std::span<const unsigned char> kb,
                                         std::string &str_error) const
{
    str_error = "XMR can't hold lock A";
    XMR_NOT_SUPPORTED(1);
}

int Interface::createALockRefundSwipeTx(SwapTx &stx_lock_a_refund_swipe, const SwapInfo &swap_info,
                                        std::span<const unsigned char> ka,
                                        const std::vector<unsigned char> &script_to,
                                        std::string &str_error)
{
    str_error = "XMR can't hold lock A";
    XMR_NOT_SUPPORTED(1);
}

int Interface::createBLockSpendTx(SwapTx &stx_lock_b_spend, const SwapInfo &swap_info,
                                  const SwapTx &lock_b_tx,
                                  const std::vector<std::span<const unsigned char>> &vkeys,
                                  std::string &str_error, bool refund,
                                  const std::vector<SwapFeeOutput> &fee_outputs)
{
    str_error = "XMR's lock B spend is built by its wallet";
    XMR_NOT_SUPPORTED(1);
}

} // namespace xmr
} // namespace bsx
