/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "interface.h"
#include "BSXContext.h"
#include "bsx/types.h"
#include "crypto/util.h"
#include "primitives.h"
#include "script.h"
#include "util/base58.h"
#include "util/bech32.h"
#include "util/int.h"
#include "util/log.h"
#include "util/str.h"
#include "util/tinyformat.h"
#include <algorithm>
#include <cinttypes>
#include <cstdint>
#include <memory>
#include <string>

namespace bsx {
namespace btc_base {

namespace AddressTypes {
enum AddressTypes {
    P2PKH = 1,
    P2SH = 2,
    P2WPKH = 3,
    P2WSH = 4,
};
}; // namespace AddressTypes

static const int SEQUENCE_LOCKTIME_GRANULARITY = 9; // 512 seconds
static const int SEQUENCE_LOCKTIME_TYPE_FLAG = 1 << 22;
static const int SEQUENCE_LOCKTIME_MASK = 0x0000FFFF;

int Interface::getPubkey(std::vector<unsigned char> &out, std::span<const unsigned char> k) const
{
    return m_context->getPubkey(out, k);
}

int Interface::getPubkeyHash(std::vector<unsigned char> &out,
                             const std::vector<unsigned char> &pk) const
{
    if (pk.size() != 33) {
        return 1;
    }
    out.resize(20);
    return get_pubkeyid(out.data(), pk.data());
}

int Interface::sumKeys(secure_bytes &out, std::span<const unsigned char> a,
                       std::span<const unsigned char> b) const
{
    if (a.size() != 32 || b.size() != 32) {
        return 1;
    }
    out.resize(32);
    return m_context->sumKeys(out.data(), a.data(), b.data());
}

int Interface::sumPubkeys(std::vector<unsigned char> &out, const std::vector<unsigned char> &A,
                          const std::vector<unsigned char> &B) const
{
    if (A.size() != 33 || B.size() != 33) {
        return 1;
    }
    out.resize(33);
    return m_context->sumPubkeys(out.data(), A.data(), B.data());
}

int Interface::getExpectedSequence(uint32_t &sequence, int lock_type, int lock_value,
                                   std::string &str_error) const
{
    if (lock_value <= 0) {
        str_error = "Invalid lock_value";
        return 1;
    }
    if (lock_type == TxLockTypes::SEQUENCE_LOCK_BLOCKS) {
        sequence = lock_value;
        return 0;
    }
    if (lock_type == TxLockTypes::SEQUENCE_LOCK_TIME) {
        int seconds_locked = lock_value;
        // Ensure the locked time is never less than lock_value
        if (seconds_locked % (1 << SEQUENCE_LOCKTIME_GRANULARITY) != 0) {
            seconds_locked += 1 << SEQUENCE_LOCKTIME_GRANULARITY;
        }
        seconds_locked >>= SEQUENCE_LOCKTIME_GRANULARITY;
        sequence = seconds_locked | SEQUENCE_LOCKTIME_TYPE_FLAG;
        return 0;
    }
    str_error = "Unknown lock type";
    return 1;
}

int Interface::decodeSequence(int &lock_value, uint32_t sequence) const
{
    if (sequence & SEQUENCE_LOCKTIME_TYPE_FLAG) {
        lock_value = (sequence & SEQUENCE_LOCKTIME_MASK) << SEQUENCE_LOCKTIME_GRANULARITY;
    } else {
        lock_value = sequence & SEQUENCE_LOCKTIME_MASK;
    }
    return 0;
}

int Interface::getScriptScriptSig(std::vector<unsigned char> &script_sig,
                                  const std::vector<unsigned char> &script) const
{
    script_sig.clear();
    return 0;
}

int Interface::decodeAddress(int &address_type, std::vector<unsigned char> &address_data,
                             const std::string &address) const
{
    address_data.resize(0);
    if (DecodeBase58Check(address, address_data, 256)) {
        int prefix_type{0}, prefix_len{0};
        if (0 != m_chain_params->getAddressPrefixType(prefix_type, prefix_len, address_data)) {
            LOGE("Unknown address prefix type.");
            return 1;
        }
        if (prefix_type == Base58Type::PUBKEY_ADDRESS) {
            address_type = AddressTypes::P2PKH;
        } else if (prefix_type == Base58Type::SCRIPT_ADDRESS ||
                   prefix_type == Base58Type::SCRIPT_ADDRESS2) {
            address_type = AddressTypes::P2SH;
        } else {
            LOGE("Unknown address prefix type.");
            return 1;
        }
        address_data.erase(address_data.begin(), address_data.begin() + prefix_len);
        if (address_data.size() != 20) {
            LOGE("Unexpected base58 address data size %zu", address_data.size());
            return 1;
        }
        return 0;
    }

    address_data.resize(0);
    const auto dec = bech32::Decode(address);
    if (dec.encoding == bech32::Encoding::BECH32 || dec.encoding == bech32::Encoding::BECH32M) {
        if (dec.hrp != m_chain_params->m_bech32_hrp) {
            LOGE("Bech32 hrp mismatch: %s", dec.hrp.c_str());
            return 1;
        }
        if (dec.data.empty()) {
            LOGE("Failed to decode bech32 address");
            return 1;
        }
        int version =
            dec.data[0]; // The first 5 bit symbol is the witness version (0-16)address_data
        address_data.reserve(1 + ((dec.data.size() - 1) * 5) / 8);
        address_data.push_back(version);

        if (!bech32::ConvertBits<5, 8, false>([&](unsigned char c) { address_data.push_back(c); },
                                              dec.data.begin() + 1, dec.data.end())) {
            LOGE("ConvertBits failed");
            return 1;
        }
    } else {
        LOGE("Failed to decode bech32 address");
        return 1;
    }
    return 0;
}

std::string Interface::addressRefusal(const std::string &address) const
{
    std::vector<unsigned char> data;
    if (0 == getScriptForAddress(data, address)) {
        return "";
    }
    const auto dec = bech32::Decode(address);
    if (dec.encoding != bech32::Encoding::INVALID && dec.hrp == m_chain_params->m_bech32_hrp &&
        !dec.data.empty() && dec.data[0] != 0) {
        return "witness_version";
    }
    return "invalid";
}

int Interface::encodeSegwitAddress(std::string &address, int version,
                                   const std::vector<unsigned char> &program) const
{
    if (version < 0 || version > 16) {
        return 1;
    }
    std::vector<unsigned char> data{static_cast<unsigned char>(version)};
    bech32::ConvertBits<8, 5, true>([&](unsigned char c) { data.push_back(c); }, program.begin(),
                                    program.end());
    address = bech32::Encode(version == 0 ? bech32::Encoding::BECH32 : bech32::Encoding::BECH32M,
                             m_chain_params->m_bech32_hrp, data);
    return address.empty() ? 1 : 0;
}

int Interface::findTxSpendableOutput(int &out_n, const std::vector<unsigned char> &tx_data)
{
    auto tx = getTransaction();
    if (tx->from_bytes(tx_data.data(), tx_data.size(), /* allow_witness */ true) <= 0) {
        LOGE("findTxSpendableOutput from_bytes failed");
        return 1;
    }
    for (size_t n = 0; n < tx->m_vout.size(); ++n) {
        const auto *script = tx->m_vout[n]->script();
        if (script && !script->empty() && (*script)[0] != OP_RETURN) {
            out_n = (int)n;
            return 0;
        }
    }
    return 1;
}

// OP_RETURN, push "XBSW", push the 32 byte keyshare - the layout
// createALockRefundSwipeTx writes.
int Interface::getMercyPrevout(int &n, const std::vector<unsigned char> &swipe_tx_data)
{
    // The payout is the only spendable output; a swipe from before the keyshare
    // moved into a tx of its own also carries an OP_RETURN.
    return findTxSpendableOutput(n, swipe_tx_data);
}

int Interface::getMercyWatchVouts(std::vector<int> &vouts,
                                  const std::vector<unsigned char> &swipe_tx_data)
{
    int n{-1};
    if (0 != getMercyPrevout(n, swipe_tx_data)) {
        return 1;
    }
    vouts.assign(1, n);
    return 0;
}

int Interface::createMercyTx(std::vector<unsigned char> &out,
                             const std::vector<unsigned char> &swipe_tx_data,
                             std::span<const unsigned char> keyshare,
                             const std::vector<unsigned char> &script_to,
                             const std::span<const unsigned char> key, int64_t fee_rate,
                             std::string &str_error)
{
    if (!keyshare.empty() && keyshare.size() != 32) {
        str_error = "Invalid keyshare size";
        return 1;
    }
    auto tx_swipe = getTransaction();
    if (0 >= tx_swipe->from_bytes(swipe_tx_data.data(), swipe_tx_data.size(),
                                  /* allow_witness */ true)) {
        str_error = "swipe tx decode failed";
        return 1;
    }
    int prevout_n{-1};
    if (0 != getMercyPrevout(prevout_n, swipe_tx_data)) {
        str_error = "No spendable output in the swipe tx";
        return 1;
    }
    const int64_t prevout_value = tx_swipe->m_vout[prevout_n]->value();
    const std::vector<unsigned char> prevout_script = *tx_swipe->m_vout[prevout_n]->script();

    std::vector<unsigned char> txid_swipe(32);
    if (0 != tx_swipe->getTxid(txid_swipe.data())) {
        str_error = "Failed to get swipe txid";
        return 1;
    }

    auto tx = getTransaction();
    tx->setVersion(txVersion());
    auto txin = tx->makeInput();
    if (0 != txin->setPrevout(txid_swipe, prevout_n)) {
        str_error = "setPrevout failed";
        return 1;
    }
    tx->m_vin.push_back(std::move(txin));

    if (!keyshare.empty()) {
        auto txout_keyshare = tx->makeOutput();
        txout_keyshare->setValue(0);
        auto &keyshare_script = *txout_keyshare->script();
        keyshare_script.clear();
        keyshare_script.emplace_back(OP_RETURN);
        push_script_data(keyshare_script, (const unsigned char *)"XBSW", 4);
        push_script_data(keyshare_script, keyshare.data(), 32);
        tx->m_vout.push_back(std::move(txout_keyshare));
    }

    auto txout_pay = tx->makeOutput();
    txout_pay->setValue(0);
    *txout_pay->script() = script_to;
    tx->m_vout.push_back(std::move(txout_pay));

    std::vector<std::vector<unsigned char>> dummy_witness_stack;
    getP2WPKHDummyWitness(dummy_witness_stack);
    size_t witness_bytes = getWitnessStackSerialisedLength(dummy_witness_stack);
    size_t vsize = getTxVSize(tx.get(), 0, witness_bytes);
    int64_t pay_fee = feeForVSize(fee_rate, vsize);
    int64_t pay_value = prevout_value - pay_fee;
    if (pay_value <= dustThreshold()) {
        str_error = "Swipe output too small to send a mercy tx";
        return 1;
    }
    tx->m_vout.back()->setValue(pay_value);

    LOGD("createMercyTx fee_rate, vsize, fee: %" PRId64 ", %zu, %" PRId64, fee_rate, vsize,
         pay_fee);

    std::vector<unsigned char> tx_bytes;
    if (0 >= tx->to_bytes(tx_bytes, false, false)) {
        str_error = "mercy tx encode failed";
        return 1;
    }
    // The swipe paid a key the module derived, so it signs the input itself
    // rather than handing a psbt to a host that does not own it.
    std::vector<unsigned char> script_code;
    if (0 != getSignatureScript(script_code, prevout_script)) {
        str_error = "getSignatureScript failed";
        return 1;
    }
    SignatureHashes hash_cache;
    std::vector<unsigned char> sig, pubkey;
    if (0 != getTxSignature(sig, hash_cache, key, tx_bytes, 0, script_code, prevout_value)) {
        str_error = "getTxSignature failed";
        return 1;
    }
    if (0 != getPubkey(pubkey, key)) {
        str_error = "getPubkey failed";
        return 1;
    }
    if (0 != tx->m_vin[0]->setWitnessData({sig, pubkey})) {
        str_error = "setWitnessData failed";
        return 1;
    }
    if (0 >= tx->to_bytes(out, false, true)) {
        str_error = "mercy tx encode failed";
        return 1;
    }
    return 0;
}

int Interface::getMercyKeyshare(std::vector<unsigned char> &keyshare,
                                const std::vector<unsigned char> &tx_data)
{
    const unsigned char tag[6] = {OP_RETURN, 0x04, 'X', 'B', 'S', 'W'};
    auto tx = getTransaction();
    if (tx->from_bytes(tx_data.data(), tx_data.size(), /* allow_witness */ true) <= 0) {
        LOGE("getMercyKeyshare from_bytes failed");
        return 1;
    }
    for (const auto &txout : tx->m_vout) {
        const auto *script = txout->script();
        if (!script || script->size() != sizeof(tag) + 1 + 32 ||
            0 != memcmp(script->data(), tag, sizeof(tag)) || (*script)[sizeof(tag)] != 0x20) {
            continue;
        }
        keyshare.assign(script->begin() + sizeof(tag) + 1, script->end());
        std::vector<unsigned char> pubkey;
        if (0 != getPubkey(pubkey, keyshare)) {
            LOGW("getMercyKeyshare: invalid keyshare");
            keyshare.clear();
            continue;
        }
        return 0;
    }
    return 1;
}

int Interface::getScriptForAddress(std::vector<unsigned char> &script_dest,
                                   const std::string &address) const
{
    std::vector<unsigned char> address_data;
    int address_type{0};
    int rv = decodeAddress(address_type, address_data, address);
    if (rv != 0) {
        return rv;
    }

    if (address_type == AddressTypes::P2PKH) {
        return make_script_P2PKH(script_dest, address_data);
    }
    if (address_type == AddressTypes::P2SH) {
        return make_script_P2SH(script_dest, address_data);
    }
    if (address_data.size() == 21 && address_data[0] == 0) {
        script_dest.resize(22);
        script_dest[0] = 0;
        script_dest[1] = 20;
        memcpy(script_dest.data() + 2, address_data.data() + 1, 20);
    } else if (address_data.size() == 33 && address_data[0] == 0) {
        script_dest.resize(34);
        script_dest[0] = 0;
        script_dest[1] = 32;
        memcpy(script_dest.data() + 2, address_data.data() + 1, 32);
    } else {
        LOGE("Unknown address type");
        return 1;
    }

    return 0;
}

int Interface::setInputSignature(btc_base::Input &txin, std::vector<unsigned char> &&sig,
                                 const std::vector<unsigned char> &pubkey) const
{
    return txin.setWitnessData({std::move(sig), pubkey});
}

int Interface::getAddressForScript(std::string &address,
                                   const std::vector<unsigned char> &script) const
{
    std::vector<unsigned char> pkh;
    if (0 == get_P2PKH_pubkey_hash(pkh, script)) {
        std::vector<unsigned char> data;
        if (0 != m_chain_params->getBase58Prefix(data, Base58Type::PUBKEY_ADDRESS)) {
            return 1;
        }
        data.insert(data.end(), pkh.begin(), pkh.end());
        address = EncodeBase58Check(data);
        return address.empty() ? 1 : 0;
    }
    if (is_script_P2SH(script)) {
        std::vector<unsigned char> data;
        if (0 != m_chain_params->getBase58Prefix(data, Base58Type::SCRIPT_ADDRESS2) &&
            0 != m_chain_params->getBase58Prefix(data, Base58Type::SCRIPT_ADDRESS)) {
            return 1;
        }
        data.insert(data.end(), script.begin() + 2, script.begin() + 22);
        address = EncodeBase58Check(data);
        return address.empty() ? 1 : 0;
    }
    if ((script.size() == 22 || script.size() == 34) && script[0] == OP_0 &&
        script[1] == script.size() - 2) {
        return encodeSegwitAddress(address, 0,
                                   std::vector<unsigned char>(script.begin() + 2, script.end()));
    }
    return 1;
}

int Interface::getScriptDest(std::vector<unsigned char> &script_dest,
                             const std::vector<unsigned char> &script) const
{
    script_dest.resize(34);
    script_dest[0] = OP_0;
    script_dest[1] = 32;
    sha256(script_dest.data() + 2, script.data(), script.size());
    return 0;
}

int Interface::getScriptForPubkeyHash(std::vector<unsigned char> &script_dest,
                                      const std::vector<unsigned char> &pkh) const
{
    if (pkh.size() != 20) {
        LOGE("getScriptForPubkeyHash invalid pubkey hash size");
        script_dest.clear();
        return 1;
    }
    script_dest.resize(22);
    script_dest[0] = OP_0;
    script_dest[1] = 20;
    memcpy(script_dest.data() + 2, pkh.data(), pkh.size());
    return 0;
}

int Interface::getPubkeyHashFromScript(std::vector<unsigned char> &pkh,
                                       const std::vector<unsigned char> &script) const
{
    if (script.size() != 22 || script[0] != OP_0 || script[1] != 20) {
        pkh.clear();
        return 1;
    }
    pkh.assign(script.begin() + 2, script.end());
    return 0;
}

int Interface::convertScriptForThisChain(std::vector<unsigned char> &script_dest,
                                         const std::vector<unsigned char> &script) const
{
    // P2PKH and P2WPKH both commit to hash160 of the pubkey, so either form gives the other
    if (is_script_P2PKH(script)) {
        return getScriptForPubkeyHash(
            script_dest, std::vector<unsigned char>(script.begin() + 3, script.begin() + 23));
    }
    if (is_script_P2WPKH(script)) {
        return getScriptForPubkeyHash(
            script_dest, std::vector<unsigned char>(script.begin() + 2, script.begin() + 22));
    }
    script_dest = script;
    return 0;
}

int Interface::getScriptLockTxScript(std::vector<unsigned char> &lock_script,
                                     const unsigned char *Kal, const unsigned char *Kaf) const
{
    lock_script.clear();
    lock_script.reserve(71);
    push_script_num(lock_script, 2);
    push_script_data(lock_script, Kal, 33);
    push_script_data(lock_script, Kaf, 33);
    push_script_num(lock_script, 2);
    lock_script.emplace_back(OP_CHECKMULTISIG);
    assert(lock_script.size() == 71);
    return 0;
}

int Interface::getScriptLockRefundTxScript(std::vector<unsigned char> &refund_script,
                                           const unsigned char *Kal, const unsigned char *Kaf,
                                           int csv_val) const
{
    refund_script.clear();
    refund_script.emplace_back(OP_IF);
    push_script_num(refund_script, 1);
    refund_script.emplace_back(OP_CHECKSEQUENCEVERIFY);
    refund_script.emplace_back(OP_DROP);
    push_script_num(refund_script, 2);
    push_script_data(refund_script, Kal, 33);
    push_script_data(refund_script, Kaf, 33);
    push_script_num(refund_script, 2);
    refund_script.emplace_back(OP_CHECKMULTISIG);
    refund_script.emplace_back(OP_ELSE);
    push_script_num(refund_script, csv_val);
    refund_script.emplace_back(OP_CHECKSEQUENCEVERIFY);
    refund_script.emplace_back(OP_DROP);
    push_script_data(refund_script, Kaf, 33);
    refund_script.emplace_back(OP_CHECKSIG);
    refund_script.emplace_back(OP_ENDIF);
    return 0;
}

int Interface::getScriptLockTxDummyWitness(std::vector<std::vector<unsigned char>> &witness_stack,
                                           const std::vector<unsigned char> &script) const
{
    witness_stack.resize(4);
    witness_stack[0].clear();
    witness_stack[1] = std::vector<unsigned char>(72, 0);
    witness_stack[2] = std::vector<unsigned char>(72, 0);
    witness_stack[3] = script;
    return 0;
}

int Interface::getScriptLockRefundTxDummyWitness(
    std::vector<std::vector<unsigned char>> &witness_stack,
    const std::vector<unsigned char> &script) const
{
    witness_stack.resize(5);
    witness_stack[0].clear();
    witness_stack[1] = std::vector<unsigned char>(72, 0);
    witness_stack[2] = std::vector<unsigned char>(72, 0);
    witness_stack[3].clear();
    witness_stack[3].push_back(1);
    witness_stack[4] = script;
    return 0;
}

int Interface::getScriptLockRefundSwipeTxDummyWitness(
    std::vector<std::vector<unsigned char>> &witness_stack,
    const std::vector<unsigned char> &script) const
{
    witness_stack.resize(3);
    witness_stack[0] = std::vector<unsigned char>(72, 0);
    witness_stack[1].clear();
    witness_stack[2] = script;
    return 0;
}

int Interface::getP2WPKHDummyWitness(std::vector<std::vector<unsigned char>> &witness_stack) const
{
    witness_stack.resize(2);
    witness_stack[0] = std::vector<unsigned char>(72, 0);
    witness_stack[1] = std::vector<unsigned char>(33, 0);
    return 0;
}

size_t Interface::getWitnessStackSerialisedLength(
    std::vector<std::vector<unsigned char>> &witness_stack) const
{
    // one input
    size_t rv = bytes_compactsize(witness_stack.size());
    for (const auto &e : witness_stack) {
        rv += bytes_compactsize(e.size()) + e.size();
    }
    rv++; // vin dummy
    rv++; // flags
    return rv;
}

size_t Interface::getWitnessStackSerialisedLength(
    std::vector<std::vector<std::vector<unsigned char>>> &witness_stacks) const
{
    size_t rv{0};
    for (const auto &witness_stack : witness_stacks) {
        rv += bytes_compactsize(witness_stack.size());
        for (const auto &e : witness_stack) {
            rv += bytes_compactsize(e.size()) + e.size();
        }
    }
    rv++; // vin dummy
    rv++; // flags
    return rv;
}

size_t Interface::getTxVSize(const bsx::Transaction *tx, size_t add_bytes,
                             size_t add_witness_bytes) const
{
    int wsf = witnessScaleFactor();
    size_t len_full = tx->get_bytes_size(true) + add_bytes + add_witness_bytes;
    size_t len_nwit = tx->get_bytes_size(false) + add_bytes;
    size_t weight = len_nwit * (wsf - 1) + len_full;
    return (weight + wsf - 1) / wsf;
}

int Interface::getSignatureScript(std::vector<unsigned char> &prev_script,
                                  const std::vector<unsigned char> &script_pubkey) const
{
    if (is_script_P2WPKH(script_pubkey)) {
        prev_script = {OP_DUP, OP_HASH160, 20};
        prev_script.insert(prev_script.end(), script_pubkey.begin() + 2,
                           script_pubkey.begin() + 22);
        prev_script.insert(prev_script.end(), {OP_EQUALVERIFY, OP_CHECKSIG});
        return 0;
    }

    prev_script = script_pubkey;
    return 0;
}

int Interface::setBLockSpendSignature(bsx::Input &txin, const std::vector<unsigned char> &sig,
                                      const std::vector<unsigned char> &pubkey) const
{
    return txin.setWitnessData({sig, pubkey});
}

int Interface::getSignatureHash(unsigned char *out,
                                const std::vector<unsigned char> &prevout_script,
                                const bsx::Transaction *ptx, unsigned int input_n, int hash_type,
                                int64_t prevout_value, SignatureHashes &hashes) const
{
    const Transaction *tx = dynamic_cast<const Transaction *>(ptx);
    if (!tx) {
        LOGE("getSignatureHash: Invalid tx class type");
        return 1;
    }

    return SegwitV0SignatureHash(out, prevout_script, *tx, input_n, hash_type, prevout_value,
                                 hashes);
}

int Interface::getTxSignature(std::vector<unsigned char> &sig, SignatureHashes &hash_cache,
                              std::span<const unsigned char> vk,
                              const std::vector<unsigned char> &txb, int input_n,
                              const std::vector<unsigned char> &prevout_script,
                              int64_t prevout_value) const
{
    unsigned char sig_hash[32];

    auto tx = getTransaction();
    int rv = tx->from_bytes(txb.data(), txb.size(), false);
    if (rv < 1) {
        LOGE("verify_tx: Failed to load tx %d", rv);
        return 1;
    }
    if (vk.size() != 32) {
        LOGE("get_tx_signature: Invalid key size %zu", vk.size());
        return 3;
    }
    rv = getSignatureHash(sig_hash, prevout_script, tx.get(), input_n, SIGHASH_ALL, prevout_value,
                          hash_cache);
    if (rv != 0) {
        LOGE("get_tx_signature: getSignatureHash failed %d", rv);
        return 4;
    }
    rv = m_context->signECDSA(sig, sig_hash, vk.data());
    if (rv != 0) {
        LOGE("get_tx_signature: signECDSA failed %d", rv);
        return 5;
    }
    size_t siglen = sig.size();
    sig.resize(siglen + 1);
    sig[siglen] = SIGHASH_ALL;
    return 0;
}

int Interface::verifyTxSignature(const std::vector<unsigned char> &txb,
                                 const std::vector<unsigned char> &sig, const unsigned char *K,
                                 int input_n, const std::vector<unsigned char> &prevout_script,
                                 int64_t prevout_value) const
{
    auto tx = getTransaction();
    int rv = tx->from_bytes(txb.data(), txb.size(), false);
    if (rv < 1) {
        LOGE("verifyTxSignature: Failed to load tx %d", rv);
        return 1;
    }
    if (sig.size() < 30) { // MIN_SIGNATURE_SIZE?
        LOGE("verifyTxSignature: signature size too short");
        return 2;
    }
    SignatureHashes hash_cache;
    unsigned char sig_hash[32];
    int hash_type = sig[sig.size() - 1];
    if (hash_type != SIGHASH_ALL) {
        LOGE("verifyTxSignature: unexpected hash type %d", hash_type);
        return 4;
    }
    rv = getSignatureHash(sig_hash, prevout_script, tx.get(), input_n, hash_type, prevout_value,
                          hash_cache);
    if (rv != 0) {
        LOGE("get_tx_signature: getSignatureHash failed %d", rv);
        return 3;
    }
    return m_context->verifyECDSA(sig_hash, K, sig.data(), sig.size() - 1);
}

int Interface::signTxOtVES(std::vector<unsigned char> &ct, const std::vector<unsigned char> &txb,
                           const unsigned char *ks, const unsigned char *Ke, int input_n,
                           const std::vector<unsigned char> &prevout_script,
                           int64_t prevout_value) const
{
    auto tx = getTransaction();
    int rv = tx->from_bytes(txb.data(), txb.size(), false);
    if (rv < 1) {
        LOGE("verifyTxOtVES: Failed to load tx %d", rv);
        return 1;
    }
    SignatureHashes hash_cache;
    unsigned char sig_hash[32];
    rv = getSignatureHash(sig_hash, prevout_script, tx.get(), input_n, SIGHASH_ALL, prevout_value,
                          hash_cache);
    if (rv != 0) {
        LOGE("verifyTxOtVES: SegwitV0SignatureHash failed %d", rv);
        return 3;
    }
    return m_context->signTxOtVES(ct, sig_hash, ks, Ke);
}

int Interface::verifyTxOtVES(const std::vector<unsigned char> &txb,
                             const std::vector<unsigned char> &ct, const unsigned char *Ks,
                             const unsigned char *Ke, int input_n,
                             const std::vector<unsigned char> &prevout_script,
                             int64_t prevout_value) const
{
    auto tx = getTransaction();
    int rv = tx->from_bytes(txb.data(), txb.size(), false);
    if (rv < 1) {
        LOGE("verifyTxOtVES: Failed to load tx %d", rv);
        return 1;
    }
    SignatureHashes hash_cache;
    unsigned char sig_hash[32];
    rv = getSignatureHash(sig_hash, prevout_script, tx.get(), input_n, SIGHASH_ALL, prevout_value,
                          hash_cache);
    if (rv != 0) {
        LOGE("verifyTxOtVES: getSignatureHash failed %d", rv);
        return 3;
    }
    return m_context->verifyTxOtVES(sig_hash, Ks, Ke, ct);
}

int Interface::decryptOtVES(std::vector<unsigned char> &sig, const unsigned char *ke,
                            const std::vector<unsigned char> &ct) const
{
    return m_context->decryptOtVES(sig, ke, ct);
}

int Interface::recoverEncKey(secure_bytes &ke, const std::vector<unsigned char> &ct,
                             const std::vector<unsigned char> &sig, const unsigned char *Ke) const
{
    return m_context->recoverEncKey(ke, ct, sig, Ke);
}

static void keyProofHash(unsigned char *hash, std::string_view message,
                         std::span<const unsigned char> pubkey,
                         std::span<const unsigned char> context)
{
    std::vector<unsigned char> preimage(message.begin(), message.end());
    preimage.insert(preimage.end(), pubkey.begin(), pubkey.end());
    preimage.insert(preimage.end(), context.begin(), context.end());
    sha256(hash, preimage.data(), preimage.size());
}

int Interface::signKeyProof(std::vector<unsigned char> &proof, std::span<const unsigned char> key,
                            std::string_view message, std::span<const unsigned char> context)
{
    std::vector<unsigned char> pubkey, sig;
    if (key.size() != 32 || 0 != m_context->getPubkey(pubkey, key)) {
        return 1;
    }
    unsigned char hash[32];
    keyProofHash(hash, message, pubkey, context);
    if (0 != m_context->signCompact(sig, hash, key.data())) {
        return 2;
    }
    proof = pubkey;
    proof.insert(proof.end(), sig.begin(), sig.end());
    return 0;
}

int Interface::verifyKeyProof(std::vector<unsigned char> &pubkey,
                              const std::vector<unsigned char> &proof, std::string_view message,
                              std::span<const unsigned char> context)
{
    if (proof.size() != 33 + 64) {
        return 1;
    }
    unsigned char hash[32];
    keyProofHash(hash, message, std::span(proof.data(), 33), context);
    if (0 != m_context->verifyCompact(hash, proof.data(), proof.data() + 33)) {
        return 2;
    }
    pubkey.assign(proof.begin(), proof.begin() + 33);
    return 0;
}

int Interface::getTxVout(const Transaction &tx, const std::vector<unsigned char> &script_dest)
{
    for (size_t k = 0; k < tx.m_vout.size(); k++) {
        const auto vout = dynamic_cast<Output *>(tx.m_vout[k].get());
        if (vout->m_script == script_dest) {
            return k;
        }
    }
    return -1;
}

int Interface::getTxVout(const bsx::Transaction *tx, const std::vector<unsigned char> &script_dest)
{
    for (size_t k = 0; k < tx->m_vout.size(); k++) {
        if (tx->m_vout[k]->matchScript(script_dest)) {
            return k;
        }
    }
    return -1;
}

int Interface::getLockTxOutpoint(bsx::OutPoint *prevout, const SwapInfo &swap_info,
                                 const bsx::Transaction *tx_lock, std::string &str_error)
{
    if (0 != tx_lock->getTxid(prevout->txid_data(), /* le */ true)) {
        str_error = "Failed to get lock txid";
        return 1;
    }
    std::vector<unsigned char> lock_script, lock_script_dest;
    if (0 != getScriptLockTxScript(lock_script, swap_info.m_Kal.data(), swap_info.m_Kaf.data())) {
        str_error = "getScriptLockTxScript failed";
        return 1;
    }
    if (0 != getScriptDest(lock_script_dest, lock_script)) {
        str_error = "getScriptDest failed";
        return 1;
    }
    int prevout_n = getTxVout(tx_lock, lock_script_dest);
    if (prevout_n < 0) {
        str_error = "Lock output not found";
        return 1;
    }
    prevout->setVout(prevout_n);

    return 0;
}

/* Return negative int if in error, else number of sigs added
 */
int Interface::signTx(std::vector<unsigned char> &txb, std::map<int, SwapInput> &mprevouts,
                      const std::vector<std::span<const unsigned char>> &vkeys)
{
    int rv, num_added{0};
    auto ptx = getTransaction();
    auto &tx = static_cast<Transaction &>(*ptx);
    // The full form: unsigned, a Particl tx still carries its witness counts.
    rv = tx.from_bytes(txb.data(), txb.size());
    if (rv < 1 || (size_t)rv != txb.size()) {
        LOGE("sign_tx: Failed to load tx %d", rv);
        return -1;
    }

    std::vector<std::vector<unsigned char>> pubkeys, key_hashes;
    for (const auto &vkey : vkeys) {
        if (vkey.size() != 32) {
            LOGE("sign_tx: unexpected key length.");
            return -1;
        }
        std::vector<unsigned char> pubkey, key_hash;
        if (0 != m_context->getPubkey(pubkey, vkey)) {
            LOGE("sign_tx: Failed to get pubkey.");
            return -1;
        }
        key_hash.resize(20);
        if (0 != get_pubkeyid(key_hash.data(), pubkey.data())) {
            LOGE("sign_tx: Failed to get keyid.");
            return -1;
        }
        pubkeys.emplace_back(std::move(pubkey));
        key_hashes.emplace_back(std::move(key_hash));
    }
    SignatureHashes hash_cache;

    // for (const auto &txin : tx.m_vin) {
    for (size_t input_n = 0; input_n < tx.m_vin.size(); input_n++) {
        auto txin = dynamic_cast<Input *>(tx.m_vin[input_n].get());
        const auto it = mprevouts.find(input_n);
        if (it == mprevouts.end()) {
            continue;
        }
        const auto &txout = *static_pointer_cast<btc_base::Output>(it->second.m_output);
        /*
        const auto it = mprevouts.find(txin.m_prevout);
        if (it == mprevouts.end()) {
            continue;
        }
        const auto &txout = it->second;
        */
        std::vector<std::vector<unsigned char>> found_key_ids;
        if (extract_signing_key_ids(found_key_ids, txout.m_script) < 1) {
            continue;
        }
        for (size_t i = 0; i < key_hashes.size(); i++) {
            for (const auto &keyid : found_key_ids) {
                if (keyid.size() != key_hashes[i].size()) {
                    continue;
                }

                if (0 != memcmp(keyid.data(), key_hashes[i].data(), key_hashes[i].size())) {
                    continue;
                }
                std::vector<unsigned char> sig, prev_script;
                if (0 != getSignatureScript(prev_script, txout.m_script)) {
                    LOGE("sign_tx: get_signature_script failed.");
                    return -2;
                }
                if (0 != getTxSignature(sig, hash_cache, vkeys[i], txb, input_n, prev_script,
                                        txout.m_value)) {
                    LOGE("sign_tx: get_tx_signature failed.");
                    return -3;
                }

                if (0 != setInputSignature(*txin, std::move(sig), pubkeys[i])) {
                    LOGE("sign_tx: setInputSignature failed.");
                    return -3;
                }
                num_added++;
                break;
            }
        }
    }

    if (num_added > 0) {
        rv = tx.to_bytes(txb);
        if (rv < 1) {
            LOGE("sign_tx: tx.to_bytes failed.");
            return -3;
        }
    }

    return num_added;
}

int Interface::verifySCLockTx(SwapInfo &swap_info, std::string &str_error)
{
    LOGD("verifySCLockTx");
    auto tx_lock = getTransaction();
    int rv = tx_lock->from_bytes(swap_info.m_lock_tx_a.data(), swap_info.m_lock_tx_a.size());
    if (rv <= 0 || (size_t)rv != swap_info.m_lock_tx_a.size()) {
        str_error = "tx decode failed";
        return 1;
    }

    if (swap_info.m_Kal.size() != 33) {
        str_error = "invalid Kal size";
        return 1;
    }
    if (swap_info.m_Kaf.size() != 33) {
        str_error = "invalid Kaf size";
        return 1;
    }
    std::vector<unsigned char> lock_script_dest;
    rv = getScriptLockTxScript(swap_info.m_lock_tx_a_script, swap_info.m_Kal.data(),
                               swap_info.m_Kaf.data());

    if (rv != 0) {
        str_error = "getScriptLockTxScript failed";
        return 1;
    }
    rv = getScriptDest(lock_script_dest, swap_info.m_lock_tx_a_script);
    if (rv != 0) {
        str_error = "getScriptDest failed";
        return 1;
    }
    if (tx_lock->version() != txVersion()) {
        str_error = "Bad tx version";
        return 1;
    }
    if (tx_lock->locktime() != 0) {
        int chain_height = getChainHeight();
        if (chain_height < 0) {
            str_error = "Unable to get current chain height";
            return 1;
        }
        if (tx_lock->locktime() > (uint32_t)chain_height + 6) {
            str_error = "Bad locktime";
            return 1;
        }
    }

    swap_info.m_lock_a_txo_n = getTxVout(tx_lock.get(), lock_script_dest);
    if (swap_info.m_lock_a_txo_n < 0) {
        str_error = "Lock output not found";
        return 1;
    }

    if (tx_lock->m_vout[swap_info.m_lock_a_txo_n]->value() != swap_info.m_amount_from) {
        str_error =
            strprintf("Incorrect lock output value %d, %d",
                      tx_lock->m_vout[swap_info.m_lock_a_txo_n]->value(), swap_info.m_amount_from);
        return 1;
    }

    return 0;
}

int Interface::verifySCLockTxOutputs(SwapInfo &swap_info,
                                     const std::vector<SwapFeeOutput> &expected_fee_outputs,
                                     const std::vector<SwapInput> &request_outputs,
                                     int64_t lock_fee_rate, std::string &str_error)
{
    LOGD("verifySCLockTxOutputs");
    auto tx_lock = getTransaction();
    int rv = tx_lock->from_bytes(swap_info.m_lock_tx_a.data(), swap_info.m_lock_tx_a.size());
    if (rv <= 0) {
        str_error = "tx decode failed";
        return 1;
    }

    if (swap_info.m_lock_a_txo_n < 0) {
        str_error = "Lock output not set";
        return 1;
    }
    if (swap_info.m_change_script.size() < 1) {
        str_error = "No change script";
        return 1;
    }

    std::vector<bool> fee_matched(expected_fee_outputs.size(), false);
    size_t num_change_outputs{0};
    for (size_t n = 0; n < tx_lock->m_vout.size(); n++) {
        if ((int)n == swap_info.m_lock_a_txo_n) {
            // Script and value already checked by verifySCLockTx
            continue;
        }
        const auto &txout = tx_lock->m_vout[n];
        if (!txout->script()) {
            str_error = strprintf("Lock tx a output %d has no script", n);
            return 1;
        }
        if (*txout->script() == swap_info.m_change_script) {
            // Value is unconstrained, it returns to this node
            num_change_outputs++;
            continue;
        }

        bool found{false};
        for (size_t i = 0; i < expected_fee_outputs.size(); i++) {
            if (fee_matched[i]) {
                continue;
            }
            if (*txout->script() == expected_fee_outputs[i].m_script &&
                txout->value() == expected_fee_outputs[i].m_value) {
                fee_matched[i] = true;
                found = true;
                break;
            }
        }
        if (!found) {
            str_error =
                strprintf("Unexpected lock tx a output %d, value %" PRId64, n, txout->value());
            return 1;
        }
    }

    for (size_t i = 0; i < expected_fee_outputs.size(); i++) {
        if (!fee_matched[i]) {
            str_error = strprintf("Missing fee output %d, value %" PRId64, i,
                                  expected_fee_outputs[i].m_value);
            return 1;
        }
    }
    if (num_change_outputs > 1) {
        str_error = strprintf("Too many change outputs %d", num_change_outputs);
        return 1;
    }

    // Whatever isn't in an output goes to miners. Bounding it stops the
    // counterparty shrinking the change output, or omitting it entirely, and
    // burning this client's value: an absent change output is only acceptable
    // when it would have held dust.
    int64_t total_out{0};
    const int64_t max_money = MaxMoney();
    for (const auto &txout : tx_lock->m_vout) {
        const int64_t value = txout->value();
        if (value < 0 || value > max_money - total_out) {
            str_error = strprintf("Lock tx a output value %" PRId64 " out of range", value);
            return 1;
        }
        total_out += value;
    }

    // The swap request stores every output offered for funding, only those the
    // tx actually spends count towards the input value
    int64_t total_in{0};
    for (const auto &txin : tx_lock->m_vin) {
        bool found{false};
        for (const auto &request_output : request_outputs) {
            if (txin->matchPrevout(request_output.m_outpoint.get())) {
                total_in += request_output.m_output->value();
                found = true;
                break;
            }
        }
        if (!found) {
            str_error = "Lock tx a input not found in swap request outputs";
            return 1;
        }
    }
    if (total_out > total_in) {
        str_error =
            strprintf("Lock tx a outputs %" PRId64 " exceed inputs %" PRId64, total_out, total_in);
        return 1;
    }

    std::vector<std::vector<std::vector<unsigned char>>> dummy_witness_stacks;
    for (size_t i = 0; i < tx_lock->m_vin.size(); i++) {
        std::vector<std::vector<unsigned char>> witness_stack;
        getP2WPKHDummyWitness(witness_stack);
        dummy_witness_stacks.push_back(std::move(witness_stack));
    }
    size_t witness_bytes = getWitnessStackSerialisedLength(dummy_witness_stacks);
    size_t vsize = getTxVSize(tx_lock.get(), 0, witness_bytes);
    int64_t expect_fee = feeForVSize(lock_fee_rate, vsize);

    // Value the counterparty may leave to miners above the expected network
    // fee. Covers the vsize estimate differing by a few bytes from theirs, and
    // lets them drop a change output that would only be dust, with its fee.
    int64_t implicit_fee = total_in - total_out;
    int64_t allowance = dustThreshold();
    if (num_change_outputs == 0) {
        auto change_out = tx_lock->makeOutput();
        *change_out->script() = swap_info.m_change_script;
        allowance += feeForVSize(lock_fee_rate, change_out->get_bytes_size());
    }
    if (implicit_fee > expect_fee + allowance) {
        str_error = strprintf("Lock tx a leaves %" PRId64 " to miners, expected %" PRId64,
                              implicit_fee, expect_fee);
        return 1;
    }

    int64_t min_fee = feeForVSize(minFeeRate(), vsize);
    if (implicit_fee < min_fee) {
        str_error = strprintf("Lock tx a leaves %" PRId64 " to miners, minimum %" PRId64,
                              implicit_fee, min_fee);
        return 1;
    }

    return 0;
}

int Interface::verifySCLockTxInputs(SwapInfo &swap_info,
                                    const std::vector<unsigned char> &utxo_data,
                                    std::string &str_error)
{
    LOGD("verifySCLockTxInputs");
    auto tx_lock = getTransaction();
    int rv = tx_lock->from_bytes(swap_info.m_lock_tx_a.data(), swap_info.m_lock_tx_a.size());
    if (rv <= 0) {
        str_error = "tx decode failed";
        return 1;
    }

    for (const auto &txin : tx_lock->m_vin) {
        // BIP68: a relative lock on an input keeps the tx out of every mempool
        // until it matures, and this side is about to sign it.
        if (!(txin->sequence() & (1u << 31))) {
            str_error = "Lock tx input enables a relative timelock";
            return 1;
        }
    }

    const size_t outpoint_size = getOutpoint()->get_bytes_size();
    if (utxo_data.size() < outpoint_size || utxo_data.size() % outpoint_size != 0) {
        str_error = "Invalid utxo data size";
        return 1;
    }

    const size_t num_utxos = utxo_data.size() / outpoint_size;
    std::vector<std::shared_ptr<bsx::OutPoint>> utxos;
    utxos.reserve(num_utxos);
    for (size_t i = 0; i < num_utxos; ++i) {
        auto outpoint = getOutpoint();
        if ((int)outpoint_size !=
            outpoint->from_bytes(utxo_data.data() + i * outpoint_size, outpoint_size)) {
            str_error = "utxo decode failed";
            return 1;
        }
        utxos.push_back(std::move(outpoint));
    }

    if (tx_lock->m_vin.size() != num_utxos) {
        str_error = strprintf("Input count mismatch %d, %d", tx_lock->m_vin.size(), num_utxos);
        return 1;
    }

    std::vector<bool> utxo_matched(num_utxos, false);
    for (const auto &txin : tx_lock->m_vin) {
        bool found = false;
        for (size_t i = 0; i < num_utxos; ++i) {
            if (utxo_matched[i]) {
                continue;
            }
            if (txin->matchPrevout(utxos[i].get())) {
                utxo_matched[i] = true;
                found = true;
                break;
            }
        }
        if (!found) {
            str_error = "Lock tx input not found in utxo data";
            return 1;
        }
    }

    return 0;
}

int Interface::getLockRefundTxFee(int64_t &fee, int64_t locked_coin,
                                  const std::vector<unsigned char> &tx_lock_refund_bytes,
                                  std::string &str_error) const
{
    // The lock refund tx spends the lock tx output to its own single output
    auto tx_lock_refund = getTransaction();
    if (0 >= tx_lock_refund->from_bytes(tx_lock_refund_bytes.data(), tx_lock_refund_bytes.size())) {
        str_error = "tx_lock_refund decode failed";
        return 1;
    }
    if (tx_lock_refund->m_vout.size() != 1) {
        str_error = "Lock refund tx doesn't have one output";
        return 1;
    }
    fee = locked_coin - tx_lock_refund->m_vout[0]->value();
    if (fee <= 0) {
        str_error = "Zero or negative lock refund tx fee";
        return 1;
    }
    return 0;
}

int Interface::verifyTxFeeOutputs(const std::vector<unsigned char> &tx_data,
                                  const std::vector<SwapFeeOutput> &fee_outputs,
                                  std::string &str_error)
{
    auto tx = getTransaction();
    if (tx->from_bytes(tx_data.data(), tx_data.size()) <= 0) {
        str_error = "tx decode failed";
        return 1;
    }
    std::vector<bool> used(tx->m_vout.size(), false);
    for (size_t i = 0; i < fee_outputs.size(); i++) {
        bool found{false};
        for (size_t n = 0; n < tx->m_vout.size(); n++) {
            const auto &txout = tx->m_vout[n];
            if (used[n] || !txout->script()) {
                continue;
            }
            if (*txout->script() == fee_outputs[i].m_script &&
                txout->value() == fee_outputs[i].m_value) {
                used[n] = true;
                found = true;
                break;
            }
        }
        if (!found) {
            str_error =
                strprintf("Missing fee output %d, value %" PRId64, i, fee_outputs[i].m_value);
            return 1;
        }
    }
    return 0;
}

int Interface::verifySCLockSpendTx(SwapInfo &swap_info,
                                   const std::vector<SwapFeeOutput> &fee_outputs,
                                   std::string &str_error)
{
    LOGD("verifySCLockSpendTx");
    auto tx_lock = getTransaction();
    auto tx_spend = getTransaction();
    int rv = tx_lock->from_bytes(swap_info.m_lock_tx_a.data(), swap_info.m_lock_tx_a.size());
    if (rv <= 0) {
        str_error = "tx decode failed";
        return 1;
    }
    // Expand lock spend tx
    std::vector<unsigned char> lock_script, lock_script_dest;
    if (0 != getScriptLockTxScript(lock_script, swap_info.m_Kal.data(), swap_info.m_Kaf.data())) {
        str_error = "getScriptLockTxScript failed";
        return 1;
    }
    if (0 != getScriptDest(lock_script_dest, lock_script)) {
        str_error = "getScriptDest failed";
        return 1;
    }
    auto prevout = getOutpoint();
    if (0 != tx_lock->getTxid(prevout->txid_data(), /* le */ true)) {
        str_error = "Failed to get lock txid";
        return 1;
    }
    prevout->setVout(getTxVout(tx_lock.get(), lock_script_dest));
    if (prevout->vout() < 0) {
        str_error = "Lock output not found";
        return 1;
    }
    auto txin = tx_spend->makeInput();
    txin->setPrevout(prevout.get());
    tx_spend->m_vin.push_back(std::move(txin));

    auto up_txout = tx_spend->makeOutput();
    rv = up_txout->from_bytes(swap_info.m_lock_tx_spend_a_vout.data(),
                              swap_info.m_lock_tx_spend_a_vout.size());
    if (rv <= 0) {
        str_error = "lock spend tx a vout decode failed";
        return 1;
    }
    const std::vector<unsigned char> payout_script = *up_txout->script();
    tx_spend->m_vout.push_back(std::move(up_txout));
    std::vector<std::vector<unsigned char>> dummy_witness_stack;
    getScriptLockTxDummyWitness(dummy_witness_stack, lock_script);
    const size_t witness_bytes = getWitnessStackSerialisedLength(dummy_witness_stack);
    const size_t payout_vsize = getTxVSize(tx_spend.get(), 0, witness_bytes);
    for (const auto &fee_output : fee_outputs) {
        auto txout = tx_spend->makeOutput();
        txout->setValue(fee_output.m_value);
        *txout->script() = fee_output.m_script;
        tx_spend->m_vout.push_back(std::move(txout));
    }

    rv = tx_spend->to_bytes(swap_info.m_lock_spend_tx_a, false, false);
    if (rv <= 0) {
        str_error = "lock spend tx a encode failed";
        return 1;
    }

    if (swap_info.m_initiating) {
        // if sending the chain a lock tx, spend destination doesn't matter
    } else if (swap_info.m_participating) {
        if (payout_script != swap_info.m_script_to) {
            str_error = "Lock spend payout does not pay the destination";
            return 1;
        }
    } else {
        str_error = "Unknown role in swap";
        return 1;
    }

    // NOTE: The fee shouldn't matter to the swap initiator, as it's paid by the participant
    int64_t redeem_amount = tx_spend->m_vout[0]->value();
    int64_t paid_out{0};
    for (const auto &txout : tx_spend->m_vout) {
        const int64_t value = txout->value();
        if (value < 0 || value > swap_info.m_amount_from - paid_out) {
            str_error = "tx_spend invalid money range";
            return 1;
        }
        paid_out += value;
    }
    int64_t fee_paid = swap_info.m_amount_from - paid_out;

    size_t vsize = getTxVSize(tx_spend.get(), 0, witness_bytes);
    int64_t fee_rate_paid = (fee_paid * 1000) / vsize;

    LOGD("Redeem tx amount, vsize, feerate: %" PRId64 ", %zu, %" PRId64, redeem_amount, vsize,
         fee_rate_paid);

    // Not a fee rate check: the spend tx and the pre-refund tx are RBF conflicts, so
    // the spend tx must pay a fixed amount above whatever the refund tx pays.  Both
    // peers derive the same figure, so anything else is a mismatch.
    int64_t refund_fee;
    if (0 != getLockRefundTxFee(refund_fee, swap_info.m_amount_from, swap_info.m_lock_refund_tx_a,
                                str_error)) {
        return 1;
    }
    const int64_t outputs_vsize = static_cast<int64_t>(vsize - payout_vsize);
    const int64_t expect_fee = refund_fee + ADAPTOR_SIG_LOCK_SPEND_FEE_BUFFER +
                               feeForVSize(swap_info.m_fee_rate_from, outputs_vsize);
    if (fee_paid != expect_fee) {
        str_error =
            strprintf("Bad fee, expected: %" PRId64 ", paid: %" PRId64, expect_fee, fee_paid);
        return 1;
    }

    return 0;
}

int Interface::verifySCLockRefundTx(const SwapInfo &swap_info, std::string &str_error)
{
    LOGD("verifySCLockRefundTx");
    int rv;
    auto tx_lock = getTransaction();
    auto tx_refund = getTransaction();
    rv = tx_lock->from_bytes(swap_info.m_lock_tx_a.data(), swap_info.m_lock_tx_a.size());
    if (rv <= 0) {
        str_error = strprintf("tx_lock decode failed: %d", rv);
        return 1;
    }
    rv = tx_refund->from_bytes(swap_info.m_lock_refund_tx_a.data(),
                               swap_info.m_lock_refund_tx_a.size());
    if (rv <= 0 || (size_t)rv != swap_info.m_lock_refund_tx_a.size()) {
        str_error = strprintf("tx_refund decode failed: %d", rv);
        return 1;
    }
    if (tx_refund->version() != txVersion()) {
        str_error = "Bad tx version";
        return 1;
    }
    if (tx_refund->locktime() != 0) {
        str_error = "Bad locktime";
        return 1;
    }
    if (tx_refund->m_vin.size() != 1) {
        str_error = "tx_refund must have one input";
        return 1;
    }
    if (tx_refund->m_vout.size() != 1) {
        str_error = "tx_refund must have one output";
        return 1;
    }
    uint32_t tx_refund_txi0_sequence = tx_refund->m_vin[0]->sequence();
    uint32_t expected_sequence;
    if (0 != getExpectedSequence(expected_sequence, swap_info.m_lock_type, swap_info.m_lock_time_1,
                                 str_error)) {
        return 1;
    }
    if (tx_refund_txi0_sequence != expected_sequence) {
        str_error = strprintf("Bad input sequence: %d, expected %d", tx_refund_txi0_sequence,
                              expected_sequence);
        return 1;
    }
    std::vector<unsigned char> lock_script, lock_script_script_sig, refund_script,
        refund_script_dest;
    if (0 != getScriptLockTxScript(lock_script, swap_info.m_Kal.data(), swap_info.m_Kaf.data())) {
        str_error = "getScriptLockTxScript failed";
        return 1;
    }
    if (0 != getScriptScriptSig(lock_script_script_sig, lock_script)) {
        str_error = "getScriptScriptSig failed";
        return 1;
    }
    if (!tx_refund->m_vin[0]->matchScript(lock_script_script_sig)) {
        str_error = "Input scriptsig mismatch";
        return 1;
    }
    auto prevout = getOutpoint();
    if (0 != getLockTxOutpoint(prevout.get(), swap_info, tx_lock.get(), str_error)) {
        return 1;
    }
    if (!tx_refund->m_vin[0]->matchPrevout(prevout.get())) {
        str_error = "Input prevout mismatch";
        return 1;
    }

    uint32_t swipe_sequence;
    if (0 != getExpectedSequence(swipe_sequence, swap_info.m_lock_type, swap_info.m_lock_time_2,
                                 str_error)) {
        return 1;
    }
    if (0 != getScriptLockRefundTxScript(refund_script, swap_info.m_Kal.data(),
                                         swap_info.m_Kaf.data(), swipe_sequence)) {
        str_error = "getScriptLockRefundTxScript failed";
        return 1;
    }
    if (0 != getScriptDest(refund_script_dest, refund_script)) {
        str_error = "getScriptDest refund_script failed";
        return 1;
    }
    int refund_tx_n = getTxVout(tx_refund.get(), refund_script_dest);
    if (0 != refund_tx_n) {
        str_error = "Output not found in tx";
        return 1;
    }
    int64_t refund_amount = tx_refund->m_vout[refund_tx_n]->value();
    if (!moneyRange(refund_amount, swap_info.m_amount_from)) {
        str_error = "tx_refund invalid money range";
        return 1;
    }
    int64_t fee_paid = swap_info.m_amount_from - refund_amount;

    std::vector<std::vector<unsigned char>> dummy_witness_stack;
    getScriptLockTxDummyWitness(dummy_witness_stack, lock_script);

    size_t witness_bytes = getWitnessStackSerialisedLength(dummy_witness_stack);
    size_t vsize = getTxVSize((bsx::Transaction *)tx_refund.get(), 0, witness_bytes);
    int64_t fee_rate_paid = (fee_paid * 1000) / vsize;

    LOGD("Refund tx amount, vsize, feerate: %" PRId64 ", %zu, %" PRId64, refund_amount, vsize,
         fee_rate_paid);

    if (!compareFeeRate(fee_rate_paid, swap_info.m_fee_rate_from)) {
        str_error = strprintf("Bad fee rate, expected: %d, actual %d", swap_info.m_fee_rate_from,
                              fee_rate_paid);
        return 1;
    }

    const std::vector<unsigned char> *psig;
    const unsigned char *pK;
    if (swap_info.m_initiating) {
        psig = &swap_info.m_lock_tx_refund_a_sig_f;
        pK = swap_info.m_Kaf.data();
    } else if (swap_info.m_participating) {
        psig = &swap_info.m_lock_tx_refund_a_sig_l;
        pK = swap_info.m_Kal.data();
    } else {
        str_error = "Unknown role in swap";
        return 1;
    }
    // Absent only on a bridged leader's setup, which tryProcessSwapSetup enforces.
    if (swap_info.m_initiating && psig->empty()) {
        return 0;
    }
    rv = verifyTxSignature(swap_info.m_lock_refund_tx_a, *psig, pK, 0, lock_script,
                           swap_info.m_amount_from);
    if (rv != 0) {
        str_error =
            strprintf("lock refund tx a signature %c invalid", swap_info.m_initiating ? 'F' : 'L');
        return 1;
    }

    return 0;
}

int Interface::verifySCLockRefundSpendTx(const SwapInfo &swap_info, std::string &str_error)
{
    LOGD("verifySCLockRefundSpendTx");
    int rv;
    auto tx_refund = getTransaction();
    auto tx_refund_spend = getTransaction();

    if (0 >= (rv = tx_refund->from_bytes(swap_info.m_lock_refund_tx_a.data(),
                                         swap_info.m_lock_refund_tx_a.size()))) {
        str_error = strprintf("tx_refund decode failed: %d", rv);
        return 1;
    }
    rv = tx_refund_spend->from_bytes(swap_info.m_lock_refund_spend_tx_a.data(),
                                     swap_info.m_lock_refund_spend_tx_a.size());
    if (rv <= 0 || (size_t)rv != swap_info.m_lock_refund_spend_tx_a.size()) {
        str_error = strprintf("tx_refund_spend decode failed: %d", rv);
        return 1;
    }

    if (tx_refund_spend->version() != txVersion()) {
        str_error = "Bad tx version";
        return 1;
    }
    if (tx_refund_spend->locktime() != 0) {
        str_error = "Bad locktime";
        return 1;
    }
    if (tx_refund_spend->m_vin.size() != 1) {
        str_error = "tx_refund_spend must have one input";
        return 1;
    }
    if (tx_refund_spend->m_vin[0]->sequence() != 1) {
        str_error = "Bad input sequence";
        return 1;
    }
    uint32_t tx_refund_sequence;
    if (0 != getExpectedSequence(tx_refund_sequence, swap_info.m_lock_type, swap_info.m_lock_time_2,
                                 str_error)) {
        return 1;
    }
    std::vector<unsigned char> refund_script, refund_script_script_sig;
    if (0 != getScriptLockRefundTxScript(refund_script, swap_info.m_Kal.data(),
                                         swap_info.m_Kaf.data(), tx_refund_sequence)) {
        str_error = "getScriptLockRefundTxScript failed";
        return 1;
    }
    if (0 != getScriptScriptSig(refund_script_script_sig, refund_script)) {
        str_error = "getScriptScriptSig failed";
        return 1;
    }
    if (!tx_refund_spend->m_vin[0]->matchScript(refund_script_script_sig)) {
        str_error = "Input scriptsig mismatch";
        return 1;
    }
    auto prevout = getOutpoint();
    if (0 != tx_refund->getTxid(prevout->txid_data(), /* le */ true)) {
        str_error = "Failed to get lock refund txid";
        return 1;
    }
    prevout->setVout(0);
    if (!tx_refund_spend->m_vin[0]->matchPrevout(prevout.get())) {
        str_error = "Input prevout mismatch";
        return 1;
    }

    if (tx_refund->m_vout.size() != 1) {
        str_error = "tx_refund must have one output";
        return 1;
    }
    if (tx_refund_spend->m_vout.size() != 1) {
        str_error = "tx_refund_spend must have one output";
        return 1;
    }

    if (swap_info.m_initiating) {
        int refund_spend_txo_n = getTxVout(tx_refund_spend.get(), swap_info.m_change_script);
        if (refund_spend_txo_n < 0) {
            str_error = "tx_refund_spend txo script mismatch";
            return 1;
        }
    } else if (swap_info.m_participating) {
        // refund dest does not affect follower
    } else {
        str_error = "Unknown role in swap";
        return 1;
    }

    int64_t tx_refund_value = tx_refund->m_vout[0]->value();
    int64_t tx_refund_spend_value = tx_refund_spend->m_vout[0]->value();
    if (!moneyRange(tx_refund_spend_value, tx_refund_value)) {
        str_error = "tx_refund_spend invalid money range";
        return 1;
    }
    int64_t fee_paid = tx_refund_value - tx_refund_spend_value;

    std::vector<std::vector<unsigned char>> dummy_witness_stack;
    getScriptLockRefundTxDummyWitness(dummy_witness_stack, refund_script);

    size_t witness_bytes = getWitnessStackSerialisedLength(dummy_witness_stack);
    size_t vsize = getTxVSize((bsx::Transaction *)tx_refund_spend.get(), 0, witness_bytes);
    int64_t fee_rate_paid = (fee_paid * 1000) / vsize;

    LOGD("Refund spend tx amount, vsize, feerate: %" PRId64 ", %zu, %" PRId64,
         tx_refund_spend_value, vsize, fee_rate_paid);

    if (!compareFeeRate(fee_rate_paid, swap_info.m_fee_rate_from)) {
        str_error = strprintf("Bad fee rate, expected: %d, actual %d", swap_info.m_fee_rate_from,
                              fee_rate_paid);
        return 1;
    }

    if (swap_info.m_Kaf.size() != 33) {
        str_error = "Pubkey Kaf invalid size";
        return 1;
    }
    if (swap_info.m_Kbl_a.size() != 33) {
        str_error = "Pubkey Kbf_a invalid size";
        return 1;
    }
    if (swap_info.m_initiating && !swap_info.m_lock_tx_refund_spend_a_otves_f.empty()) {
        rv = verifyTxOtVES(swap_info.m_lock_refund_spend_tx_a,
                           swap_info.m_lock_tx_refund_spend_a_otves_f, swap_info.m_Kaf.data(),
                           swap_info.m_Kbl_a.data(), 0, refund_script, tx_refund_value);
        if (rv != 0) {
            str_error = "lock refund spend tx otves invalid";
            return 1;
        }
    }
    return 0;
}

int Interface::extractTxSig(std::vector<unsigned char> &out, size_t witness_element,
                            const std::vector<unsigned char> &tx_data, std::string &str_error)
{
    auto tx = getTransaction();
    int rv;
    if (0 >= (rv = tx->from_bytes(tx_data.data(), tx_data.size()))) {
        str_error = "load tx failed";
        return 1;
    }

    if (tx->m_vin.size() != 1) {
        str_error = strprintf("Unexpected input size %d", tx->m_vin.size());
        return 1;
    }
    std::vector<std::vector<unsigned char>> script_witness;
    tx->m_vin[0]->getWitnessData(script_witness);

    if (script_witness.size() <= witness_element) {
        str_error = strprintf("Witness data is not set for element %d", witness_element);
        return 1;
    }
    out = script_witness[witness_element];
    return 0;
}

int Interface::setSCLockSpendTxSig(SwapTx &stx, const SwapInfo &swap_info,
                                   std::span<const unsigned char> ka,
                                   std::span<const unsigned char> kb, std::string &str_error) const
{
    auto tx = getTransaction();
    int rv;
    if (0 >= (rv = tx->from_bytes(swap_info.m_lock_spend_tx_a.data(),
                                  swap_info.m_lock_spend_tx_a.size(), /* allow_witness */ false))) {
        str_error = "load tx failed";
        return 1;
    }
    if (tx->m_vin.size() != 1) {
        str_error = strprintf("Unexpected input size %d", tx->m_vin.size());
        return 1;
    }

    std::vector<unsigned char> sig_l, sig_f;
    rv = decryptOtVES(sig_l, kb.data(), swap_info.m_lock_tx_spend_a_otves_l);
    if (rv != 0) {
        str_error = strprintf("decryptOtVES failed %d", rv);
        return 1;
    }
    sig_l.push_back(SIGHASH_ALL);

    SignatureHashes hash_cache;
    if (0 != getTxSignature(sig_f, hash_cache, ka, swap_info.m_lock_spend_tx_a, 0,
                            swap_info.m_lock_tx_a_script, swap_info.m_amount_from)) {
        str_error = "get_tx_signature failed";
        return 1;
    }

    std::vector<std::vector<unsigned char>> script_witness = {
        {}, sig_l, sig_f, swap_info.m_lock_tx_a_script};
    tx->m_vin[0]->setWitnessData(script_witness);
    stx.m_txid.resize(32);
    if (0 != (rv = tx->getTxid(stx.m_txid.data()))) {
        str_error = "getTxid failed";
        return 1;
    }
    if (0 >= (rv = tx->to_bytes(stx.m_tx_data))) {
        str_error = "serialise tx failed";
        return 1;
    }

    return 0;
}

int Interface::setSCLockRefundTxSig(std::vector<unsigned char> &out, const SwapInfo &swap_info,
                                    std::string &str_error) const
{
    auto tx = getTransaction();
    int rv;
    if (0 >= (rv = tx->from_bytes(swap_info.m_lock_refund_tx_a.data(),
                                  swap_info.m_lock_refund_tx_a.size()))) {
        str_error = "load tx failed";
        return 1;
    }
    if (tx->m_vin.size() != 1) {
        str_error = strprintf("Unexpected input size %d", tx->m_vin.size());
        return 1;
    }

    std::vector<std::vector<unsigned char>> script_witness = {{},
                                                              swap_info.m_lock_tx_refund_a_sig_l,
                                                              swap_info.m_lock_tx_refund_a_sig_f,
                                                              swap_info.m_lock_tx_a_script};
    tx->m_vin[0]->setWitnessData(script_witness);

    if (0 >= (rv = tx->to_bytes(out))) {
        str_error = "serialise tx failed";
        return 1;
    }
    return 0;
}

int Interface::setSCLockRefundSpendTxSig(std::vector<unsigned char> &out, const SwapInfo &swap_info,
                                         std::span<const unsigned char> ka,
                                         std::span<const unsigned char> kb,
                                         std::string &str_error) const
{
    auto tx_refund = getTransaction();
    auto tx = getTransaction();

    int rv;
    if (0 >= (rv = tx->from_bytes(swap_info.m_lock_refund_spend_tx_a.data(),
                                  swap_info.m_lock_refund_spend_tx_a.size()))) {
        str_error = "load tx_refund_spend failed";
        return 1;
    }
    if (0 >= (rv = tx_refund->from_bytes(swap_info.m_lock_refund_tx_a.data(),
                                         swap_info.m_lock_refund_tx_a.size()))) {
        str_error = "load tx_refund failed";
        return 1;
    }
    if (tx_refund->m_vout.size() < 1) {
        str_error = strprintf("Unexpected tx_refund outputs size %d", tx_refund->m_vout.size());
        return 1;
    }
    int64_t tx_refund_value = tx_refund->m_vout[0]->value();
    if (tx->m_vin.size() != 1) {
        str_error = strprintf("Unexpected input size %d", tx->m_vin.size());
        return 1;
    }

    std::vector<unsigned char> sig_l, sig_f;
    rv = decryptOtVES(sig_f, kb.data(), swap_info.m_lock_tx_refund_spend_a_otves_f);
    if (rv != 0) {
        str_error = strprintf("decryptOtVES failed %d", rv);
        return 1;
    }
    sig_f.push_back(SIGHASH_ALL);

    SignatureHashes hash_cache;
    std::vector<unsigned char> refund_script;
    uint32_t tx_refund_sequence;
    if (0 != getExpectedSequence(tx_refund_sequence, swap_info.m_lock_type, swap_info.m_lock_time_2,
                                 str_error)) {
        return 1;
    }
    if (0 != getScriptLockRefundTxScript(refund_script, swap_info.m_Kal.data(),
                                         swap_info.m_Kaf.data(), tx_refund_sequence)) {
        str_error = "getScriptLockRefundTxScript failed";
        return 1;
    }
    if (0 != getTxSignature(sig_l, hash_cache, ka, swap_info.m_lock_refund_spend_tx_a, 0,
                            refund_script, tx_refund_value)) {
        str_error = "get_tx_signature failed";
        return 1;
    }

    std::vector<std::vector<unsigned char>> script_witness = {{}, sig_l, sig_f, {1}, refund_script};
    tx->m_vin[0]->setWitnessData(script_witness);

    if (0 >= (rv = tx->to_bytes(out))) {
        str_error = "serialise tx failed";
        return 1;
    }

    return 0;
}

int Interface::createALockRefundSwipeTx(SwapTx &stx_lock_a_refund_swipe, const SwapInfo &swap_info,
                                        std::span<const unsigned char> ka,
                                        const std::vector<unsigned char> &script_to,
                                        std::string &str_error)
{
    LOGD("createALockRefundSwipeTx");

    auto tx_refund = getTransaction();
    auto tx_swipe = getTransaction();

    int rv;
    if (0 >= (rv = tx_refund->from_bytes(swap_info.m_lock_refund_tx_a.data(),
                                         swap_info.m_lock_refund_tx_a.size()))) {
        str_error = "load tx_refund failed";
        return 1;
    }
    if (tx_refund->m_vin.size() != 1) {
        str_error = strprintf("Unexpected tx_refund vin size %d", tx_refund->m_vin.size());
        return 1;
    }
    if (tx_refund->m_vout.size() != 1) {
        str_error = strprintf("Unexpected tx_refund vout size %d", tx_refund->m_vout.size());
        return 1;
    }

    SignatureHashes hash_cache;
    std::vector<unsigned char> refund_script, sig_f;
    uint32_t tx_refund_sequence;
    if (0 != getExpectedSequence(tx_refund_sequence, swap_info.m_lock_type, swap_info.m_lock_time_2,
                                 str_error)) {
        return 1;
    }
    if (0 != getScriptLockRefundTxScript(refund_script, swap_info.m_Kal.data(),
                                         swap_info.m_Kaf.data(), tx_refund_sequence)) {
        str_error = "getScriptLockRefundTxScript failed";
        return 1;
    }

    std::vector<unsigned char> txid_refund(32);
    auto txin = tx_swipe->makeInput();
    if (0 != tx_refund->getTxid(txid_refund.data())) {
        str_error = "Failed to get lock refund txid";
        return 1;
    }
    if (0 != txin->setPrevout(txid_refund, 0)) {
        str_error = "setPrevout failed";
        return 1;
    }
    txin->setSequence(tx_refund_sequence);
    tx_swipe->m_vin.push_back(std::move(txin));

    int64_t refund_value = tx_refund->m_vout[0]->value();
    auto txout = tx_swipe->makeOutput();
    txout->setValue(refund_value);
    *txout->script() = script_to;

    tx_swipe->m_vout.push_back(std::move(txout));

    std::vector<std::vector<unsigned char>> dummy_witness_stack;
    getScriptLockRefundSwipeTxDummyWitness(dummy_witness_stack, refund_script);

    size_t witness_bytes = getWitnessStackSerialisedLength(dummy_witness_stack);
    size_t vsize = getTxVSize(tx_swipe.get(), 0, witness_bytes);
    int64_t tx_fee = feeForVSize(swap_info.m_fee_rate_from, vsize);
    tx_swipe->m_vout[0]->setValue(refund_value - tx_fee);

    LOGD("createALockRefundSwipeTx fee_rate, vsize, fee: %" PRId64 ", %zu, %" PRId64,
         swap_info.m_fee_rate_from, vsize, tx_fee);

    if (0 >= (rv = tx_swipe->to_bytes(stx_lock_a_refund_swipe.m_tx_data, /* append */ false,
                                      /* with_witness */ false))) {
        str_error = "serialise tx failed";
        return 1;
    }
    if (0 != getTxSignature(sig_f, hash_cache, ka, stx_lock_a_refund_swipe.m_tx_data, 0,
                            refund_script, refund_value)) {
        str_error = "get_tx_signature failed";
        return 1;
    }

    std::vector<std::vector<unsigned char>> script_witness = {sig_f, {}, refund_script};
    tx_swipe->m_vin[0]->setWitnessData(script_witness);

    if (0 >= (rv = tx_swipe->to_bytes(stx_lock_a_refund_swipe.m_tx_data))) {
        str_error = "serialise tx failed";
        return 1;
    }

    stx_lock_a_refund_swipe.m_swap_id = swap_info.m_swap_id;
    stx_lock_a_refund_swipe.m_coin_type = coinType();
    stx_lock_a_refund_swipe.m_tx_type = TxTypes::A_LOCK_REFUND_SWIPE;
    // The destination output is always vout 0; the optional mercy output is
    // appended after it.
    stx_lock_a_refund_swipe.m_txout_n = 0;
    stx_lock_a_refund_swipe.m_txout_script = script_to;
    stx_lock_a_refund_swipe.m_txout_value = tx_swipe->m_vout[0]->value();
    stx_lock_a_refund_swipe.m_txid.resize(32);
    rv = tx_swipe->getTxid(stx_lock_a_refund_swipe.m_txid.data());
    if (rv != 0) {
        throw std::runtime_error("getTxid failed");
    }

    return 0;
}

int Interface::createBLockSpendTx(SwapTx &stx_lock_b_spend, const SwapInfo &swap_info,
                                  const SwapTx &lock_b_tx,
                                  const std::vector<std::span<const unsigned char>> &vkeys,
                                  std::string &str_error, bool refund,
                                  const std::vector<SwapFeeOutput> &fee_outputs)
{
    LOGD("createBLockSpendTx%s", refund ? " refund" : "");
    auto tx = getTransaction();

    if (lock_b_tx.m_txout_n < 0) {
        str_error = "Lock tx b output index not set";
        return 1;
    }
    auto txin = tx->makeInput();
    int rv = txin->setPrevout(lock_b_tx.m_txid, lock_b_tx.m_txout_n);
    if (rv != 0) {
        str_error = "setPrevout failed";
        return rv;
    }
    tx->m_vin.push_back(std::move(txin));

    auto txout = tx->makeOutput();

    txout->setValue(lock_b_tx.m_txout_value);
    std::vector<unsigned char> *pscript = txout->script();

    // A leader always pays its chain B payout, a mercy recovery included; m_change_script is chain from
    if (!refund || swap_info.m_initiating) {
        *pscript = swap_info.m_script_to;
    } else if (swap_info.m_change_as_given) {
        *pscript = swap_info.m_change_script;
    } else if (0 != convertScriptForThisChain(*pscript, swap_info.m_change_script)) {
        str_error = "createBLockSpendTx: destination script not for this chain";
        return 1;
    }

    tx->m_vout.push_back(std::move(txout));
    int64_t fees_total{0};
    for (const auto &fee_output : fee_outputs) {
        auto fee_txout = tx->makeOutput();
        fee_txout->setValue(fee_output.m_value);
        *fee_txout->script() = fee_output.m_script;
        tx->m_vout.push_back(std::move(fee_txout));
        fees_total += fee_output.m_value;
    }

    std::vector<std::vector<unsigned char>> dummy_witness_stack;
    getP2WPKHDummyWitness(dummy_witness_stack);

    size_t witness_bytes = getWitnessStackSerialisedLength(dummy_witness_stack);
    size_t vsize = getTxVSize(tx.get(), 0, witness_bytes);
    int64_t tx_fee = feeForVSize(swap_info.m_fee_rate_to, vsize);
    const int64_t payout = lock_b_tx.m_txout_value - tx_fee - fees_total;
    tx->m_vout[0]->setValue(payout);

    LOGD("createBLockSpendTx fee_rate, vsize, fee: %" PRId64 ", %zu, %" PRId64,
         swap_info.m_fee_rate_to, vsize, tx_fee);

    std::vector<unsigned char> txb, sig, Kbs, prev_script;
    secure_bytes kbs;
    if (vkeys.size() < 2) {
        str_error = "Less than two keys provided";
        return 1;
    }
    rv = sumKeys(kbs, vkeys[0], vkeys[1]);
    if (rv != 0) {
        str_error = "sumKeys failed";
        return 1;
    }

    SignatureHashes hash_cache;
    rv = tx->to_bytes(txb, false, false);
    if (rv < 0) {
        str_error = "tx to_bytes failed";
        return 1;
    }

    if (0 != getSignatureScript(prev_script, lock_b_tx.m_txout_script)) {
        str_error = "createBLockSpendTx: get_signature_script failed";
        return 1;
    }
    if (0 != getTxSignature(sig, hash_cache, kbs, txb, 0, prev_script, lock_b_tx.m_txout_value)) {
        str_error = "createBLockSpendTx: get_tx_signature failed";
        return 1;
    }
    if (0 != getPubkey(Kbs, kbs)) {
        str_error = "Failed to get Kbs pubkey";
        return 1;
    }

    if (0 != setBLockSpendSignature(*tx->m_vin[0], sig, Kbs)) {
        str_error = "createBLockSpendTx: setBLockSpendSignature failed";
        return 1;
    }

    stx_lock_b_spend.m_swap_id = swap_info.m_swap_id;
    stx_lock_b_spend.m_coin_type = coinType();
    stx_lock_b_spend.m_tx_type = refund ? TxTypes::B_LOCK_REFUND : TxTypes::B_LOCK_SPEND;
    stx_lock_b_spend.m_txout_n = 0;
    stx_lock_b_spend.m_txout_value = payout;
    stx_lock_b_spend.m_txout_script = *tx->m_vout[0]->script();
    stx_lock_b_spend.m_txid.resize(32);
    rv = tx->getTxid(stx_lock_b_spend.m_txid.data());
    if (rv != 0) {
        str_error = strprintf("getTxid failed %d", rv);
        return 1;
    }

    rv = tx->to_bytes(stx_lock_b_spend.m_tx_data, false, true);
    if (rv < 0) {
        str_error = strprintf("signed tx to_bytes failed %d", rv);
        return 1;
    }

    return 0;
}

bool Interface::checkProofOfWork(uint256 block_hash, int nbits) const
{
    bool negative, overflow;
    arith_uint256 bn_target;

    bn_target.SetCompact(nbits, &negative, &overflow);

    // Check range
    if (negative || bn_target == 0 || overflow ||
        bn_target > UintToArith256(m_chain_params->m_pow_limit)) {
        return false;
    }

    // Check proof of work matches claimed amount
    if (UintToArith256(block_hash) > bn_target) {
        return false;
    }

    return true;
}

bool Interface::dissentCarriesWork(int height, std::shared_ptr<bsx::BlockHeader> header,
                                   const bsx::BlockHeader &contradicted) const
{
    if (!checkBlockHeader(height, header)) {
        return false;
    }
    bool negative, overflow;
    arith_uint256 target, contradicted_target;
    target.SetCompact(header->getBits(), &negative, &overflow);
    if (negative || overflow || target == 0) {
        return false;
    }
    contradicted_target.SetCompact(contradicted.getBits(), &negative, &overflow);
    return !negative && !overflow && target <= contradicted_target;
}

bool Interface::checkBlockHeader(int height, std::shared_ptr<bsx::BlockHeader> header) const
{
    uint256 block_hash = header->getHash();

    return checkProofOfWork(block_hash, header->getBits());
}

uint32_t Interface::calculateNextWorkRequired(uint32_t last_bits, int64_t last_time,
                                              int64_t first_time) const
{
    const ChainParams &params = *m_chain_params;
    if (params.m_pow_no_retargeting) {
        return last_bits;
    }
    int64_t actual_timespan = last_time - first_time;
    actual_timespan = std::max(actual_timespan, params.m_pow_target_timespan / 4);
    actual_timespan = std::min(actual_timespan, params.m_pow_target_timespan * 4);

    const arith_uint256 pow_limit = UintToArith256(params.m_pow_limit);
    arith_uint256 target;
    target.SetCompact(last_bits);
    const bool shift = retargetShiftsNearLimit() && target.bits() > pow_limit.bits() - 1;
    if (shift) {
        target >>= 1;
    }
    target *= actual_timespan;
    target /= params.m_pow_target_timespan;
    if (shift) {
        target <<= 1;
    }
    if (target > pow_limit) {
        target = pow_limit;
    }
    return target.GetCompact();
}

int Interface::retargetLookback(int height) const { return m_chain_params->retargetInterval() - 1; }

int Interface::nextWorkRequired(uint32_t &bits, const BlockIndex &prev, int64_t block_time) const
{
    const ChainParams &params = *m_chain_params;
    const int interval = params.retargetInterval();
    if (interval <= 0 || !prev.m_header) {
        return 1;
    }
    const uint32_t prev_bits = prev.m_header->getBits();
    if (params.m_pow_no_retargeting) {
        bits = prev_bits;
        return 0;
    }
    const int height = prev.m_height + 1;
    if (height % interval != 0) {
        if (!params.m_pow_allow_min_difficulty_blocks) {
            bits = prev_bits;
            return 0;
        }
        const uint32_t limit_bits = UintToArith256(params.m_pow_limit).GetCompact();
        if (block_time > prev.getBlockTime() + params.m_pow_target_spacing * 2) {
            bits = limit_bits;
            return 0;
        }
        const BlockIndex *pindex = &prev;
        while (pindex->m_prev && pindex->m_height % interval != 0 &&
               pindex->m_header->getBits() == limit_bits) {
            pindex = pindex->m_prev;
        }
        if (pindex->m_height % interval != 0 && pindex->m_header->getBits() == limit_bits) {
            return 1;
        }
        bits = pindex->m_header->getBits();
        return 0;
    }

    const BlockIndex *first = &prev;
    for (int i = 0; first && i < retargetLookback(height); i++) {
        first = first->m_prev;
    }
    if (!first) {
        return 1;
    }
    bits = calculateNextWorkRequired(prev_bits, prev.getBlockTime(), first->getBlockTime());
    return 0;
}

static int64_t medianTimePast(const BlockIndex &prev)
{
    const size_t window{11};
    std::vector<int64_t> times;
    for (const BlockIndex *pindex = &prev; pindex && times.size() < window;
         pindex = pindex->m_prev) {
        times.push_back(pindex->getBlockTime());
    }
    if (times.size() < window) {
        return -1;
    }
    std::sort(times.begin(), times.end());
    return times[window / 2];
}

bool Interface::checkBlockHeaderContext(const BlockIndex &prev,
                                        std::shared_ptr<bsx::BlockHeader> header) const
{
    const int height = prev.m_height + 1;
    const int64_t block_time = header->getBlockTime();
    const int64_t median_time_past = medianTimePast(prev);
    if (median_time_past >= 0 && block_time <= median_time_past) {
        LOGE("%s block %d: time %" PRId64 " not after median time past %" PRId64, coinTicker(),
             height, block_time, median_time_past);
        return false;
    }
    uint32_t required_bits{0};
    if (0 != nextWorkRequired(required_bits, prev, block_time)) {
        LOGE("%s block %d: the ancestors its bits depend on are not held", coinTicker(), height);
        return false;
    }
    if (header->getBits() != required_bits) {
        LOGE("%s block %d: bits %08x, required %08x", coinTicker(), height, header->getBits(),
             required_bits);
        return false;
    }
    return true;
}

int64_t Interface::dustThreshold() const
{
    // A p2wpkh output, the shape the module's own change takes
    std::vector<unsigned char> p2wpkh(22, 0);
    p2wpkh[1] = 20;
    return std::max<int64_t>(CoinInterface::dustThreshold(), outputDustThreshold(p2wpkh));
}

int64_t Interface::outputDustThreshold(const std::vector<unsigned char> &script) const
{
    if (!script.empty() && script[0] == OP_RETURN) {
        return 0;
    }
    const size_t len = script.size();
    const bool witness = len >= 4 && len <= 42 &&
                         (script[0] == OP_0 || (script[0] >= OP_1 && script[0] <= OP_16)) &&
                         static_cast<size_t>(script[1]) + 2 == len;
    const int64_t input_size =
        witness ? 32 + 4 + 1 + 107 / witnessScaleFactor() + 4 : 32 + 4 + 1 + 107 + 4;
    const int64_t size = 8 + (len < 253 ? 1 : 3) + static_cast<int64_t>(len) + input_size;
    const int64_t fee = feeForVSize(dustRelayFee(), size);
    return fee == 0 && dustRelayFee() > 0 ? 1 : fee;
}

} // namespace btc_base
} // namespace bsx
