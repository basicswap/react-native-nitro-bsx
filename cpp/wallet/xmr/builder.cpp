/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "wallet/xmr/builder.h"

#include "support/cleanse.h"
#include "util/log.h"
#include "wallet/xmr/fee.h"

#include "crypto/crypto.h"
#include "cryptonote_config.h"
extern "C" {
#include "crypto/keccak.h"
}
#include "device/device_default.hpp"
#include "ringct/rctOps.h"
#include "ringct/rctSigs.h"
#include "serialization/binary_archive.h"

#include <algorithm>
#include <cstring>
#include <sstream>

namespace bsx {
namespace xmr {

namespace {

constexpr uint64_t UPPER_TX_WEIGHT_LIMIT =
    CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5 / 2 - CRYPTONOTE_COINBASE_BLOB_RESERVED_SIZE;
constexpr size_t FEE_TRIES = 10;
constexpr uint8_t TX_EXTRA_TAG_PUBKEY = 0x01;
constexpr uint8_t TX_EXTRA_NONCE = 0x02;
constexpr uint8_t TX_EXTRA_TAG_ADDITIONAL_PUBKEYS = 0x04;
constexpr uint8_t TX_EXTRA_NONCE_ENCRYPTED_PAYMENT_ID = 0x01;

struct Address {
    crypto::public_key spend;
    crypto::public_key view;
    bool is_subaddress{false};
    bool operator==(const Address &o) const { return spend == o.spend && view == o.view; }
};

struct Destination {
    Address addr;
    uint64_t amount{0};
};

struct InputContext {
    crypto::secret_key sec;
    crypto::key_image image;
    size_t source{0};
};

void reverseKey(crypto::secret_key &out, std::span<const unsigned char> key)
{
    for (size_t i = 0; i < 32; ++i) {
        out.data[i] = key[31 - i];
    }
}

int toAddress(Address &addr, const std::vector<unsigned char> &dest)
{
    if (dest.size() != DEST_SIZE ||
        (dest[0] != DestKinds::STANDARD && dest[0] != DestKinds::SUBADDRESS)) {
        return 1;
    }
    memcpy(addr.spend.data, &dest[1], 32);
    memcpy(addr.view.data, &dest[33], 32);
    addr.is_subaddress = dest[0] == DestKinds::SUBADDRESS;
    return crypto::check_key(addr.spend) && crypto::check_key(addr.view) ? 0 : 1;
}

// account_base::generate's keys, of which only the address is kept.
Address dummyAddress()
{
    Address addr;
    crypto::secret_key spend, second, view;
    crypto::generate_keys(addr.spend, spend);
    keccak((const uint8_t *)spend.data, sizeof(spend.data), (uint8_t *)second.data,
           sizeof(second.data));
    crypto::generate_keys(addr.view, view, second, true);
    return addr;
}

void classifyAddresses(const std::vector<Destination> &destinations, const Address &change_addr,
                       size_t &num_stdaddresses, size_t &num_subaddresses,
                       Address &single_dest_subaddress)
{
    num_stdaddresses = 0;
    num_subaddresses = 0;
    std::vector<Address> unique_dst_addresses;
    for (const Destination &dst_entr : destinations) {
        if (dst_entr.addr == change_addr) {
            continue;
        }
        if (std::find(unique_dst_addresses.begin(), unique_dst_addresses.end(), dst_entr.addr) ==
            unique_dst_addresses.end()) {
            unique_dst_addresses.push_back(dst_entr.addr);
            if (dst_entr.addr.is_subaddress) {
                ++num_subaddresses;
                single_dest_subaddress = dst_entr.addr;
            } else {
                ++num_stdaddresses;
            }
        }
    }
}

bool destinationViewKeyPub(crypto::public_key &view_key_pub,
                           const std::vector<Destination> &destinations, const Address &change_addr)
{
    Address addr{crypto::null_pkey, crypto::null_pkey};
    size_t count = 0;
    for (const auto &i : destinations) {
        if (i.amount == 0 || i.addr == change_addr || i.addr == addr) {
            continue;
        }
        if (count > 0) {
            return false;
        }
        addr = i.addr;
        ++count;
    }
    view_key_pub = count == 0 ? change_addr.view : addr.view;
    return true;
}

void pushVarint(std::vector<unsigned char> &out, uint64_t v)
{
    while (v >= 0x80) {
        out.push_back((unsigned char)((v & 0x7f) | 0x80));
        v >>= 7;
    }
    out.push_back((unsigned char)v);
}

// construct_tx_with_tx_key, with transfer_selected_rct's change or dummy output.
int constructTx(BuiltTx &built, const Interface &ci, const crypto::secret_key &view_secret,
                const Address &main_addr, const std::vector<SpendSource> &sources,
                const std::vector<Destination> &dsts, uint64_t fee)
{
    built = BuiltTx();
    uint64_t amount = 0;
    for (const auto &dst : dsts) {
        amount += dst.amount;
        if (dst.amount == 0 || amount < dst.amount) {
            LOGE("constructTx: a zero amount");
            return 1;
        }
    }
    if (sources.empty() || dsts.empty()) {
        LOGE("constructTx: nothing to spend or nothing to pay");
        return 1;
    }
    const uint64_t needed_money = fee + amount;
    uint64_t found_money = 0;
    for (const auto &src : sources) {
        found_money += src.owned.amount;
        if (found_money < src.owned.amount) {
            return 1;
        }
    }
    if (needed_money < amount || found_money < needed_money) {
        LOGE("constructTx: %llu found, %llu needed", (unsigned long long)found_money,
             (unsigned long long)needed_money);
        return 1;
    }

    std::vector<Destination> destinations = dsts;
    Destination change_dts;
    change_dts.addr = {crypto::null_pkey, crypto::null_pkey};
    change_dts.amount = found_money - needed_money;
    if (change_dts.amount == 0) {
        if (destinations.size() == 1) {
            change_dts.addr = dummyAddress();
            destinations.push_back(change_dts);
        }
    } else {
        change_dts.addr = main_addr;
        destinations.push_back(change_dts);
    }
    const Address &change_addr = change_dts.addr;

    crypto::public_key tx_key_pub;
    crypto::secret_key tx_key;
    crypto::generate_keys(tx_key_pub, tx_key);
    size_t num_stdaddresses = 0, num_subaddresses = 0;
    Address single_dest_subaddress;
    classifyAddresses(destinations, change_addr, num_stdaddresses, num_subaddresses,
                      single_dest_subaddress);
    const bool need_additional_txkeys =
        num_subaddresses > 0 && (num_stdaddresses > 0 || num_subaddresses > 1);
    std::vector<crypto::secret_key> additional_tx_keys(need_additional_txkeys ? destinations.size()
                                                                              : 0);
    for (auto &k : additional_tx_keys) {
        crypto::public_key unused;
        crypto::generate_keys(unused, k);
    }

    Tx &tx = built.tx;
    tx.version = 2;
    tx.unlock_time = 0;

    std::vector<unsigned char> nonce;
    crypto::public_key view_key_pub;
    const bool add_dummy_payment_id = destinations.size() <= 2;
    if (add_dummy_payment_id && destinationViewKeyPub(view_key_pub, destinations, change_addr)) {
        unsigned char payment_id8[8] = {0};
        crypto::key_derivation derivation;
        if (crypto::generate_key_derivation(view_key_pub, tx_key, derivation)) {
            char data[33];
            memcpy(data, &derivation, 32);
            data[32] = config::HASH_KEY_ENCRYPTED_PAYMENT_ID;
            crypto::hash hash;
            crypto::cn_fast_hash(data, 33, hash);
            memory_cleanse(data, sizeof(data));
            for (size_t b = 0; b < 8; ++b) {
                payment_id8[b] ^= hash.data[b];
            }
        }
        memory_cleanse(&derivation, sizeof(derivation));
        nonce.push_back(TX_EXTRA_NONCE_ENCRYPTED_PAYMENT_ID);
        nonce.insert(nonce.end(), payment_id8, payment_id8 + 8);
    } else if (add_dummy_payment_id) {
        LOGE("constructTx: failed to get key to encrypt dummy payment id with");
    }

    std::vector<InputContext> contexts;
    for (size_t idx = 0; idx < sources.size(); ++idx) {
        const SpendSource &src = sources[idx];
        bool ring_ok = src.ring.size() == RING_SIZE && src.real_position < src.ring.size();
        for (size_t n = 1; ring_ok && n < src.ring.size(); ++n) {
            ring_ok = src.ring[n - 1].global_index < src.ring[n].global_index;
        }
        if (!ring_ok || !Interface::verifyKey(src.spend_key)) {
            LOGE("constructTx: source %zu has a bad ring or spend key", idx);
            return 1;
        }
        contexts.emplace_back();
        InputContext &in = contexts.back();
        in.source = idx;
        crypto::key_derivation recv_derivation;
        memcpy(&recv_derivation, src.owned.derivation.data(), 32);
        crypto::secret_key spend_skey;
        reverseKey(spend_skey, src.spend_key);
        crypto::derive_secret_key(recv_derivation, src.owned.index, spend_skey, in.sec);
        memory_cleanse(&recv_derivation, sizeof(recv_derivation));
        crypto::public_key pub;
        if (!crypto::secret_key_to_public_key(in.sec, pub) ||
            memcmp(pub.data, src.ring[src.real_position].key.data(), 32) != 0) {
            LOGE("constructTx: derived public key mismatch with output public key at index %zu",
                 idx);
            return 1;
        }
        crypto::generate_key_image(pub, in.sec, in.image);
    }

    std::shuffle(destinations.begin(), destinations.end(), crypto::random_device{});
    std::sort(contexts.begin(), contexts.end(), [](const InputContext &a, const InputContext &b) {
        return memcmp(&a.image, &b.image, sizeof(a.image)) > 0;
    });
    for (const auto &in : contexts) {
        TxInput input;
        memcpy(input.key_image.data(), &in.image, 32);
        uint64_t previous = 0;
        for (const auto &member : sources[in.source].ring) {
            input.key_offsets.push_back(member.global_index - previous);
            previous = member.global_index;
        }
        tx.inputs.push_back(input);
        built.key_images.push_back(input.key_image);
    }

    classifyAddresses(destinations, change_addr, num_stdaddresses, num_subaddresses,
                      single_dest_subaddress);
    crypto::public_key txkey_pub = tx_key_pub;
    if (num_stdaddresses == 0 && num_subaddresses == 1) {
        txkey_pub = rct::rct2pk(
            rct::scalarmultKey(rct::pk2rct(single_dest_subaddress.spend), rct::sk2rct(tx_key)));
    }

    std::vector<crypto::public_key> additional_tx_public_keys;
    rct::keyV amount_keys, output_keys;
    std::vector<uint64_t> outamounts;
    uint64_t summary_outs_money = 0;
    for (size_t output_index = 0; output_index < destinations.size(); ++output_index) {
        const Destination &dst_entr = destinations[output_index];
        if (need_additional_txkeys) {
            const crypto::secret_key &sec = additional_tx_keys[output_index];
            additional_tx_public_keys.push_back(
                dst_entr.addr.is_subaddress
                    ? rct::rct2pk(
                          rct::scalarmultKey(rct::pk2rct(dst_entr.addr.spend), rct::sk2rct(sec)))
                    : rct::rct2pk(rct::scalarmultBase(rct::sk2rct(sec))));
        }
        crypto::key_derivation derivation;
        bool r;
        if (dst_entr.addr == change_addr) {
            r = crypto::generate_key_derivation(txkey_pub, view_secret, derivation);
        } else {
            const crypto::secret_key &tx_privkey =
                dst_entr.addr.is_subaddress && need_additional_txkeys
                    ? additional_tx_keys[output_index]
                    : tx_key;
            r = crypto::generate_key_derivation(dst_entr.addr.view, tx_privkey, derivation);
        }
        if (!r) {
            LOGE("constructTx: failed to generate_key_derivation for output %zu", output_index);
            return 1;
        }
        crypto::ec_scalar scalar1;
        crypto::derivation_to_scalar(derivation, output_index, scalar1);
        rct::key amount_key;
        memcpy(amount_key.bytes, &scalar1, 32);
        memory_cleanse(&scalar1, sizeof(scalar1));
        amount_keys.push_back(amount_key);
        crypto::view_tag view_tag;
        crypto::derive_view_tag(derivation, output_index, view_tag);
        crypto::public_key out_eph_public_key;
        r = crypto::derive_public_key(derivation, output_index, dst_entr.addr.spend,
                                      out_eph_public_key);
        memory_cleanse(&derivation, sizeof(derivation));
        if (!r) {
            LOGE("constructTx: failed to derive_public_key for output %zu", output_index);
            return 1;
        }
        TxOutput out;
        memcpy(out.key.data(), out_eph_public_key.data, 32);
        out.view_tag = (unsigned char)view_tag.data;
        tx.outputs.push_back(out);
        output_keys.push_back(rct::pk2rct(out_eph_public_key));
        outamounts.push_back(dst_entr.amount);
        summary_outs_money += dst_entr.amount;
    }

    tx.extra.push_back(TX_EXTRA_TAG_PUBKEY);
    tx.extra.insert(tx.extra.end(), txkey_pub.data, txkey_pub.data + 32);
    if (need_additional_txkeys) {
        tx.extra.push_back(TX_EXTRA_TAG_ADDITIONAL_PUBKEYS);
        pushVarint(tx.extra, additional_tx_public_keys.size());
        for (const auto &k : additional_tx_public_keys) {
            tx.extra.insert(tx.extra.end(), k.data, k.data + 32);
        }
    }
    if (!nonce.empty()) {
        tx.extra.push_back(TX_EXTRA_NONCE);
        pushVarint(tx.extra, nonce.size());
        tx.extra.insert(tx.extra.end(), nonce.begin(), nonce.end());
    }
    if (tx.extra.size() > MAX_TX_EXTRA_SIZE || summary_outs_money > found_money) {
        LOGE("constructTx: the extra is too big or the outputs exceed the inputs");
        return 1;
    }

    rct::ctkeyV inSk;
    rct::ctkeyM mixRing(contexts.size());
    std::vector<uint64_t> inamounts;
    std::vector<unsigned int> index;
    uint64_t amount_in = 0;
    for (size_t i = 0; i < contexts.size(); ++i) {
        const SpendSource &src = sources[contexts[i].source];
        amount_in += src.owned.amount;
        inamounts.push_back(src.owned.amount);
        index.push_back((unsigned int)src.real_position);
        rct::ctkey ctkey;
        ctkey.dest = rct::sk2rct(contexts[i].sec);
        memcpy(ctkey.mask.bytes, src.owned.mask.data(), 32);
        inSk.push_back(ctkey);
        memory_cleanse(&ctkey, sizeof(ctkey));
        for (const auto &member : src.ring) {
            rct::ctkey m;
            memcpy(m.dest.bytes, member.key.data(), 32);
            memcpy(m.mask.bytes, member.mask.data(), 32);
            mixRing[i].push_back(m);
        }
    }

    std::vector<unsigned char> prefix_hash;
    rct::ctkeyV outSk;
    rct::rctSig rv;
    bool signed_ok = false;
    if (0 == ci.prefixHash(prefix_hash, tx)) {
        rct::key message;
        memcpy(message.bytes, prefix_hash.data(), 32);
        const rct::RCTConfig rct_config{rct::RangeProofPaddedBulletproof, 4};
        hw::core::device_default hwdev;
        try {
            rv = rct::genRctSimple(message, inSk, output_keys, inamounts, outamounts,
                                   amount_in - summary_outs_money, mixRing, amount_keys, index,
                                   outSk, rct_config, hwdev);
            signed_ok = true;
        } catch (const std::exception &e) {
            LOGE("constructTx: %s", e.what());
        }
    }
    memory_cleanse(inSk.data(), inSk.size() * sizeof(rct::ctkey));
    memory_cleanse(outSk.data(), outSk.size() * sizeof(rct::ctkey));
    memory_cleanse(amount_keys.data(), amount_keys.size() * sizeof(rct::key));
    if (!signed_ok || outSk.size() != tx.outputs.size() || !rct::verRctSimple(rv)) {
        LOGE("constructTx: the rct signatures don't verify");
        return 1;
    }

    tx.rct_type = rv.type;
    tx.fee = rv.txnFee;
    for (size_t i = 0; i < rv.ecdhInfo.size(); ++i) {
        std::array<unsigned char, 8> masked;
        memcpy(masked.data(), rv.ecdhInfo[i].amount.bytes, 8);
        tx.ecdh_amounts.push_back(masked);
        std::array<unsigned char, 32> commitment;
        memcpy(commitment.data(), rv.outPk[i].mask.bytes, 32);
        tx.commitments.push_back(commitment);
    }
    std::ostringstream ss;
    binary_archive<true> ar(ss);
    if (!rv.p.serialize_rctsig_prunable(ar, rv.type, tx.inputs.size(), tx.outputs.size(),
                                        RING_SIZE - 1) ||
        !ar.good()) {
        return 1;
    }
    const std::string prunable = ss.str();
    tx.prunable.assign(prunable.begin(), prunable.end());

    Tx parsed;
    if (0 != ci.serializeTx(built.data, tx) || 0 != ci.parseTx(parsed, built.data, &built.txid) ||
        !(parsed == tx)) {
        LOGE("constructTx: the tx doesn't round trip");
        return 1;
    }
    if (UPPER_TX_WEIGHT_LIMIT <= built.data.size()) {
        LOGE("constructTx: the tx weighs %zu, over the limit", built.data.size());
        return 1;
    }
    built.amount = amount;
    built.change = change_dts.amount;
    return 0;
}

int prepare(crypto::secret_key &view_secret, Address &main_addr,
            std::vector<Destination> &destinations, const SpendAccount &account,
            const std::vector<SpendSource> &sources, const std::vector<Payment> &payments)
{
    destinations.resize(payments.size());
    bool dests_ok = !payments.empty();
    for (size_t i = 0; dests_ok && i < payments.size(); ++i) {
        destinations[i].amount = payments[i].amount;
        dests_ok = 0 == toAddress(destinations[i].addr, payments[i].dest);
    }
    if (sources.empty() || !dests_ok || !Interface::verifyKey(account.view_key) ||
        0 != toAddress(main_addr, account.main_dest)) {
        LOGE("prepare: bad sources, account or destination");
        return 1;
    }
    reverseKey(view_secret, account.view_key);
    crypto::public_key view_pub;
    if (!crypto::secret_key_to_public_key(view_secret, view_pub) || !(view_pub == main_addr.view)) {
        LOGE("prepare: the change address isn't the account's");
        return 1;
    }
    return 0;
}

uint64_t neededFee(const BuiltTx &built, uint64_t base_fee, uint64_t quantization_mask)
{
    return feeFromWeight(base_fee, txWeight(built.data.size(), built.tx.outputs.size()),
                         quantization_mask);
}

} // namespace

uint64_t txWeightTarget() { return UPPER_TX_WEIGHT_LIMIT * 2 / 3; }

int buildTransfer(BuiltTx &built, const Interface &ci, const SpendAccount &account,
                  const std::vector<SpendSource> &sources, const std::vector<Payment> &payments,
                  uint64_t base_fee, uint64_t quantization_mask, bool subtract_fee)
{
    crypto::secret_key view_secret;
    Address main_addr;
    std::vector<Destination> destinations;
    if (0 != prepare(view_secret, main_addr, destinations, account, sources, payments)) {
        return 1;
    }
    const uint64_t first_amount = destinations[0].amount;
    const auto payFee = [&](uint64_t fee) {
        if (!subtract_fee) {
            return true;
        }
        if (fee >= first_amount) {
            LOGE("buildTransfer: the %llu fee is more than the amount", (unsigned long long)fee);
            return false;
        }
        destinations[0].amount = first_amount - fee;
        return true;
    };
    BuiltTx test;
    uint64_t needed_fee = feeFromWeight(
        base_fee, estimateTxWeight(sources.size(), destinations.size() + 1, 0), quantization_mask);
    if (!payFee(needed_fee) ||
        0 != constructTx(test, ci, view_secret, main_addr, sources, destinations, needed_fee)) {
        return 1;
    }
    needed_fee = neededFee(test, base_fee, quantization_mask);
    if (needed_fee > test.tx.fee + test.change + (subtract_fee ? test.amount : 0)) {
        LOGE("buildTransfer: the sources can't pay the %llu fee", (unsigned long long)needed_fee);
        return 1;
    }
    size_t fee_tries = 0;
    do {
        if (!payFee(needed_fee) ||
            0 != constructTx(test, ci, view_secret, main_addr, sources, destinations, needed_fee)) {
            return 1;
        }
        needed_fee = neededFee(test, base_fee, quantization_mask);
    } while (needed_fee > test.tx.fee && ++fee_tries < FEE_TRIES);
    if (fee_tries == FEE_TRIES) {
        LOGE("buildTransfer: too many attempts to raise the fee to the level needed");
        return 1;
    }
    built = std::move(test);
    return 0;
}

int buildSweep(BuiltTx &built, const Interface &ci, const SpendAccount &account,
               const std::vector<SpendSource> &sources, const std::vector<unsigned char> &dest,
               uint64_t base_fee, uint64_t quantization_mask)
{
    crypto::secret_key view_secret;
    Address main_addr;
    std::vector<Destination> destinations;
    if (0 != prepare(view_secret, main_addr, destinations, account, sources, {{dest, 1}})) {
        return 1;
    }
    BuiltTx test;
    uint64_t needed_fee = feeFromWeight(
        base_fee, estimateTxWeight(sources.size(), destinations.size() + 1, 0), quantization_mask);
    if (0 != constructTx(test, ci, view_secret, main_addr, sources, destinations, needed_fee)) {
        return 1;
    }
    needed_fee = neededFee(test, base_fee, quantization_mask);
    const uint64_t available_for_fee = test.tx.fee + test.change + test.amount;
    if (needed_fee > available_for_fee) {
        LOGE("buildSweep: the sources can't pay for the tx");
        return 1;
    }
    do {
        destinations[0].amount = available_for_fee - needed_fee;
        if (0 != constructTx(test, ci, view_secret, main_addr, sources, destinations, needed_fee)) {
            return 1;
        }
        needed_fee = neededFee(test, base_fee, quantization_mask);
    } while (needed_fee > test.tx.fee);
    built = std::move(test);
    return 0;
}

uint64_t spendableAge() { return CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE; }

bool unlockTimePassed(uint64_t unlock_time, uint64_t chain_height)
{
    return unlock_time < CRYPTONOTE_MAX_BLOCK_NUMBER && unlock_time <= chain_height;
}

bool canSpend(const ScannedOutput &output, uint64_t chain_height, uint64_t base_fee)
{
    return unlockTimePassed(output.m_unlock_time, chain_height) &&
           output.m_height + CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE <= chain_height &&
           output.m_output.amount >= fractionalThreshold(base_fee);
}

} // namespace xmr
} // namespace bsx
