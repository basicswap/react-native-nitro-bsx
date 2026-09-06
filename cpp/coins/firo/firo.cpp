/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "firo.h"

#include <coins/btc_base/script.h>
#include <crypto/util.h>
#include <util/int.h>
#include <util/log.h>

#include <compat/endian.h>

namespace bsx {
namespace firo {

int Interface::getScriptForPubkeyHash(std::vector<unsigned char> &script_dest,
                                      const std::vector<unsigned char> &pkh) const
{
    if (0 != btc_base::make_script_P2PKH(script_dest, pkh)) {
        LOGE("getScriptForPubkeyHash invalid pubkey hash size");
        return 1;
    }
    return 0;
}

int Interface::setInputSignature(btc_base::Input &txin, std::vector<unsigned char> &&sig,
                                 const std::vector<unsigned char> &pubkey) const
{
    txin.m_script.clear();
    txin.m_script_witness.clear();
    if (btc_base::push_script_data(txin.m_script, sig.data(), sig.size()) < 1 ||
        btc_base::push_script_data(txin.m_script, pubkey.data(), pubkey.size()) < 1) {
        return 1;
    }
    return 0;
}

int Interface::getPubkeyHashFromScript(std::vector<unsigned char> &pkh,
                                       const std::vector<unsigned char> &script) const
{
    return btc_base::get_P2PKH_pubkey_hash(pkh, script);
}

static void append_le32(std::vector<unsigned char> &out, uint32_t v)
{
    v = htole32_internal(v);
    out.insert(out.end(), (unsigned char *)&v, (unsigned char *)&v + 4);
}

static void append_compactsize(std::vector<unsigned char> &out, uint32_t v)
{
    unsigned char tmp[9];
    out.insert(out.end(), tmp, tmp + encode_compactsize(tmp, v));
}

// Firo has no BIP143, so this is the pre-segwit SignatureHash.
int Interface::getSignatureHash(unsigned char *out,
                                const std::vector<unsigned char> &prevout_script,
                                const bsx::Transaction *ptx, unsigned int input_n, int hash_type,
                                int64_t prevout_value, SignatureHashes &hashes) const
{
    const auto *tx = dynamic_cast<const Transaction *>(ptx);
    if (!tx || input_n >= tx->m_vin.size() || hash_type != btc_base::SIGHASH_ALL) {
        LOGE("getSignatureHash: unsupported tx, input %u or hash type %d", input_n, hash_type);
        return 1;
    }
    std::vector<unsigned char> data;
    append_le32(data, tx->m_version);
    append_compactsize(data, tx->m_vin.size());
    for (size_t i = 0; i < tx->m_vin.size(); i++) {
        const auto *txin = dynamic_cast<const btc_base::Input *>(tx->m_vin[i].get());
        if (!txin) {
            return 1;
        }
        txin->m_prevout.to_bytes(data, /* append */ true);
        const size_t script_size = i == input_n ? prevout_script.size() : 0;
        append_compactsize(data, script_size);
        data.insert(data.end(), prevout_script.begin(), prevout_script.begin() + script_size);
        append_le32(data, txin->sequence());
    }
    append_compactsize(data, tx->m_vout.size());
    for (const auto &txout : tx->m_vout) {
        txout->to_bytes(data, /* append */ true);
    }
    append_le32(data, tx->m_locktime);
    if (tx->hasExtraPayload()) {
        append_compactsize(data, tx->m_extra_payload.size());
        data.insert(data.end(), tx->m_extra_payload.begin(), tx->m_extra_payload.end());
    }
    append_le32(data, hash_type);
    return double_sha256(out, data.data(), data.size());
}

int Interface::setBLockSpendSignature(bsx::Input &txin, const std::vector<unsigned char> &sig,
                                      const std::vector<unsigned char> &pubkey) const
{
    auto *ptxin = dynamic_cast<btc_base::Input *>(&txin);
    if (!ptxin) {
        return 1;
    }
    ptxin->m_script.clear();
    btc_base::push_script_data(ptxin->m_script, sig);
    btc_base::push_script_data(ptxin->m_script, pubkey);
    return 0;
}

std::shared_ptr<bsx::BlockHeader> Interface::getBlockHeader() const
{
    auto *firo_params = dynamic_cast<const firo::ChainParams *>(m_chain_params.get());
    const int64_t progpow_start_time = firo_params
                                           ? firo_params->m_progpow_start_time
                                           : firo::ChainParams(m_chain_type).m_progpow_start_time;
    return std::make_shared<BlockHeader>(progpow_start_time);
}

} // namespace firo
} // namespace bsx
