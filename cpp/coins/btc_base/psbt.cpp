/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "psbt.h"

#include "coins/btc_base/script.h"
#include "crypto/common.h"
#include "util/int.h"
#include "util/log.h"

namespace bsx {
namespace btc_base {

namespace PsbtInputTypes {
enum PsbtInputTypes {
    WITNESS_UTXO = 0x01,
    SIGHASH_TYPE = 0x03,
    PREVOUT_HASH = 0x0e,
    PREVOUT_INDEX = 0x0f,
    SEQUENCE = 0x10,
};
}

namespace PsbtOutputTypes {
enum PsbtOutputTypes {
    AMOUNT = 0x03,
    PK_SCRIPT = 0x04,
};
}

static const unsigned char PSBT_MAGIC[5] = {0x70, 0x73, 0x62, 0x74, 0xff};
static const unsigned char PSBT_SEPARATOR = 0x00;

static void putCompactSize(std::vector<unsigned char> &out, uint64_t v)
{
    unsigned char buf[9];
    const int len = encode_compactsize(buf, v);
    out.insert(out.end(), buf, buf + len);
}

// <keylen><keytype><valuelen><value>.  Every field here is keyed by its type
// alone; none of them carry key data.
static void putField(std::vector<unsigned char> &out, unsigned char type,
                     const unsigned char *value, size_t value_len)
{
    putCompactSize(out, 1);
    out.push_back(type);
    putCompactSize(out, value_len);
    out.insert(out.end(), value, value + value_len);
}

static void putFieldLE32(std::vector<unsigned char> &out, unsigned char type, uint32_t value)
{
    unsigned char buf[4];
    WriteLE32(buf, value);
    putField(out, type, buf, sizeof(buf));
}

static void putFieldLE64(std::vector<unsigned char> &out, unsigned char type, uint64_t value)
{
    unsigned char buf[8];
    WriteLE64(buf, value);
    putField(out, type, buf, sizeof(buf));
}

static void putFieldCompactSize(std::vector<unsigned char> &out, unsigned char type, uint64_t value)
{
    std::vector<unsigned char> buf;
    putCompactSize(buf, value);
    putField(out, type, buf.data(), buf.size());
}

int makePsbtV2(std::vector<unsigned char> &out, const bsx::Transaction &tx,
               const std::map<int, bsx::SwapInput> &prevouts,
               const std::vector<PsbtGlobal> &extra_globals)
{
    if (tx.m_vin.empty() || tx.m_vout.empty()) {
        LOGE("makePsbtV2: transaction has no inputs or no outputs.");
        return 1;
    }

    out.clear();
    out.insert(out.end(), PSBT_MAGIC, PSBT_MAGIC + sizeof(PSBT_MAGIC));

    // Version first, so the reader knows which fields are legal before it meets
    // any of them.
    putFieldLE32(out, PsbtGlobalTypes::VERSION, 2);
    putFieldLE32(out, PsbtGlobalTypes::TX_VERSION, (uint32_t)tx.version());
    putFieldLE32(out, PsbtGlobalTypes::FALLBACK_LOCKTIME, tx.locktime());
    putFieldCompactSize(out, PsbtGlobalTypes::INPUT_COUNT, tx.m_vin.size());
    putFieldCompactSize(out, PsbtGlobalTypes::OUTPUT_COUNT, tx.m_vout.size());
    for (const auto &global : extra_globals) {
        putField(out, global.m_type, global.m_value.data(), global.m_value.size());
    }
    out.push_back(PSBT_SEPARATOR);

    for (size_t i = 0; i < tx.m_vin.size(); ++i) {
        const auto &txin = tx.m_vin[i];
        const auto it = prevouts.find((int)i);
        if (it == prevouts.end() || !it->second.m_outpoint || !it->second.m_output) {
            LOGE("makePsbtV2: no prevout for input %d.", (int)i);
            return 1;
        }
        // The host signs what the outpoint commits to, so a prevout attached to
        // the wrong input signs the wrong amount.
        if (!txin->matchPrevout(it->second.m_outpoint.get())) {
            LOGE("makePsbtV2: prevout does not match input %d.", (int)i);
            return 1;
        }
        const auto *script = it->second.m_output->script();
        if (!script) {
            LOGE("makePsbtV2: prevout for input %d has no script.", (int)i);
            return 1;
        }

        putField(out, PsbtInputTypes::PREVOUT_HASH, txin->txid(), 32);
        putFieldLE32(out, PsbtInputTypes::PREVOUT_INDEX, (uint32_t)txin->vout());
        putFieldLE32(out, PsbtInputTypes::SEQUENCE, txin->sequence());

        std::vector<unsigned char> witness_utxo;
        unsigned char value_buf[8];
        WriteLE64(value_buf, (uint64_t)it->second.m_output->value());
        witness_utxo.insert(witness_utxo.end(), value_buf, value_buf + sizeof(value_buf));
        putCompactSize(witness_utxo, script->size());
        witness_utxo.insert(witness_utxo.end(), script->begin(), script->end());
        putField(out, PsbtInputTypes::WITNESS_UTXO, witness_utxo.data(), witness_utxo.size());
        // Left out, the host signs with sighash type 0, and the trailing byte of
        // the signature is then not a hash type any consensus rule recognises.
        putFieldLE32(out, PsbtInputTypes::SIGHASH_TYPE, SIGHASH_ALL);

        out.push_back(PSBT_SEPARATOR);
    }

    for (size_t i = 0; i < tx.m_vout.size(); ++i) {
        const auto *script = tx.m_vout[i]->script();
        if (!script) {
            LOGE("makePsbtV2: output %d has no script.", (int)i);
            return 1;
        }
        putFieldLE64(out, PsbtOutputTypes::AMOUNT, (uint64_t)tx.m_vout[i]->value());
        putField(out, PsbtOutputTypes::PK_SCRIPT, script->data(), script->size());
        out.push_back(PSBT_SEPARATOR);
    }

    return 0;
}

} // namespace btc_base
} // namespace bsx
