/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "part.h"
#include "chainparams.h"

#include <BSXContext.h>
#include <coins/btc_base/script.h>
#include <compat/endian.h>
#include <crypto/merkle.h>
#include <crypto/secure_bytes.h>
#include <crypto/util.h>
#include <electrum.h>
#include <util/base58.h>
#include <util/bech32.h>
#include <util/int.h>
#include <util/log.h>
#include <util/random.h>
#include <util/str.h>
#include <util/tinyformat.h>

#include <secp256k1_hash.h>

#include <algorithm>
#include <cinttypes>
#include <climits>

namespace bsx {
namespace part {

// Particl writes no segwit marker or flag
size_t Interface::getWitnessStackSerialisedLength(
    std::vector<std::vector<unsigned char>> &witness_stack) const
{
    size_t rv = bytes_compactsize(witness_stack.size());
    for (const auto &e : witness_stack) {
        rv += bytes_compactsize(e.size()) + e.size();
    }
    return rv;
}

size_t Interface::getWitnessStackSerialisedLength(
    std::vector<std::vector<std::vector<unsigned char>>> &witness_stacks) const
{
    size_t rv{0};
    for (auto &witness_stack : witness_stacks) {
        rv += getWitnessStackSerialisedLength(witness_stack);
    }
    return rv;
}

int Interface::getScriptForPubkeyHash(std::vector<unsigned char> &script_dest,
                                      const std::vector<unsigned char> &pkh) const
{
    if (0 != btc_base::make_script_P2PKH(script_dest, pkh)) {
        LOGE("getScriptForPubkeyHash invalid pubkey hash size");
        return 1;
    }
    return 0;
}

namespace {
// Particl Core's DataOutputTypes, primitives/transaction.h
constexpr unsigned char DO_STEALTH = 3;
constexpr unsigned char DO_STEALTH_PREFIX = 4;
constexpr size_t MIN_STEALTH_RAW_SIZE = 1 + 33 + 1 + 33 + 1 + 1;
} // namespace

int Interface::decodeStealthAddress(StealthAddress &sx, const std::string &address) const
{
    auto *part_params = dynamic_cast<const part::ChainParams *>(m_chain_params.get());
    if (!part_params || part_params->m_stealth_prefix.empty()) {
        return 1;
    }
    std::vector<unsigned char> raw;
    if (DecodeBase58Check(address, raw, 256)) {
        const auto &prefix = part_params->m_stealth_prefix;
        if (raw.size() < prefix.size() || !std::equal(prefix.begin(), prefix.end(), raw.begin())) {
            return 1;
        }
        raw.erase(raw.begin(), raw.begin() + prefix.size());
    } else {
        const auto dec = bech32::Decode(address);
        if (dec.encoding == bech32::Encoding::INVALID || dec.hrp != part_params->m_stealth_hrp) {
            return 1;
        }
        raw.clear();
        if (!bech32::ConvertBits<5, 8, false>([&](unsigned char c) { raw.push_back(c); },
                                              dec.data.begin(), dec.data.end())) {
            return 1;
        }
    }
    // As Core's IsValidStealthAddress: one spend key and at most 32 prefix bits
    if (raw.size() < MIN_STEALTH_RAW_SIZE || raw[34] != 1) {
        return 1;
    }
    const uint8_t prefix_bits = raw[69];
    const size_t prefix_bytes = (prefix_bits + 7) / 8;
    if (prefix_bits > 32 || raw.size() != MIN_STEALTH_RAW_SIZE + prefix_bytes) {
        return 1;
    }
    std::copy(raw.begin() + 1, raw.begin() + 34, sx.m_scan_pubkey.begin());
    std::copy(raw.begin() + 35, raw.begin() + 68, sx.m_spend_pubkey.begin());
    sx.m_prefix_bits = prefix_bits;
    sx.m_prefix_bitfield = 0;
    for (size_t i = 0; i < prefix_bytes; ++i) {
        sx.m_prefix_bitfield |= (uint32_t)raw[70 + i] << (8 * i);
    }
    if (!m_context->isValidPubkey(sx.m_scan_pubkey.data()) ||
        !m_context->isValidPubkey(sx.m_spend_pubkey.data())) {
        return 1;
    }
    return 0;
}

std::string Interface::sendAddressRefusal(const std::string &address) const
{
    StealthAddress sx;
    return 0 == decodeStealthAddress(sx, address) ? "" : addressRefusal(address);
}

int Interface::addPaymentOutputs(bsx::Transaction &tx, const std::string &address,
                                 int64_t value) const
{
    StealthAddress sx;
    if (0 != decodeStealthAddress(sx, address)) {
        return btc_base::Interface::addPaymentOutputs(tx, address, value);
    }
    // As Core's ExpandTempRecipients: pay R + H(eQ)G, and put P = eG in the data output after it
    secure_bytes ephem(32), shared(32);
    std::vector<unsigned char> ephem_pubkey, dest_pubkey(33), pkh, script;
    bool made{false};
    for (int k = 0; k < 24 && !made; ++k) {
        if (0 != get_strong_random_bytes(ephem.data(), ephem.size())) {
            return 1;
        }
        made = 0 == m_context->getPubkey(ephem_pubkey, ephem) &&
               0 == m_context->ecdh(shared.data(), sx.m_scan_pubkey.data(), ephem.data()) &&
               0 == m_context->tweakAddPubkey(dest_pubkey.data(), sx.m_spend_pubkey.data(),
                                              shared.data());
    }
    if (!made || 0 != getPubkeyHash(pkh, dest_pubkey) || 0 != getScriptForPubkeyHash(script, pkh)) {
        LOGE("Unable to derive the stealth payment key");
        return 1;
    }
    auto payment = tx.makeOutput();
    *payment->script() = script;
    payment->setValue(value);
    tx.m_vout.push_back(std::move(payment));

    auto data = std::make_unique<OutputData>();
    data->m_data.push_back(DO_STEALTH);
    data->m_data.insert(data->m_data.end(), ephem_pubkey.begin(), ephem_pubkey.end());
    if (sx.m_prefix_bits > 0) {
        uint32_t prefix{0};
        if (0 != get_strong_random_bytes((unsigned char *)&prefix, sizeof(prefix))) {
            return 1;
        }
        const uint32_t mask =
            sx.m_prefix_bits == 32 ? 0xFFFFFFFF : ((uint32_t{1} << sx.m_prefix_bits) - 1);
        prefix = (prefix & ~mask) | (sx.m_prefix_bitfield & mask);
        data->m_data.push_back(DO_STEALTH_PREFIX);
        for (int i = 0; i < 4; ++i) {
            data->m_data.push_back((unsigned char)(prefix >> (8 * i)));
        }
    }
    tx.m_vout.push_back(std::move(data));
    return 0;
}

int Interface::getPubkeyHashFromScript(std::vector<unsigned char> &pkh,
                                       const std::vector<unsigned char> &script) const
{
    return btc_base::get_P2PKH_pubkey_hash(pkh, script);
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
    const static unsigned char null_hash[32] = {0};
    unsigned char buf[32];
    std::vector<unsigned char> tmp;
    secp256k1_sha256 sha;

    if (input_n < 0 || input_n >= tx->m_vin.size()) {
        return 1;
    }

    secp256k1_sha256_initialize(&sha);

    uint32_t t32 = htole32_internal(tx->m_version);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t32, 4);

    if (!(hash_type & btc_base::SIGHASH_ANYONECANPAY)) {
        if (!hashes.m_hashed_prevouts) {
            secp256k1_sha256 sha_inner;
            secp256k1_sha256_initialize(&sha_inner);
            for (const auto &txin : tx->m_vin) {
                const auto ptxin = dynamic_cast<Input *>(txin.get());
                ptxin->m_prevout.to_bytes(tmp);
                secp256k1_sha256_write_(&sha_inner, tmp.data(), tmp.size());
            }
            secp256k1_sha256_finalize_(&sha_inner, hashes.m_hash_prevouts);
            sha256(hashes.m_hash_prevouts, hashes.m_hash_prevouts, 32);
            hashes.m_hashed_prevouts = true;
        }
        secp256k1_sha256_write_(&sha, hashes.m_hash_prevouts, 32);
    } else {
        secp256k1_sha256_write_(&sha, null_hash, 32);
    }

    if (!(hash_type & btc_base::SIGHASH_ANYONECANPAY) &&
        (hash_type & 0x1f) != btc_base::SIGHASH_SINGLE &&
        (hash_type & 0x1f) != btc_base::SIGHASH_NONE) {
        if (!hashes.m_hashed_sequence) {
            secp256k1_sha256 sha_inner;
            secp256k1_sha256_initialize(&sha_inner);
            for (const auto &txin : tx->m_vin) {
                const auto ptxin = dynamic_cast<Input *>(txin.get());
                t32 = htole32_internal(ptxin->m_sequence);
                secp256k1_sha256_write_(&sha_inner, (unsigned char *)&t32, 4);
            }
            secp256k1_sha256_finalize_(&sha_inner, hashes.m_hash_sequence);
            sha256(hashes.m_hash_sequence, hashes.m_hash_sequence, 32);
            hashes.m_hashed_sequence = true;
        }
        secp256k1_sha256_write_(&sha, hashes.m_hash_sequence, 32);
    } else {
        secp256k1_sha256_write_(&sha, hashes.m_hash_sequence, 32);
    }

    const auto txin_input_n = dynamic_cast<Input *>(tx->m_vin[input_n].get());
    txin_input_n->m_prevout.to_bytes(tmp);
    secp256k1_sha256_write_(&sha, tmp.data(), tmp.size());

    int cl = encode_compactsize(buf, prevout_script.size());
    secp256k1_sha256_write_(&sha, buf, cl);
    secp256k1_sha256_write_(&sha, prevout_script.data(), prevout_script.size());

    int64_t t64 = htole64_internal(prevout_value);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t64, 8);

    t32 = htole32_internal(txin_input_n->m_sequence);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t32, 4);

    if ((hash_type & 0x1f) != btc_base::SIGHASH_SINGLE &&
        (hash_type & 0x1f) != btc_base::SIGHASH_NONE) {
        if (!hashes.m_hashed_outputs) {
            secp256k1_sha256 sha_inner;
            secp256k1_sha256_initialize(&sha_inner);
            for (const auto &txout : tx->m_vout) {
                txout->to_bytes(tmp);
                secp256k1_sha256_write_(&sha_inner, tmp.data(), tmp.size());
            }
            secp256k1_sha256_finalize_(&sha_inner, hashes.m_hash_outputs);
            sha256(hashes.m_hash_outputs, hashes.m_hash_outputs, 32);
            hashes.m_hashed_outputs = true;
        }
        secp256k1_sha256_write_(&sha, hashes.m_hash_outputs, 32);
    } else if ((hash_type & 0x1f) == btc_base::SIGHASH_SINGLE && input_n < tx->m_vout.size()) {
        tx->m_vout[input_n]->to_bytes(tmp);
        double_sha256(buf, tmp.data(), tmp.size());
        secp256k1_sha256_write_(&sha, buf, 32);
    } else {
        secp256k1_sha256_write_(&sha, null_hash, 32);
    }
    t32 = htole32_internal(tx->m_locktime);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t32, 4);
    t32 = htole32_internal(hash_type);
    secp256k1_sha256_write_(&sha, (unsigned char *)&t32, 4);
    secp256k1_sha256_finalize_(&sha, out);
    sha256(out, out, 32);
    return 0;
}

bool Interface::checkBlockHeader(int height, std::shared_ptr<bsx::BlockHeader> header) const
{
    // Validating PoS work requires tx data
    return true;
}

int Interface::verifiedHeight()
{
    if (!m_verify_stake) {
        return getChainHeight();
    }
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    return verifiedHeightLocked();
}

int Interface::verifiedHeightLocked()
{
    loadStakeState();
    if (rewindToBestChain()) {
        saveStakeState();
    }
    if (m_verified_height >= 0 && !onBestChain(m_verified_height, m_verified_hash)) {
        return -1;
    }
    return m_verified_height;
}

void Interface::failedBlocksCleared()
{
    m_stake_rejection = StakeRejection();
    m_stake_request_id = 0;
    requestStakeProofs();
}

bool Interface::stakeRejectionCurrent()
{
    if (m_stake_rejection.height < 0 || m_stake_rejection.height != m_verified_height + 1) {
        return false;
    }
    BlockIndex *rejected = blockIndexAtHeight(m_stake_rejection.height);
    return rejected && *rejected->m_pblock_hash == m_stake_rejection.block_hash;
}

void Interface::getStakeStatus(nlohmann::json &j)
{
    if (!m_verify_stake) {
        return;
    }
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    j["verified_height"] = verifiedHeightLocked();
    if (!stakeRejectionCurrent()) {
        return;
    }
    nlohmann::json j_rejection;
    j_rejection["height"] = m_stake_rejection.height;
    j_rejection["block_hash"] = m_stake_rejection.block_hash.ToString();
    if (!m_stake_rejection.source_txid.empty()) {
        j_rejection["source_txid"] = m_stake_rejection.source_txid;
    }
    j_rejection["reason"] = m_stake_rejection.reason;
    j_rejection["server"] = m_stake_rejection.server_host;
    j_rejection["time"] = m_stake_rejection.time;
    j_rejection["retry_time"] = m_stake_rejection.time + STAKE_REJECTION_RETRY_SECONDS;
    j["stake_rejection"] = j_rejection;
}

void Interface::recordVerifiedBlock(const uint256 &block_hash)
{
    m_verified_hash = block_hash;
    StakeState state;
    state.height = m_verified_height;
    state.block_hash = block_hash;
    state.modifier = m_verified_modifier;
    state.frontier = m_frontier;
    m_stake_history.push(state);
}

void Interface::resetStakeState()
{
    m_verified_height = -1;
    m_verified_modifier = uint256();
    m_verified_hash = uint256();
    m_frontier = MerkleFrontier();
    m_stake_history.clear();
    m_stake_request_id = 0;
    m_commit_height = -1;
    m_commit_parent_time = 0;
}

bool Interface::onBestChain(int height, const uint256 &hash)
{
    BlockIndex *block_index = blockIndexAtHeight(height);
    return block_index && block_index->m_pblock_hash && *block_index->m_pblock_hash == hash;
}

bool Interface::rewindToBestChain()
{
    if (m_verified_height < 0) {
        return false;
    }
    auto on_best_chain = [this](int height, const uint256 &hash)
                             REQUIRES(m_mtx_chain) { return onBestChain(height, hash); };
    if (!blockIndexAtHeight(m_verified_height) &&
        m_block_index.find(m_verified_hash) == m_block_index.end()) {
        return false;
    }
    if (on_best_chain(m_verified_height, m_verified_hash)) {
        return false;
    }
    const int from_height = m_verified_height;
    StakeState state;
    if (m_stake_history.rewind(state, on_best_chain)) {
        m_verified_height = state.height;
        m_verified_hash = state.block_hash;
        m_verified_modifier = state.modifier;
        m_frontier = state.frontier;
        m_stake_request_id = 0;
        LOGW("%s stake verification rewound from %d to %d after a reorg", coinTicker(), from_height,
             m_verified_height);
    } else {
        resetStakeState();
        LOGW("%s stake verification reorged below its history at %d, needs a new commitment",
             coinTicker(), from_height);
    }
    return true;
}

void Interface::loadStakeState()
{
    if (m_stake_state_loaded || !m_db) {
        return;
    }
    m_stake_state_loaded = true;
    const bool open_here = !m_db->isDBOpen();
    if (open_here && 0 != m_db->openDB()) {
        LOGE("loadStakeState: DB open failed");
        return;
    }
    int64_t verified_height{-1};
    std::string modifier_hex, frontier_hex, hash_hex;
    if (0 == m_db->getKVInt("part_stake_verified_height", verified_height) &&
        0 == m_db->getKVString("part_stake_modifier", modifier_hex) &&
        0 == m_db->getKVString("part_stake_frontier", frontier_hex) &&
        0 == m_db->getKVString("part_stake_hash", hash_hex)) {
        std::vector<unsigned char> modifier, frontier_nodes, block_hash;
        MerkleFrontier frontier;
        if (0 == decode_hex(modifier, modifier_hex) && modifier.size() == 32 &&
            0 == decode_hex(block_hash, hash_hex) && block_hash.size() == 32 &&
            0 == decode_hex(frontier_nodes, frontier_hex) &&
            0 == frontier.fromNodes((uint64_t)verified_height + 1, frontier_nodes)) {
            m_verified_height = (int)verified_height;
            m_verified_modifier = uint256(modifier.data(), 32);
            m_frontier = frontier;
            recordVerifiedBlock(uint256(block_hash.data(), 32));
            int64_t commit_height{-1}, commit_parent_time{0};
            if (0 == m_db->getKVInt("part_stake_commit_height", commit_height) &&
                0 == m_db->getKVInt("part_stake_commit_parent_time", commit_parent_time)) {
                m_commit_height = (int)commit_height;
                m_commit_parent_time = commit_parent_time;
            }
            std::string history_hex;
            std::vector<unsigned char> history_data;
            StakeHistory history;
            if (0 == m_db->getKVString("part_stake_history", history_hex) &&
                0 == decode_hex(history_data, history_hex) &&
                0 == history.fromBytes(history_data) && history.size() > 0 &&
                history.newest().height == m_verified_height &&
                history.newest().block_hash == m_verified_hash) {
                m_stake_history = history;
            }
            LOGI("%s stake state loaded, verified to %d", coinTicker(), m_verified_height);
            LOGD("%s stake history loaded, %zu entries", coinTicker(), m_stake_history.size());
        } else {
            LOGE("%s stake state unreadable, starting over", coinTicker());
        }
    }
    if (open_here) {
        m_db->closeDB();
    }
}

int Interface::saveStakeState()
{
    if (!m_db) {
        LOGE("saveStakeState: DB is not set");
        return 1;
    }
    const bool open_here = !m_db->isDBOpen();
    if (open_here && 0 != m_db->openDB()) {
        LOGE("saveStakeState: DB open failed");
        return 1;
    }
    int rv = m_db->savepoint("stake_state");
    if (rv == 0) {
        rv |= m_db->setKVInt("part_stake_verified_height", m_verified_height);
        rv |= m_db->setKVString("part_stake_modifier", hex_str(m_verified_modifier.begin(), 32));
        rv |= m_db->setKVString("part_stake_frontier", hex_str(m_frontier.nodes()));
        rv |= m_db->setKVString("part_stake_hash", hex_str(m_verified_hash.begin(), 32));
        rv |= m_db->setKVInt("part_stake_commit_height", m_commit_height);
        rv |= m_db->setKVInt("part_stake_commit_parent_time", m_commit_parent_time);
        rv |= m_db->setKVString("part_stake_history", hex_str(m_stake_history.toBytes()));
        if (rv != 0 || 0 != m_db->releaseSavepoint("stake_state")) {
            m_db->rollbackToSavepoint("stake_state");
            rv = 1;
        }
    }
    if (open_here) {
        m_db->closeDB();
    }
    return rv;
}

bool Interface::needsChainCommitment(int anchor_height)
{
    if (!m_verify_stake || anchor_height < 0) {
        return false;
    }
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    loadStakeState();
    return m_verified_height < anchor_height;
}

StakeRejection Interface::stakeRejection()
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    return m_stake_rejection;
}

int Interface::stakeTargetRequired(int height, uint32_t &bits)
{
    BlockIndex *prev = blockIndexAtHeight(height - 1);
    if (!prev) {
        return 1;
    }
    return targetRequiredAfter(*prev, bits);
}

int64_t Interface::targetSpacing() const
{
    auto *part_params = dynamic_cast<const part::ChainParams *>(m_chain_params.get());
    return part_params ? part_params->m_target_spacing : CoinInterface::targetSpacing();
}

int Interface::targetRequiredAfter(const BlockIndex &prev, uint32_t &bits) const
{
    auto *part_params = dynamic_cast<const part::ChainParams *>(m_chain_params.get());
    if (!part_params || !prev.m_header) {
        return 1;
    }
    int64_t prev_prev_time{0};
    if (prev.m_prev) {
        prev_prev_time = prev.m_prev->getBlockTime();
    } else if (prev.m_height == m_commit_height && m_commit_parent_time > 0) {
        prev_prev_time = m_commit_parent_time;
    } else {
        return 1;
    }
    bits = nextTargetRequired(prev.m_height + 1, prev.m_header->getBits(), prev.getBlockTime(),
                              prev_prev_time, *part_params);
    return bits == 0 ? 1 : 0;
}

bool Interface::checkBlockHeaderContext(const BlockIndex &prev,
                                        std::shared_ptr<bsx::BlockHeader> header) const
{
    // Reloads come from the module's own db, which may hold an anchor without its parent
    if (!m_verify_stake || m_loading_block_index) {
        return true;
    }
    uint32_t bits{0};
    auto *part_params = dynamic_cast<const part::ChainParams *>(m_chain_params.get());
    if (!part_params || 0 != targetRequiredAfter(prev, bits) || bits != header->getBits()) {
        return false;
    }
    std::vector<int64_t> previous_times;
    for (const BlockIndex *p = &prev; p && previous_times.size() < 11; p = p->m_prev) {
        previous_times.push_back(p->getBlockTime());
    }
    // The future limit waits for the stake proof, so a slow phone clock doesn't refuse new headers
    return stakeHeaderTimeValid(header->getBlockTime(), medianTime(previous_times),
                                prev.getBlockTime(), part_params->m_stake_timestamp_mask);
}

bool Interface::commitmentFitsAnchor(int height)
{
    int anchor_height = m_anchor_block ? m_anchor_block->m_height : -1;
    if (height != anchor_height || m_verified_height >= anchor_height) {
        LOGW("%s commitment at %d ignored, anchor %d, verified %d", coinTicker(), height,
             anchor_height, m_verified_height);
        return false;
    }
    return true;
}

int Interface::stageChainCommitment(int height, const std::vector<unsigned char> &modifier,
                                    const std::vector<unsigned char> &frontier_nodes,
                                    int64_t parent_time)
{
    if (!m_verify_stake || height < 0 || modifier.size() != 32) {
        return 1;
    }
    MerkleFrontier frontier;
    if (0 != frontier.fromNodes((uint64_t)height + 1, frontier_nodes)) {
        return 2;
    }
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    loadStakeState();
    m_pending_commitment = PendingCommitment();
    if (commitmentFitsAnchor(height)) {
        m_pending_commitment = {height, frontier, uint256(modifier.data(), 32), parent_time};
    }
    return 0;
}

int Interface::setChainCommitment(int height, const std::vector<unsigned char> &modifier,
                                  const std::vector<unsigned char> &frontier_nodes,
                                  int64_t parent_time)
{
    const int rv = stageChainCommitment(height, modifier, frontier_nodes, parent_time);
    if (rv != 0 || pendingChainCommitment() < 0) {
        return rv;
    }
    return applyChainCommitment();
}

int Interface::holdChainCommitment(int height, const std::vector<unsigned char> &modifier,
                                   const std::vector<unsigned char> &frontier_nodes,
                                   int64_t parent_time)
{
    const int rv = stageChainCommitment(height, modifier, frontier_nodes, parent_time);
    if (rv != 0) {
        return rv;
    }
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    const BlockIndex *parent = m_anchor_block ? m_anchor_block->m_prev : nullptr;
    if (m_pending_commitment.m_height < 0) {
        return 0;
    }
    if (!parent || !parent->m_header) {
        LOGE("%s commitment at %d refused: the anchor's parent header is missing", coinTicker(),
             height);
        m_pending_commitment = PendingCommitment();
        return 3;
    }
    if (parent->getBlockTime() != parent_time) {
        LOGE("%s commitment at %d refused: parent time %" PRId64
             " differs from the anchor's parent header, %" PRId64,
             coinTicker(), height, parent_time, parent->getBlockTime());
        m_pending_commitment = PendingCommitment();
        return 3;
    }
    return 0;
}

int Interface::pendingChainCommitment()
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    return m_pending_commitment.m_height;
}

int Interface::askChainCommitment(ElectrumClient &client)
{
    const int height = pendingChainCommitment();
    if (height < 0) {
        return 1;
    }
    return client.getStakeProofs(0, height + 1, 1, height, ElectrumMessageTypes::CHECK_COMMITMENT);
}

CommitmentReply Interface::checkChainCommitmentReply(const ElectrumResponse &response,
                                                     std::string &detail)
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    const int height = m_pending_commitment.m_height;
    if (height < 0 || response.m_request.m_height != height + 1) {
        detail = "not for the pending commitment";
        return CommitmentReply::UNKNOWN;
    }
    std::vector<unsigned char> modifier, root;
    try {
        const auto &proof = response.m_jdata.at("result").at("proofs").at(0);
        if (proof.at("height").get<int>() != height + 1 || !proof.contains("stake_modifier") ||
            !proof.contains("kernel") || !proof["kernel"].contains("root") ||
            0 != decode_hex(modifier, proof["stake_modifier"].get<std::string>()) ||
            0 != decode_hex(root, proof["kernel"]["root"].get<std::string>()) ||
            modifier.size() != 32 || root.size() != 32) {
            detail = "no stake modifier or header root";
            return CommitmentReply::UNKNOWN;
        }
    } catch (const std::exception &e) {
        detail = e.what();
        return CommitmentReply::UNKNOWN;
    }
    std::reverse(modifier.begin(), modifier.end());
    std::reverse(root.begin(), root.end());
    unsigned char frontier_root[32];
    if (0 != m_pending_commitment.m_frontier.root(frontier_root)) {
        detail = "no frontier root";
        return CommitmentReply::UNKNOWN;
    }
    const uint256 server_modifier(modifier.data(), 32), server_root(root.data(), 32);
    const uint256 glue_root(frontier_root, 32);
    if (server_modifier != m_pending_commitment.m_modifier || server_root != glue_root) {
        detail = strprintf("modifier %s, glue %s; header root %s, glue %s",
                           server_modifier.ToString(), m_pending_commitment.m_modifier.ToString(),
                           server_root.ToString(), glue_root.ToString());
        return CommitmentReply::CONTRADICTS;
    }
    return CommitmentReply::CONFIRMS;
}

void Interface::dropChainCommitment()
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    m_pending_commitment = PendingCommitment();
}

int Interface::applyChainCommitment()
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    const PendingCommitment pending = std::exchange(m_pending_commitment, PendingCommitment());
    if (pending.m_height < 0) {
        return 1;
    }
    loadStakeState();
    if (!commitmentFitsAnchor(pending.m_height)) {
        return 0;
    }
    const int height = pending.m_height;
    m_frontier = pending.m_frontier;
    m_verified_height = height;
    m_commit_height = height;
    m_commit_parent_time = pending.m_parent_time;
    m_verified_modifier = pending.m_modifier;
    m_anchor_block->m_stake_modifier = m_verified_modifier;
    m_stake_request_id = 0;
    m_stake_history.clear();
    recordVerifiedBlock(*m_anchor_block->m_pblock_hash);
    saveStakeState();
    requestStakeProofs();
    return 0;
}

void Interface::requestStakeProofs()
{
    if (!m_verify_stake) {
        return;
    }
    if (m_stake_request_id != 0) {
        auto ec = electrumClient();
        if (ec &&
            ec->waitingForResponse(m_stake_request_id, ElectrumMessageTypes::GET_STAKE_PROOFS)) {
            return;
        }
        LOGW("%s stake proof request %" PRId64 " was dropped, requesting again", coinTicker(),
             m_stake_request_id);
        m_stake_request_id = 0;
    }
    loadStakeState();
    if (rewindToBestChain()) {
        saveStakeState();
    }
    if (m_verified_height < 0 || !m_best_block || m_verified_height >= m_best_block->m_height) {
        return;
    }
    if (!blockIndexAtHeight(m_verified_height + 1)) {
        return;
    }
    auto ec = electrumClient();
    if (!ec) {
        return;
    }
    unsigned char root[32];
    if (0 != m_frontier.root(root)) {
        return;
    }
    int count = std::min(STAKE_PROOFS_PER_REQUEST, m_best_block->m_height - m_verified_height);
    if (stakeRejectionCurrent() && m_stake_rejection.server == ec) {
        if (ec->getTime() - m_stake_rejection.time < STAKE_REJECTION_RETRY_SECONDS) {
            return;
        }
        count = 1;
    }
    int64_t request_id = ++m_stake_request_counter;
    if (0 != ec->getStakeProofs(request_id, m_verified_height + 1, count, m_verified_height)) {
        return;
    }
    m_stake_request_id = request_id;
    m_request_cp_height = m_verified_height;
    m_request_root = uint256(root, 32);
    m_request_block_hash = *blockIndexAtHeight(m_verified_height + 1)->m_pblock_hash;
}

static int decodeHashList(std::vector<uint256> &out, const nlohmann::json &jlist)
{
    out.clear();
    for (const auto &jhash : jlist) {
        std::vector<unsigned char> hash;
        if (0 != decode_hex(hash, jhash.get<std::string>()) || hash.size() != 32) {
            return 1;
        }
        std::reverse(hash.begin(), hash.end());
        out.emplace_back(hash.data(), hash.size());
    }
    return 0;
}

static bool rejectProof(StakeRejection &rejection, const std::string &reason,
                        bool invalid_block = false)
{
    rejection.reason = reason;
    rejection.invalid_block = invalid_block;
    return false;
}

bool Interface::verifyStakeProof(const nlohmann::json &proof, BlockIndex *block_index,
                                 StakeRejection &rejection)
{
    const int height = block_index->m_height;
    const uint256 &block_hash = *block_index->m_pblock_hash;

    auto *part_params = dynamic_cast<const part::ChainParams *>(m_chain_params.get());
    if (!part_params) {
        return rejectProof(rejection, "no chain params");
    }
    std::vector<int64_t> previous_times;
    for (BlockIndex *prev = block_index->m_prev; prev && previous_times.size() < 11;
         prev = prev->m_prev) {
        previous_times.push_back(prev->getBlockTime());
    }
    auto ec = electrumClient();
    const int64_t block_time = block_index->getBlockTime();
    if (!ec || previous_times.empty()) {
        return rejectProof(rejection, "no server or no parent time");
    }
    if (!stakeHeaderTimeValid(block_time, medianTime(previous_times), previous_times.front(),
                              part_params->m_stake_timestamp_mask)) {
        return rejectProof(
            rejection,
            strprintf("block time %d outside the median, parent or mask limits", block_time), true);
    }
    if (block_time > ec->getTime() + STAKE_MAX_FUTURE_SECONDS) {
        return rejectProof(rejection, strprintf("block time %d ahead of the clock", block_time));
    }

    std::vector<unsigned char> coinstake_bytes, blocksig;
    std::vector<uint256> branch;
    if (0 != decode_hex(coinstake_bytes, proof.at("coinstake").get<std::string>()) ||
        0 != decode_hex(blocksig, proof.at("blocksig").get<std::string>()) ||
        0 != decodeHashList(branch, proof.at("merkle"))) {
        return rejectProof(rejection, "malformed");
    }
    Transaction coinstake;
    if (coinstake.from_bytes(coinstake_bytes.data(), coinstake_bytes.size()) !=
            (int)coinstake_bytes.size() ||
        coinstake.m_vin.empty()) {
        return rejectProof(rejection, "bad coinstake");
    }
    const auto is_tx = [this](const unsigned char *data, size_t data_len) {
        return isValidTx(data, data_len);
    };
    unsigned char txid[32];
    uint256 root;
    coinstake.getTxid(txid, true);
    if (0 != hash_merkle_root(root, branch, uint256(txid, 32), 0, is_tx) ||
        0 != memcmp(root.begin(), block_index->getMerkleRoot(), 32)) {
        return rejectProof(rejection, "coinstake not in block");
    }

    const auto &kernel_input = coinstake.m_vin[0];
    rejection.source_txid = uint256(kernel_input->txid(), 32).ToString();
    if (!proof.contains("kernel")) {
        return rejectProof(rejection, "no kernel");
    }
    const auto &kernel = proof["kernel"];
    std::vector<unsigned char> source_bytes, source_header_bytes;
    std::vector<uint256> source_branch;
    if (0 != decode_hex(source_bytes, kernel.at("tx").get<std::string>()) ||
        0 != decode_hex(source_header_bytes, kernel.at("header").get<std::string>()) ||
        0 != decodeHashList(source_branch, kernel.at("merkle"))) {
        return rejectProof(rejection, "malformed kernel");
    }
    const int source_height = kernel.at("height").get<int>();
    const size_t source_pos = kernel.at("pos").get<size_t>();
    Transaction source;
    if (source.from_bytes(source_bytes.data(), source_bytes.size()) != (int)source_bytes.size()) {
        return rejectProof(rejection, "bad source tx");
    }
    unsigned char source_txid[32];
    source.getTxid(source_txid, true);
    if (0 != memcmp(source_txid, kernel_input->txid(), 32) || kernel_input->vout() < 0 ||
        (size_t)kernel_input->vout() >= source.m_vout.size()) {
        return rejectProof(rejection, "source is not the kernel prevout");
    }
    if (source.m_vout[kernel_input->vout()]->type() != OutputTypes::STANDARD) {
        return rejectProof(rejection, "kernel output is not standard", true);
    }
    BlockHeader source_header;
    if (source_header.from_bytes(source_header_bytes.data(), source_header_bytes.size()) != 112) {
        return rejectProof(rejection, "bad source header");
    }
    if (source_pos > INT_MAX ||
        0 != hash_merkle_root(root, source_branch, uint256(source_txid, 32), (int)source_pos,
                              is_tx) ||
        0 != memcmp(root.begin(), source_header.getMerkleRoot(), 32)) {
        return rejectProof(rejection, "source tx not in its block");
    }
    uint256 source_block_hash;
    source_header.getBlockHash(source_block_hash);
    if (source_height <= m_request_cp_height) {
        std::vector<uint256> header_branch;
        if (0 != decodeHashList(header_branch, kernel.at("header_branch")) ||
            0 != hash_merkle_root(root, header_branch, source_block_hash, source_height, is_tx) ||
            0 != memcmp(root.begin(), m_request_root.begin(), 32)) {
            return rejectProof(
                rejection, strprintf("source block %d not in the committed chain", source_height));
        }
    } else if (!m_stake_history.contains(source_height, source_block_hash)) {
        return rejectProof(rejection, strprintf("source block %d not verified", source_height));
    }

    if (!stakeSourceDeepEnough(height, source_height, part_params->m_stake_min_confirmations)) {
        return rejectProof(rejection, strprintf("source block %d too shallow", source_height),
                           true);
    }

    uint32_t required_bits{0};
    if (0 != stakeTargetRequired(height, required_bits) ||
        required_bits != block_index->m_header->getBits()) {
        return rejectProof(
            rejection,
            strprintf("bits %08x, required %08x", block_index->m_header->getBits(), required_bits),
            true);
    }

    int64_t amount = source.m_vout[kernel_input->vout()]->value();
    if (!checkStakeKernel(block_index->m_header->getBits(), amount, m_verified_modifier.begin(),
                          (uint32_t)source_header.getBlockTime(), kernel_input->txid(),
                          kernel_input->vout(), (uint32_t)block_index->m_header->getBlockTime())) {
        return rejectProof(rejection, "kernel below target", true);
    }
    std::vector<std::vector<unsigned char>> witness;
    const std::vector<unsigned char> *kernel_script = source.m_vout[kernel_input->vout()]->script();
    if (0 != kernel_input->getWitnessData(witness) || witness.size() != 2 || !kernel_script ||
        !stakeKeyMatchesScript(*kernel_script, witness[1])) {
        return rejectProof(rejection, "block key does not own the kernel output");
    }
    if (!checkBlockSignature(m_context, block_hash, witness[1], blocksig)) {
        return rejectProof(rejection, "bad block signature");
    }

    unsigned char modifier[32];
    stakeModifier(modifier, kernel_input->txid(), m_verified_modifier.begin());
    m_verified_modifier = uint256(modifier, 32);
    block_index->m_stake_modifier = m_verified_modifier;
    m_frontier.append(block_hash.begin());
    m_verified_height = height;
    recordVerifiedBlock(block_hash);
    return true;
}

int Interface::processStakeProofs(std::shared_ptr<ElectrumResponse> response)
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    if (rewindToBestChain()) {
        saveStakeState();
    }
    if (response->m_request.m_watched_id != m_stake_request_id) {
        LOGD("%s stake proofs %d: stale response", coinTicker(), response->m_request_id);
        return 0;
    }
    m_stake_request_id = 0;
    BlockIndex *requested = blockIndexAtHeight(m_verified_height + 1);
    if (!requested || *requested->m_pblock_hash != m_request_block_hash) {
        // Proofs for a block a reorg replaced say nothing about the server
        LOGD("%s stake proofs %d: block %d changed since the request, asking again", coinTicker(),
             response->m_request_id, m_verified_height + 1);
        requestStakeProofs();
        return 0;
    }
    if (response->m_jdata.contains("error")) {
        LOGE("processStakeProofs %s: server error %s", coinTicker(),
             response->m_jdata["error"].dump().c_str());
        return 1;
    }
    int verified_from = m_verified_height;
    try {
        for (const auto &proof : response->m_jdata.at("result").at("proofs")) {
            int height = proof.at("height").get<int>();
            if (height != m_verified_height + 1) {
                throw std::runtime_error(strprintf("proof %d out of order", height));
            }
            BlockIndex *block_index = blockIndexAtHeight(height);
            if (!block_index) {
                throw std::runtime_error(strprintf("header %d not held", height));
            }
            StakeRejection rejection;
            if (!verifyStakeProof(proof, block_index, rejection)) {
                auto ec = electrumClient();
                rejection.height = height;
                rejection.block_hash = *block_index->m_pblock_hash;
                rejection.time = ec ? ec->getTime() : 0;
                rejection.server = ec;
                rejection.server_host = ec ? ec->m_host : "";
                m_stake_rejection = rejection;
                throw std::runtime_error(
                    strprintf("proof %d rejected, block %s, source %s: %s", height,
                              rejection.block_hash.ToString(),
                              rejection.source_txid.empty() ? "unknown" : rejection.source_txid,
                              rejection.reason));
            }
        }
    } catch (const std::exception &e) {
        LOGE("processStakeProofs %s: %s", coinTicker(), e.what());
        if (m_verified_height != verified_from) {
            saveStakeState();
        }
        if (m_stake_rejection.invalid_block && m_stake_rejection.height == m_verified_height + 1 &&
            0 == markBlockFailed(m_stake_rejection.block_hash)) {
            requestStakeProofs();
        }
        return 1;
    }
    if (m_verified_height != verified_from) {
        LOGD("%s stake verified %d to %d", coinTicker(), verified_from + 1, m_verified_height);
        if (m_stake_rejection.height <= m_verified_height) {
            m_stake_rejection = StakeRejection();
        }
        saveStakeState();
        requestStakeProofs();
    }
    return 0;
}

} // namespace part
} // namespace bsx
