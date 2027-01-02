/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "interface.h"

#include <BSXContext.h>
#include <bsx_db.h>
#include <crypto/util.h>
#include <electrum.h>
#include <node_client.h>
#include <util/log.h>
#include <util/str.h>
#include <util/tinyformat.h>

#include <climits>

namespace bsx {

CoinInterface::CoinInterface(BSXContext *context, int chain_type,
                             std::unique_ptr<ChainParams> chain_params)
    : m_context(context), m_chain_type(chain_type),
      m_chain_params(chain_params ? std::move(chain_params)
                                  : std::make_unique<bsx::ChainParams>(chain_type))
{
    m_db = dynamic_cast<BSXDB *>(m_context);
}

std::string CoinInterface::formatAmount(int64_t amount, int display_scale) const
{
    int scale = exp();
    if (display_scale < 0) {
        display_scale = scale;
    }
    return format_amount(amount, scale, display_scale);
}

// The inverse of formatAmount
// r: 0 rejects more decimals than the coin has, > 0 rounds off, < 0 floors.
int CoinInterface::amountFromString(int64_t &out, const std::string &value, int rounding) const
{
    size_t i = 0;
    int64_t sign = 1;
    if (!value.empty() && value[0] == '-') {
        sign = -1;
        i = 1;
    }
    if (i >= value.size()) {
        return 1;
    }

    int64_t ep = 1;
    for (int n = 0; n < exp(); ++n) {
        ep *= 10;
    }

    bool have_dp = false;
    int64_t rv = 0;
    for (; i < value.size(); ++i) {
        const char c = value[i];
        if (c == '.') {
            if (have_dp || rv > std::numeric_limits<int64_t>::max() / ep) {
                return 1;
            }
            rv *= ep;
            have_dp = true;
            continue;
        }
        if (c < '0' || c > '9') {
            return 1;
        }
        const int64_t digit = c - '0';
        if (have_dp) {
            ep /= 10;
            if (ep <= 0) {
                if (rounding == 0) {
                    return 1;
                }
                if (rounding > 0 && digit > 4) {
                    if (rv == std::numeric_limits<int64_t>::max()) {
                        return 1;
                    }
                    rv += 1;
                }
                break;
            }
            if (rv > std::numeric_limits<int64_t>::max() - ep * digit) {
                return 1;
            }
            rv += ep * digit;
        } else {
            if (rv > (std::numeric_limits<int64_t>::max() - digit) / 10) {
                return 1;
            }
            rv = rv * 10 + digit;
        }
    }
    if (!have_dp) {
        if (rv > std::numeric_limits<int64_t>::max() / ep) {
            return 1;
        }
        rv *= ep;
    }

    out = rv * sign;
    return 0;
}

bool CoinInterface::checkFeeRate(int64_t fee_rate, int64_t now, std::string &str_error) const
{
    if (fee_rate < minFeeRate() || fee_rate > maxFeeRate()) {
        str_error = strprintf("%s fee rate %d outside %d..%d", coinTicker(), fee_rate, minFeeRate(),
                              maxFeeRate());
        return false;
    }
    const int64_t ceiling =
        std::max(m_est_fee_rate, FEE_CEILING_MIN_ESTIMATE) * maxFeeRateMultiple();
    if (m_est_fee_rate > 0 && !m_est_fee_rate_from_relay &&
        now - m_est_fee_rate_at < FEE_ESTIMATE_MAX_AGE && fee_rate > ceiling) {
        str_error = strprintf("%s fee rate %d above %d, the most at the estimated %d", coinTicker(),
                              fee_rate, ceiling, m_est_fee_rate);
        return false;
    }
    return checkFeeRateFloor(fee_rate, now, str_error);
}

bool CoinInterface::checkFeeRateFloor(int64_t fee_rate, int64_t now, std::string &str_error) const
{
    if (m_est_low_fee_rate > 0 && now - m_est_low_fee_rate_at < FEE_ESTIMATE_MAX_AGE &&
        fee_rate < m_est_low_fee_rate * LOW_FEE_RATE_PERCENT / 100) {
        str_error =
            strprintf("%s fee rate %d below %d%% of the %d-block estimate %d", coinTicker(),
                      fee_rate, (int)LOW_FEE_RATE_PERCENT, LOW_FEE_CONF_TARGET, m_est_low_fee_rate);
        return false;
    }
    return true;
}

void CoinInterface::dropStaleFeeRates(int64_t now)
{
    for (auto *rates : {&m_server_fee_rates, &m_server_low_fee_rates}) {
        std::erase_if(*rates, [now](const auto &entry) {
            return now - entry.second.second >= FEE_ESTIMATE_MAX_AGE;
        });
    }
}

// The highest fresh estimate, capped at FEE_ESTIMATE_DISPUTE_RATIO times the lowest
static int64_t combinedFeeRate(const std::map<int, std::pair<int64_t, int64_t>> &rates,
                               bool &disputed)
{
    int64_t lowest{std::numeric_limits<int64_t>::max()}, highest{0};
    for (const auto &[id, entry] : rates) {
        lowest = std::min(lowest, entry.first);
        highest = std::max(highest, entry.first);
    }
    disputed = highest > lowest * FEE_ESTIMATE_DISPUTE_RATIO;
    return disputed ? lowest * FEE_ESTIMATE_DISPUTE_RATIO : highest;
}

void CoinInterface::setServerLowFeeRate(int client_id, int64_t fee_rate, int64_t now)
{
    m_server_low_fee_rates[client_id] = {fee_rate, now};
    dropStaleFeeRates(now);
    // The lowest, so a server reporting high can't refuse honest offers
    int64_t lowest{fee_rate};
    for (const auto &[id, entry] : m_server_low_fee_rates) {
        lowest = std::min(lowest, entry.first);
    }
    m_est_low_fee_rate = lowest;
    m_est_low_fee_rate_at = now;
}

void CoinInterface::setServerFeeRate(int client_id, int64_t fee_rate, int64_t now)
{
    m_server_fee_rates[client_id] = {fee_rate, now};
    dropStaleFeeRates(now);
    bool disputed{false};
    const int64_t combined = combinedFeeRate(m_server_fee_rates, disputed);
    if (disputed && !m_fee_estimates_disputed) {
        LOGE("%s: the servers' fee estimates differ by more than %dx, the higher is capped",
             coinTicker(), (int)FEE_ESTIMATE_DISPUTE_RATIO);
    }
    m_fee_estimates_disputed = disputed;
    m_est_fee_rate = combined;
    m_est_fee_rate_at = now;
    m_est_fee_rate_from_relay = false;
}

int CoinInterface::proveDLEAG(std::vector<unsigned char> &proof, std::span<const unsigned char> key,
                              const unsigned char *msg32) const
{
    LOGE("%s: proveDLEAG not supported", coinTicker());
    return 1;
}

int CoinInterface::dleagPubkeys(std::vector<unsigned char> &pk_secp256k1,
                                std::vector<unsigned char> &pk_ed25519,
                                const std::vector<unsigned char> &proof,
                                const unsigned char *msg32) const
{
    LOGE("%s: dleagPubkeys not supported", coinTicker());
    return 1;
}

std::string CoinInterface::addressRefusal(const std::string &address) const
{
    int address_type{0};
    std::vector<unsigned char> address_data;
    return 0 == decodeAddress(address_type, address_data, address) ? "" : "invalid";
}

int CoinInterface::addPaymentOutputs(bsx::Transaction &tx, const std::string &address,
                                     int64_t value) const
{
    std::vector<unsigned char> script;
    if (0 != getScriptForAddress(script, address)) {
        return 1;
    }
    auto txout = tx.makeOutput();
    *txout->script() = script;
    txout->setValue(value);
    tx.m_vout.push_back(std::move(txout));
    return 0;
}

int CoinInterface::getTxid(std::vector<unsigned char> &txid, std::vector<unsigned char> &tx_data,
                           bool allow_witness)
{
    auto tx = getTransaction();
    int rv = tx->from_bytes(tx_data.data(), tx_data.size(), allow_witness);
    if (rv <= 0) {
        LOGE("getTxid from_bytes failed");
        return rv;
    }
    if ((size_t)rv != tx_data.size()) {
        LOGE("getTxid: bytes after the tx");
        return 1;
    }
    txid.resize(32);
    rv = tx->getTxid(txid.data());
    if (rv != 0) {
        LOGE("getTxid failed");
        return rv;
    }
    return 0;
}

int CoinInterface::getTxOutput(std::vector<unsigned char> &script, int64_t &value,
                               const std::vector<unsigned char> &tx_data, int n)
{
    auto tx = getTransaction();
    int rv = tx->from_bytes(tx_data.data(), tx_data.size(), /* allow_witness */ true);
    if (rv <= 0 || (size_t)rv != tx_data.size()) {
        LOGE("getTxOutput from_bytes failed");
        return 1;
    }
    if (n < 0 || n >= (int)tx->m_vout.size()) {
        LOGE("getTxOutput invalid output index %d of %zu", n, tx->m_vout.size());
        return 1;
    }
    if (!tx->m_vout[n]->script()) {
        LOGE("getTxOutput output %d has no script", n);
        return 1;
    }
    script = *tx->m_vout[n]->script();
    value = tx->m_vout[n]->value();
    return 0;
}

int CoinInterface::findTxOutputForScript(int &out_n, const std::vector<unsigned char> &tx_data,
                                         const std::vector<unsigned char> &script)
{
    auto tx = getTransaction();
    const int rv = tx->from_bytes(tx_data.data(), tx_data.size(), /* allow_witness */ true);
    if (rv <= 0 || (size_t)rv != tx_data.size()) {
        LOGE("findTxOutputForScript from_bytes failed");
        return 1;
    }
    for (size_t n = 0; n < tx->m_vout.size(); ++n) {
        const auto *out_script = tx->m_vout[n]->script();
        if (out_script && *out_script == script) {
            out_n = (int)n;
            return 0;
        }
    }
    return 1;
}

int CoinInterface::findTxOutputForTxOut(int &out_n, const std::vector<unsigned char> &tx_data,
                                        const std::vector<unsigned char> &txout_data)
{
    auto tx = getTransaction();
    const int rv = tx->from_bytes(tx_data.data(), tx_data.size(), /* allow_witness */ true);
    if (rv <= 0 || (size_t)rv != tx_data.size()) {
        LOGE("findTxOutputForTxOut from_bytes failed");
        return 1;
    }
    auto txout = tx->makeOutput();
    if (txout->from_bytes(txout_data.data(), txout_data.size()) <= 0 || !txout->script()) {
        LOGE("findTxOutputForTxOut txout from_bytes failed");
        return 1;
    }
    for (size_t n = 0; n < tx->m_vout.size(); ++n) {
        const auto *out_script = tx->m_vout[n]->script();
        if (out_script && *out_script == *txout->script() &&
            tx->m_vout[n]->value() == txout->value()) {
            out_n = (int)n;
            return 0;
        }
    }
    return 1;
}

int CoinInterface::findTxInputSpending(int &input_n, const std::vector<unsigned char> &tx_data,
                                       const std::vector<unsigned char> &prev_txid, int prev_n)
{
    if (prev_txid.size() != 32) {
        return 1;
    }
    auto tx = getTransaction();
    const int rv = tx->from_bytes(tx_data.data(), tx_data.size(), /* allow_witness */ true);
    if (rv <= 0 || (size_t)rv != tx_data.size()) {
        LOGE("findTxInputSpending from_bytes failed");
        return 1;
    }
    unsigned char prev_hash[32];
    memcpy_reverse(prev_hash, prev_txid.data(), 32);
    for (size_t n = 0; n < tx->m_vin.size(); ++n) {
        const auto &input = tx->m_vin[n];
        if (input->vout() == prev_n && 0 == memcmp(input->txid(), prev_hash, 32)) {
            input_n = (int)n;
            return 0;
        }
    }
    return 1;
}

int CoinInterface::findTxSpendableOutput(int &out_n, const std::vector<unsigned char> &tx_data)
{
    LOGE("findTxSpendableOutput is not implemented for %s", coinTicker());
    return 1;
}

int CoinInterface::getMercyKeyshare(std::vector<unsigned char> &keyshare,
                                    const std::vector<unsigned char> &tx_data)
{
    LOGE("getMercyKeyshare is not implemented for %s", coinTicker());
    return 1;
}

int CoinInterface::getMercyPrevout(int &n, const std::vector<unsigned char> &swipe_tx_data)
{
    LOGE("getMercyPrevout is not implemented for %s", coinTicker());
    return 1;
}

int CoinInterface::getMercyWatchVouts(std::vector<int> &vouts,
                                      const std::vector<unsigned char> &swipe_tx_data)
{
    LOGE("getMercyWatchVouts is not implemented for %s", coinTicker());
    return 1;
}

int CoinInterface::createMercyTx(std::vector<unsigned char> &out,
                                 const std::vector<unsigned char> &swipe_tx_data,
                                 std::span<const unsigned char> keyshare,
                                 const std::vector<unsigned char> &script_to,
                                 const std::span<const unsigned char> key, int64_t fee_rate,
                                 std::string &str_error)
{
    str_error = strprintf("createMercyTx is not implemented for %s", coinTicker());
    return 1;
}

int CoinInterface::getTxNumOutputs(const std::vector<unsigned char> &tx_data)
{
    auto tx = getTransaction();
    int rv = tx->from_bytes(tx_data.data(), tx_data.size(), /* allow_witness */ true);
    if (rv <= 0 || (size_t)rv != tx_data.size()) {
        LOGE("getTxNumOutputs from_bytes failed");
        return -1;
    }
    return (int)tx->m_vout.size();
}

int64_t CoinInterface::feeForVSize(int64_t fee_rate, int64_t vsize)
{
    if (fee_rate > 0 && vsize > INT64_MAX / fee_rate) {
        return INT64_MAX / 1000 + 1;
    }
    const int64_t fee = fee_rate * vsize;
    return fee / 1000 + (fee % 1000 > 0 ? 1 : 0);
}

bool CoinInterface::isValidTx(const unsigned char *data, size_t data_len) const
{
    auto tx = getTransaction();
    int rv = tx->from_bytes(data, data_len, /* allow_witness */ true);
    return rv > 0 && (size_t)rv == data_len && !tx->m_vin.empty() && !tx->m_vout.empty();
}

int CoinInterface::getChainHeight() const
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    if (!m_best_block) {
        return -1;
    }
    return m_best_block->m_height;
}

int64_t CoinInterface::getChainTime() const
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    if (!m_best_block || !m_best_block->m_header) {
        return -1;
    }
    return m_best_block->getBlockTime();
}

int64_t CoinInterface::getMedianChainTimePast(int height) const
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    int64_t pmedian[MEDIAN_TIME_SPAN];
    int64_t *pbegin = &pmedian[MEDIAN_TIME_SPAN];
    int64_t *pend = &pmedian[MEDIAN_TIME_SPAN];

    const BlockIndex *pindex = m_best_block;
    if (height > 0) {
        while (pindex && pindex->m_height > height) {
            pindex = pindex->m_prev;
        }
        // Headers are only kept back to the anchor, so an older height is
        // unknown rather than mature
        if (!pindex || pindex->m_height != height) {
            return -1;
        }
    }
    int lowest{-1};
    for (; pbegin != pmedian && pindex; pindex = pindex->m_prev) {
        *(--pbegin) = pindex->getBlockTime();
        lowest = pindex->m_height;
    }
    // Without the older headers the median of the rest is later than the block's own
    if (pbegin == pend || (pbegin != pmedian && lowest > 0)) {
        return -1;
    }

    std::sort(pbegin, pend);
    return pbegin[(pend - pbegin) / 2];
}

void CoinInterface::setServerTipHeight(int client_id, int height)
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    m_server_tip_heights[client_id] = height;
}

bool CoinInterface::chainSynced(int64_t now)
{
    std::vector<int> live_ids;
    for (const auto &client : chainClients()) {
        if (client->live(now)) {
            live_ids.push_back(client->m_client_id);
        }
    }
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    // The highest live claim, so a server hiding blocks cannot end the wait early
    int tip_height{0};
    for (int client_id : live_ids) {
        auto it = m_server_tip_heights.find(client_id);
        if (it != m_server_tip_heights.end() && !tipUnbacked(client_id, it->second, now)) {
            tip_height = std::max(tip_height, it->second);
        }
    }
    return !m_anchor_disputed && m_best_block && tip_height > 0 &&
           m_best_block->m_height >= tip_height;
}

BlockIndex *CoinInterface::newChainAnchor(int height, const uint256 &chain_work,
                                          std::shared_ptr<BlockHeader> header,
                                          std::shared_ptr<BlockHeader> parent)
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    if (m_anchor_block) {
        LOGW("Chain anchor already set");
        return nullptr;
    }
    uint256 block_hash;
    if (0 != header->getBlockHash(block_hash)) {
        LOGI("newChainAnchor getBlockHash failed");
        return nullptr;
    }

    if (!checkBlockHeader(height, header)) {
        LOGE("newChainAnchor: %s Block header %s - Failed validation", coinTicker(),
             block_hash.ToString().c_str());
        return nullptr;
    }

    const int interval = m_chain_params->retargetInterval();
    const bool retargets = interval > 0 && !m_chain_params->m_pow_no_retargeting;
    if (retargets && height % interval != 0) {
        LOGE("New chain anchor %s: %d does not start a retarget period", coinTicker(), height);
        return nullptr;
    }
    uint256 parent_hash;
    if (height > 0 && parent) {
        const auto p_prev_hash = header->getPrevHash();
        if (!p_prev_hash || 0 != parent->getBlockHash(parent_hash) ||
            parent_hash != uint256(p_prev_hash, 32)) {
            parent_hash.SetNull();
        }
    }
    if (retargets && height > 0 && parent_hash.IsNull()) {
        LOGE("New chain anchor %s: %d, parent header missing or not its parent", coinTicker(),
             height);
        return nullptr;
    }

    if (m_chain_params->m_assume_valid_height > 0) {
        // The glue may anchor above the shipped checkpoint but never below it, and
        // never a different block at the checkpoint height: a lying glue cannot move
        // the root earlier or swap the pinned block.
        if (height < m_chain_params->m_assume_valid_height) {
            LOGE("New chain anchor %s: %d below the pinned height %d", coinTicker(), height,
                 m_chain_params->m_assume_valid_height);
            return nullptr;
        }
        if (height == m_chain_params->m_assume_valid_height &&
            block_hash != m_chain_params->m_assume_valid_hash) {
            LOGE("New chain anchor %s: %d is not the pinned block %s", coinTicker(), height,
                 m_chain_params->m_assume_valid_hash.ToString().c_str());
            return nullptr;
        }
        // The claim must at least cover the checkpoint plus the anchor's own block,
        // whose work is derived from its bits rather than taken on the server's word.
        const arith_uint256 min_work = UintToArith256(m_chain_params->m_minimum_chainwork);
        const arith_uint256 anchor_work = GetBlockProof(header->getBits());
        if (UintToArith256(chain_work) < min_work + anchor_work) {
            LOGE("New chain anchor %s: %d, %s chainwork below minimum %s plus the anchor's work %s",
                 coinTicker(), height, block_hash.ToString().c_str(),
                 ArithToUint256(min_work).ToString().c_str(),
                 ArithToUint256(anchor_work).ToString().c_str());
            return nullptr;
        }
        // The target can ease by at most 4x per retarget, so over the gap from the
        // checkpoint the anchor's work per block can't fall below the checkpoint's
        // divided by that. Skipped where the min-difficulty rule applies (testnet),
        // which can drop the target without a retarget.
        // The height is the glue's claim, so the easing stops at two retargets.
        if (m_chain_params->m_assume_valid_bits > 0 && interval > 0 &&
            !m_chain_params->m_pow_allow_min_difficulty_blocks) {
            const int retargets =
                height / interval - m_chain_params->m_assume_valid_height / interval;
            arith_uint256 checkpoint_work = GetBlockProof(m_chain_params->m_assume_valid_bits);
            checkpoint_work >>= 2 * std::min(retargets, 2);
            if (anchor_work < checkpoint_work) {
                LOGE("New chain anchor %s: %d work %s below the checkpoint's %s after %d "
                     "retargets",
                     coinTicker(), height, ArithToUint256(anchor_work).ToString().c_str(),
                     ArithToUint256(checkpoint_work).ToString().c_str(), retargets);
                return nullptr;
            }
        }
    }

    BlockIndex block_index;
    block_index.m_header = header;

    auto [mi, inserted] = m_block_index.try_emplace(block_hash, std::move(block_index));
    if (!inserted) {
        LOGD("Have %s block %s", coinTicker(), block_hash.ToString().c_str());
        if (mi->second.m_chain_work.bits() == 0) {
            LOGD("Updating chainwork");
            mi->second.m_chain_work = UintToArith256(chain_work);
        }
        writeBlockIndexToDB(mi->second, true);
        return &mi->second;
    }
    LOGI("New chain anchor %s: %d, %s", coinTicker(), height, block_hash.ToString().c_str());

    mi->second.m_height = height;
    mi->second.m_pblock_hash = &(mi->first);

    mi->second.m_chain_work = UintToArith256(chain_work);
    if (!m_best_block || mi->second.m_chain_work > m_best_block->m_chain_work) {
        // TODO: Disconnect blocks
        m_best_block = &mi->second;
    }
    m_anchor_block = &mi->second;

    const BlockIndex *new_parent = nullptr;
    if (!parent_hash.IsNull()) {
        auto [pi, parent_inserted] = m_block_index.try_emplace(parent_hash);
        if (parent_inserted) {
            pi->second.m_header = parent;
            pi->second.m_height = height - 1;
            pi->second.m_pblock_hash = &pi->first;
            new_parent = &pi->second;
        }
        mi->second.m_prev = &pi->second;
    }
    if (!m_loading_block_index && m_db) {
        const bool open_here = !m_db->isDBOpen();
        if (open_here && 0 != m_db->openDB()) {
            LOGE("newChainAnchor %s %d, DB open failed", coinTicker(), height);
        } else {
            int rv = m_db->savepoint("chain_anchor");
            if (rv == 0) {
                rv |= writeBlockIndexToDB(mi->second, true);
                if (new_parent) {
                    rv |= writeBlockIndexToDB(*new_parent);
                }
                if (rv != 0 || 0 != m_db->releaseSavepoint("chain_anchor")) {
                    m_db->rollbackToSavepoint("chain_anchor");
                }
            }
            if (open_here) {
                m_db->closeDB();
            }
        }
    }

    if (m_pending_tip_height > height) {
        requestBlockHeaders(height + 1, m_pending_tip_height - height);
    }
    m_pending_tip_height = 0;

    return &mi->second;
}

BlockIndex *CoinInterface::newBlockHeader(int height, std::shared_ptr<BlockHeader> header)
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    uint256 block_hash;
    if (0 != header->getBlockHash(block_hash)) {
        LOGI("newChainAnchor getBlockHash failed");
        return nullptr;
    }

    const auto p_prev_hash = header->getPrevHash();
    if (!p_prev_hash) {
        LOGW("Could not get prev block hash");
        return nullptr;
    }
    uint256 i_prev_block_hash(p_prev_hash, 32);

    BlockIndex *block_index =
        insertBlockHeader(height, header, block_hash, i_prev_block_hash, false);
    if (!m_loading_block_index) {
        requestStakeProofs();
    }
    return block_index;
}

BlockIndex *CoinInterface::newBlockHeaderDBLock(int height, std::shared_ptr<BlockHeader> header)
{
    if (!m_db) {
        LOGE("DB is not set");
        return nullptr;
    }
    BSX_SCOPED_LOCK lock(m_db->m_mtx_db);
    return newBlockHeader(height, header);
}

BlockIndex *CoinInterface::newChainAnchorDBLock(int height, const uint256 &chain_work,
                                                std::shared_ptr<BlockHeader> header,
                                                std::shared_ptr<BlockHeader> parent)
{
    if (!m_db) {
        LOGE("DB is not set");
        return nullptr;
    }
    BSX_SCOPED_LOCK lock(m_db->m_mtx_db);
    return newChainAnchor(height, chain_work, header, parent);
}

int CoinInterface::createOwnershipProofTx(std::vector<unsigned char> &tx_out,
                                          const std::vector<SwapInput> &inputs,
                                          const unsigned char *commitment) const
{
    if (inputs.empty() || !inputs[0].m_output) {
        return 1;
    }
    auto tx = getTransaction();
    tx->setVersion(txVersion());
    tx->setLocktime(OWNERSHIP_PROOF_LOCKTIME);
    int64_t total_in{0};
    for (const auto &input : inputs) {
        auto txin = tx->makeInput();
        if (!input.m_output || 0 != txin->setPrevout(input.m_outpoint.get())) {
            return 1;
        }
        txin->setSequence(0xfffffffe);
        tx->m_vin.push_back(std::move(txin));
        total_in += input.m_output->value();
    }
    auto commitment_out = tx->makeOutput();
    commitment_out->setValue(0);
    *commitment_out->script() = {0x6a, 0x20};
    commitment_out->script()->insert(commitment_out->script()->end(), commitment, commitment + 32);
    tx->m_vout.push_back(std::move(commitment_out));
    auto return_out = tx->makeOutput();
    return_out->setValue(total_in);
    *return_out->script() = *inputs[0].m_output->script();
    tx->m_vout.push_back(std::move(return_out));
    return tx->to_bytes(tx_out, false, /* with_witness */ true) > 0 ? 0 : 1;
}

BlockIndex *CoinInterface::getBlockIndex(const uint256 &block_hash)
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);

    auto it = m_block_index.find(block_hash);
    if (it != m_block_index.end()) {
        return &it->second;
    }
    return nullptr;
}

BlockIndex *CoinInterface::getBestChainBlockIndex(const uint256 &block_hash)
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);

    auto it = m_block_index.find(block_hash);
    if (it == m_block_index.end() || blockIndexAtHeight(it->second.m_height) != &it->second) {
        return nullptr;
    }
    return &it->second;
}

BlockIndex *CoinInterface::getBlockIndexAtHeight(int height)
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    return blockIndexAtHeight(height);
}

BlockIndex *CoinInterface::blockIndexAtHeight(int height)
{

    // Linear walk from the tip; misses stop at the anchor. The returned pointer
    // stays valid after the lock drops because m_block_index is node-based,
    // same convention as getBlockIndex.
    BlockIndex *pindex = m_best_block;
    while (pindex && pindex->m_height > height) {
        pindex = pindex->m_prev;
    }
    if (!pindex || pindex->m_height != height) {
        return nullptr;
    }
    return pindex;
}

static std::string failedBlocksKey(int coin_type)
{
    return strprintf("failed_blocks_%d", coin_type);
}

void CoinInterface::loadFailedBlocks()
{
    if (m_failed_blocks_loaded || !m_db) {
        return;
    }
    m_failed_blocks_loaded = true;
    const bool open_here = !m_db->isDBOpen();
    if (open_here && 0 != m_db->openDB()) {
        LOGE("loadFailedBlocks %s: DB open failed", coinTicker());
        return;
    }
    std::string text;
    if (0 == m_db->getKVString(failedBlocksKey(coinType()), text)) {
        const nlohmann::json j = nlohmann::json::parse(text, nullptr, false);
        for (const auto &entry : j.is_array() ? j : nlohmann::json::array()) {
            std::vector<unsigned char> hash;
            if (entry.is_object() && 0 == decode_hex(hash, entry.value("hash", "")) &&
                hash.size() == 32) {
                m_failed_blocks[uint256(hash.data(), 32)] = entry.value("height", 0);
            }
        }
    }
    if (open_here) {
        m_db->closeDB();
    }
}

int CoinInterface::saveFailedBlocks()
{
    if (!m_db) {
        return 1;
    }
    const bool open_here = !m_db->isDBOpen();
    if (open_here && 0 != m_db->openDB()) {
        LOGE("saveFailedBlocks %s: DB open failed", coinTicker());
        return 1;
    }
    nlohmann::json j = nlohmann::json::array();
    for (const auto &[hash, height] : m_failed_blocks) {
        j.push_back({{"hash", hex_str(hash.begin(), 32)}, {"height", height}});
    }
    const int rv = m_failed_blocks.empty()
                       ? m_db->deleteKVString(failedBlocksKey(coinType()))
                       : m_db->setKVString(failedBlocksKey(coinType()), j.dump());
    if (open_here) {
        m_db->closeDB();
    }
    return rv == 0 || m_failed_blocks.empty() ? 0 : 1;
}

bool CoinInterface::onFailedBranch(const BlockIndex *block_index)
{
    loadFailedBlocks();
    if (m_failed_blocks.empty()) {
        return false;
    }
    int lowest = INT_MAX;
    for (const auto &[hash, height] : m_failed_blocks) {
        lowest = std::min(lowest, height);
    }
    for (const BlockIndex *p = block_index; p && p->m_height >= lowest; p = p->m_prev) {
        if (p->m_pblock_hash && m_failed_blocks.count(*p->m_pblock_hash)) {
            return true;
        }
    }
    return false;
}

void CoinInterface::selectBestBlock()
{
    BlockIndex *best{nullptr};
    for (auto &[hash, index] : m_block_index) {
        if (!index.m_pblock_hash || onFailedBranch(&index)) {
            continue;
        }
        if (!best || index.m_chain_work > best->m_chain_work) {
            best = &index;
        }
    }
    if (!best || best == m_best_block) {
        return;
    }
    // The stored rows are the best chain, one per height: rewrite them from where the chains meet
    std::vector<BlockIndex *> connect;
    for (BlockIndex *p = best; p; p = p->m_prev) {
        BlockIndex *q = m_best_block;
        while (q && q->m_height > p->m_height) {
            q = q->m_prev;
        }
        if (q == p) {
            break;
        }
        connect.push_back(p);
    }
    for (auto it = connect.rbegin(); it != connect.rend(); ++it) {
        writeBlockIndexToDB(**it);
    }
    if (m_db && !m_loading_block_index) {
        const bool open_here = !m_db->isDBOpen();
        if (!open_here || 0 == m_db->openDB()) {
            if (0 != m_db->deleteBlockIndicesAbove(coinType(), best->m_height)) {
                LOGE("selectBestBlock %s: removing rows above %d failed", coinTicker(),
                     best->m_height);
            }
            if (open_here) {
                m_db->closeDB();
            }
        }
    }
    LOGW("%s best block now %d %s", coinTicker(), best->m_height, best->getHashHex().c_str());
    m_best_block = best;
}

int CoinInterface::markBlockFailed(const uint256 &block_hash)
{
    loadFailedBlocks();
    const auto it = m_block_index.find(block_hash);
    if (it == m_block_index.end()) {
        return 1;
    }
    if (!m_failed_blocks.emplace(block_hash, it->second.m_height).second) {
        return 0;
    }
    LOGW("%s block %d %s failed, it and the blocks built on it can't be best", coinTicker(),
         it->second.m_height, block_hash.ToString().c_str());
    if (0 != saveFailedBlocks()) {
        LOGE("markBlockFailed %s: storing the failed block failed", coinTicker());
    }
    if (m_best_block && onFailedBranch(m_best_block)) {
        selectBestBlock();
    }
    return 0;
}

int CoinInterface::clearFailedBlocks()
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    loadFailedBlocks();
    const size_t cleared = m_failed_blocks.size();
    m_failed_blocks.clear();
    if (0 != saveFailedBlocks()) {
        return 1;
    }
    selectBestBlock();
    failedBlocksCleared();
    LOGI("%s cleared %zu failed blocks", coinTicker(), cleared);
    return 0;
}

size_t CoinInterface::numFailedBlocks()
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    loadFailedBlocks();
    return m_failed_blocks.size();
}

int CoinInterface::getMemStats(nlohmann::json &ji)
{
    {
        BSX_SCOPED_LOCK lock(m_mtx_chain);
        ji["block_index"] = m_block_index.size();
        ji["block_header_requests"] = m_block_header_requests.size();
        size_t pending_headers{0};
        for (const auto &bhr : m_block_header_requests) {
            pending_headers += bhr.second->m_pending_headers.size();
        }
        ji["pending_headers"] = pending_headers;
    }

    // Outside m_mtx_chain: the listener thread holds the electrum mutexes and
    // reaches the chain lock from processNewHeaderMessage.
    nlohmann::json j_servers = nlohmann::json::array();
    for (const auto &client : electrumServers()) {
        nlohmann::json j_client;
        j_client["host"] = client->m_host;
        {
            BSX_SCOPED_LOCK lock(client->m_mtx_req);
            j_client["requests"] = client->m_request_map.size();
        }
        {
            BSX_SCOPED_LOCK lock(client->m_mtx_response);
            j_client["responses"] = client->m_responses.size();
        }
        j_servers.push_back(j_client);
    }
    ji["electrum"] = j_servers;
    return 0;
}

int CoinInterface::processChainTip(std::shared_ptr<ElectrumResponse> response)
{
    // The reply to blockchain.headers.subscribe, carrying the tip as it was when the
    // subscription was made.  Every block after it arrives as a notification instead.
    if (!response->m_jdata.contains("result")) {
        LOGE("processChainTip %s: Malformed json response", coinTicker());
        return 1;
    }
    const auto &jheader = response->m_jdata["result"];
    if (!jheader.is_object() || !jheader.contains("height") ||
        !jheader["height"].is_number_integer() || !jheader.contains("hex") ||
        !jheader["hex"].is_string()) {
        LOGE("processChainTip %s: Malformed block header", coinTicker());
        return 1;
    }
    int height = jheader["height"].get<int>();
    std::string block_hex = jheader["hex"].get<std::string>();
    std::vector<unsigned char> block_data;

    auto block_header = getBlockHeader();
    if (0 != bsx::decode_hex(block_data, block_hex) ||
        0 >= block_header->from_bytes(block_data.data(), block_data.size())) {
        LOGE("processChainTip %s: Failed to decode block header", coinTicker());
        return 1;
    }
    LOGI("processChainTip %s: height %d", coinTicker(), height);

    setServerTipHeight(response->m_client_id, height);
    // The caller already holds the db lock, so not the DBLock variant.
    newBlockHeader(height, block_header);
    return 0;
}

int CoinInterface::processBlockHeaders(std::shared_ptr<ElectrumResponse> response)
{
    LOGD("processBlockHeaders %s %d", coinTicker(), response->m_request_id);
    BSX_SCOPED_LOCK lock(m_mtx_chain);

    try {
        const auto &jdata = response->m_jdata["result"];
        auto it_bhr = m_block_header_requests.find(response->m_request.m_watched_id);
        if (it_bhr == m_block_header_requests.end()) {
            throw std::runtime_error("Header request not found");
        }
        if (!jdata.contains("count") || !jdata.contains("hex")) {
            throw std::runtime_error("Malformed json response");
        }
        int count = jdata["count"].get<int>();
        LOGD("processBlockHeaders %s %d, count %d", coinTicker(), response->m_request_id, count);
        if (count < 0 || count > it_bhr->second->m_count) {
            throw std::runtime_error(
                strprintf("Header count %d outside 0..%d", count, it_bhr->second->m_count));
        }
        std::string hex_data = jdata["hex"].get<std::string>();
        std::vector<unsigned char> data;
        if (0 != bsx::decode_hex(data, hex_data)) {
            throw std::runtime_error("Failed to decode data");
        }

        int start_height = it_bhr->second->m_start_height;

        uint256 last_hash;
        int request_previous{-1};
        const size_t index_size = m_block_index.size();
        int lowest_inserted{-1}, highest_inserted{-1};
        auto noteInserted = [&](int height) {
            if (lowest_inserted < 0 || height < lowest_inserted) {
                lowest_inserted = height;
            }
            highest_inserted = std::max(highest_inserted, height);
        };
        int nb;
        size_t o{0};
        for (int i = 0; i < count; i++) {
            int height = start_height + i;
            auto bh = getBlockHeader();
            nb = bh->from_bytes(data.data() + o, data.size() - o);
            if (nb <= 0) {
                throw std::runtime_error(
                    strprintf("Failed to decode block %d, height %d", i, height));
            }
            o += nb;
            auto block_hash = bh->getHash();

            const auto p_prev_hash = bh->getPrevHash();
            if (!p_prev_hash) {
                throw std::runtime_error(strprintf("Could not get prev block hash %d", i));
            }
            uint256 i_prev_block_hash(p_prev_hash, 32);

            if (request_previous > -1) {
                it_bhr->second->m_pending_headers[height] = bh;
                continue;
            }

            if (last_hash.IsNull()) {
                // First header
                auto prev_bi = m_block_index.find(i_prev_block_hash);
                if (prev_bi == m_block_index.end()) {
                    LOGW("Previous block %s not found for start block %d",
                         i_prev_block_hash.ToString().c_str(), height);

                    it_bhr->second->m_pending_headers[height] = bh;
                    int anchor_height = m_anchor_block ? m_anchor_block->m_height : 0;

                    request_previous =
                        std::max(anchor_height + 1, start_height - m_num_request_prev);
                    if (start_height - request_previous <= 0) {
                        throw std::runtime_error("TODO: re-anchor block chain");
                    }
                }
            } else {
                if (i_prev_block_hash != last_hash) {
                    throw std::runtime_error(strprintf("Non contiguous headers %d", i));
                }
            }
            last_hash = block_hash;

            if (request_previous > -1) {
                it_bhr->second->m_pending_headers[height] = bh;
                continue;
            }
            auto block_index = insertBlockHeader(height, bh, block_hash, i_prev_block_hash, true);
            if (!block_index) {
                throw std::runtime_error(strprintf("Failed to insert block header %s %d",
                                                   block_hash.ToString().c_str(), height));
            }
            noteInserted(height);
        }

        if (o != data.size()) {
            throw std::runtime_error(
                strprintf("Header data runs %zu bytes past %d headers", data.size() - o, count));
        }

        if (request_previous > -1) {
            int count = start_height - request_previous;
            LOGW("Requesting %d older %s blocks from height %d", count, coinTicker(),
                 request_previous);
            auto ec = electrumClient();
            if (!ec) {
                throw std::runtime_error("Could not get electrum client");
            }
            auto block_req = it_bhr->second;

            block_req->m_time = ec->getTime();
            block_req->m_start_height = request_previous;
            block_req->m_count = count;
            block_req->m_block_source_id = ec->m_client_id;
            ec->getBlockHeaders(it_bhr->first, block_req->m_start_height, count);
            return 0;
        }

        for (const auto &[height, bh] : it_bhr->second->m_pending_headers) {
            auto block_hash = bh->getHash();
            const auto p_prev_hash = bh->getPrevHash();
            if (!p_prev_hash) {
                throw std::runtime_error(strprintf("Could not get prev block hash %d", height));
            }
            uint256 i_prev_block_hash(p_prev_hash, 32);
            if (i_prev_block_hash != last_hash) {
                throw std::runtime_error(strprintf("Non contiguous headers, height %d", height));
            }
            last_hash = block_hash;
            auto block_index = insertBlockHeader(height, bh, block_hash, i_prev_block_hash, true);
            if (!block_index) {
                throw std::runtime_error(strprintf("Failed to insert block header %s %d",
                                                   block_hash.ToString().c_str(), height));
            }
            noteInserted(height);
        }
        const size_t new_headers = m_block_index.size() - index_size;
        if (!(m_context && m_context->debug()) && new_headers > 0 && m_best_block) {
            LOGI("New block headers %s: %zu in %d to %d, best %d, %s, work: %s", coinTicker(),
                 new_headers, lowest_inserted, highest_inserted, m_best_block->m_height,
                 m_best_block->getHashHex().c_str(),
                 ArithToUint256(m_best_block->m_chain_work).ToString().c_str());
        }
        requestStakeProofs();
    } catch (const std::exception &e) {
        LOGE("processBlockHeaders %s exception %s", coinTicker(), e.what());
        m_block_header_requests.erase(response->m_request.m_watched_id);
        return 1;
    }

    m_block_header_requests.erase(response->m_request.m_watched_id);
    return 0;
}

// The glue server's chainAnchorHeight offset, rounded down as newChainAnchor requires
int CoinInterface::anchorHeightForTip(int tip_height) const
{
    const int height = std::max(tip_height - 11, 0);
    const int interval = m_chain_params->retargetInterval();
    const bool retargets = interval > 0 && !m_chain_params->m_pow_no_retargeting;
    return retargets ? height - height % interval : height;
}

int CoinInterface::anchorHeight()
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    return m_anchor_block ? m_anchor_block->m_height : -1;
}

bool CoinInterface::anchorBlock(int &height, uint256 &hash)
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    if (!m_anchor_block || !m_anchor_block->m_pblock_hash) {
        return false;
    }
    height = m_anchor_block->m_height;
    hash = *m_anchor_block->m_pblock_hash;
    return true;
}

void CoinInterface::setAnchorDisputed(bool disputed)
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    m_anchor_disputed = disputed;
}

int CoinInterface::loadBlockIndex()
{

    if (m_height_lowest_active == -1) {
        // Nothing to do - get new anchor header from GS
        // TODO: Remove old index?
        return 0;
    }
    LOGI("loadBlockIndex %s lowest block height of active swaps %d", coinTicker(),
         m_height_lowest_active);

    // Get highest anchor header below m_height_lowest_active

    if (!m_db) {
        LOGE("DB is not set");
        return 1;
    }
    BSX_SCOPED_LOCK lock(m_db->m_mtx_db);
    if (0 != m_db->openDB()) {
        LOGE("DB open failed");
        return 1;
    }
    BlockIndexData bi_data;
    int rv = m_db->getAnchorHeader(bi_data, coinType(), m_height_lowest_active);
    if (rv != 0 || bi_data.m_header_data.empty() || bi_data.m_chain_work.size() != 32) {
        m_db->closeDB();
        LOGE("getAnchorHeader failed");
        return 1;
    }

    auto block_header = getBlockHeader();
    if (0 >= block_header->from_bytes(bi_data.m_header_data.data(), bi_data.m_header_data.size())) {
        m_db->closeDB();
        LOGE("Failed to decode block header");
        return 1;
    }

    uint256 chain_work(bi_data.m_chain_work.data(), 32);
    const int anchor_height = bi_data.m_block_height;

    DBCursor cursor;
    QueryOptions query_opts;
    std::shared_ptr<BlockHeader> parent_header;
    query_opts.m_filters = {FilterData("block_height", ComparisonTypes::GTE, anchor_height - 1),
                            FilterData("block_height", ComparisonTypes::LT, anchor_height)};
    if (anchor_height > 0 && 0 == m_db->prepareBlockIndexQuery(cursor, coinType(), query_opts) &&
        0 == m_db->stepBlockIndexQuery(cursor, bi_data)) {
        parent_header = getBlockHeader();
        if (0 >=
            parent_header->from_bytes(bi_data.m_header_data.data(), bi_data.m_header_data.size())) {
            parent_header.reset();
        }
    }
    m_db->closeCursor(cursor);

    m_loading_block_index = true;

    BlockIndex *anchor = newChainAnchor(anchor_height, chain_work, block_header, parent_header);
    if (!anchor) {
        m_db->closeDB();
        m_loading_block_index = false;
        LOGE("Failed to set chain anchor");
        return 1;
    }

    query_opts.m_filters = {FilterData("block_height", ComparisonTypes::GT, anchor_height)};
    query_opts.m_sorts = {SortData("block_height", SortTypes::ASC)};
    rv = m_db->prepareBlockIndexQuery(cursor, coinType(), query_opts);
    if (rv != 0) {
        LOGE("prepareBlockIndexQuery failed");
        m_db->closeCursor(cursor);
        m_db->closeDB();
        m_loading_block_index = false;
        return 1;
    }
    int headers_inserted{1}; // Count anchor
    while (0 == m_db->stepBlockIndexQuery(cursor, bi_data)) {
        auto block_header = getBlockHeader();
        if (0 >=
            block_header->from_bytes(bi_data.m_header_data.data(), bi_data.m_header_data.size())) {
            LOGE("failed to decode block header");
            continue;
        }
        auto block_index = newBlockHeader(bi_data.m_block_height, block_header);
        if (!block_index) {
            continue;
        }
        headers_inserted++;
    }
    LOGI("Loaded %d %s block headers", headers_inserted, coinTicker());

    m_db->closeCursor(cursor);
    m_db->closeDB();
    m_loading_block_index = false;
    return 0;
}

int CoinInterface::lowerAnchorHeight(int height) const
{
    const int interval = m_chain_params->retargetInterval();
    const bool retargets = interval > 0 && !m_chain_params->m_pow_no_retargeting;
    int lower = retargets ? height - height % interval : height;
    const int pinned = m_chain_params->m_assume_valid_height;
    if (pinned > 0 && lower < pinned) {
        lower = retargets ? (pinned + interval - 1) / interval * interval : pinned;
    }
    return std::max(lower, 1);
}

int CoinInterface::extendAnchorDown(int height,
                                    const std::vector<std::shared_ptr<BlockHeader>> &headers)
{
    std::vector<BlockIndex *> nodes;
    {
        BSX_SCOPED_LOCK lock(m_mtx_chain);
        BlockIndex *anchor = m_anchor_block;
        if (!anchor || !anchor->m_header || height < 1) {
            return 1;
        }
        const int anchor_height = anchor->m_height;
        if (height >= anchor_height) {
            return 0;
        }
        if ((int)headers.size() != anchor_height - height + 1) {
            LOGE("extendAnchorDown %s: %zu headers for %d to %d", coinTicker(), headers.size(),
                 height - 1, anchor_height - 1);
            return 1;
        }
        std::vector<uint256> hashes(headers.size());
        for (size_t i = 0; i < headers.size(); ++i) {
            if (!headers[i] || 0 != headers[i]->getBlockHash(hashes[i])) {
                return 1;
            }
        }
        const auto links = [](const BlockHeader &child, const uint256 &parent_hash) {
            const uint8_t *prev = child.getPrevHash();
            return prev && uint256(prev, 32) == parent_hash;
        };
        if (!links(*anchor->m_header, hashes.back())) {
            LOGE("extendAnchorDown %s: the headers end below another block than the anchor's",
                 coinTicker());
            return 1;
        }
        for (size_t i = headers.size() - 1; i > 0; --i) {
            if (!links(*headers[i], hashes[i - 1])) {
                LOGE("extendAnchorDown %s: header %d is not %d's parent", coinTicker(),
                     height - 1 + (int)i - 1, height - 1 + (int)i);
                return 1;
            }
        }
        // Each block's chain work is its child's less the child's own work
        std::vector<arith_uint256> work(headers.size());
        arith_uint256 child_work = anchor->m_chain_work;
        std::shared_ptr<BlockHeader> child = anchor->m_header;
        for (size_t i = headers.size() - 1; i >= 1; --i) {
            const arith_uint256 proof = GetBlockProof(child->getBits());
            if (child_work <= proof) {
                LOGE("extendAnchorDown %s: the anchor's chain work is below its parents'",
                     coinTicker());
                return 1;
            }
            child_work -= proof;
            work[i] = child_work;
            child = headers[i];
        }
        for (size_t i = 0; i < headers.size(); ++i) {
            const int node_height = height - 1 + (int)i;
            auto [it, inserted] = m_block_index.try_emplace(hashes[i]);
            BlockIndex &node = it->second;
            if (inserted) {
                node.m_header = headers[i];
                node.m_height = node_height;
                node.m_pblock_hash = &it->first;
            } else if (node.m_height != node_height) {
                return 1;
            }
            nodes.push_back(&node);
        }
        nodes[0]->m_prev = nullptr;
        for (size_t i = 1; i < nodes.size(); ++i) {
            nodes[i]->m_chain_work = work[i];
            nodes[i]->m_prev = nodes[i - 1];
        }
        anchor->m_prev = nodes.back();
        m_anchor_block = nodes[1];
        LOGI("New chain anchor %s: %d, below %d", coinTicker(), height, anchor_height);
    }
    if (!m_db) {
        LOGE("extendAnchorDown %s, DB is not set", coinTicker());
        return 1;
    }
    const bool open_here = !m_db->isDBOpen();
    if (open_here && 0 != m_db->openDB()) {
        LOGE("extendAnchorDown %s, DB open failed", coinTicker());
        return 1;
    }
    int rv = m_db->savepoint("anchor_down");
    if (rv == 0) {
        // The anchor row last: without it a restart roots where it did before
        for (size_t i = 0; rv == 0 && i < nodes.size(); ++i) {
            if (i != 1) {
                rv = writeBlockIndexToDB(*nodes[i]);
            }
        }
        if (rv == 0) {
            rv = writeBlockIndexToDB(*nodes[1], true);
        }
        if (rv != 0 || 0 != m_db->releaseSavepoint("anchor_down")) {
            m_db->rollbackToSavepoint("anchor_down");
            rv = 1;
        }
    }
    if (open_here) {
        m_db->closeDB();
    }
    return rv;
}

int CoinInterface::resetChainState()
{
    if (m_chain_type != ChainParams::REGTEST) {
        LOGE("resetChainState: %s is not on regtest", coinTicker());
        return 1;
    }

    LOGI("Resetting %s chain state", coinTicker());
    BSX_SCOPED_LOCK lock(m_mtx_chain);

    m_best_block = nullptr;
    m_anchor_block = nullptr;
    m_anchor_disputed = false;
    m_block_index.clear();
    m_block_header_requests.clear();
    m_block_request_count = 0;
    m_loading_block_index = false;
    m_height_lowest_active = -1;

    return 0;
}

void CoinInterface::checkBlockRequests(int64_t now)
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    int64_t max_ttl = 5 * 60;

    for (auto it = m_block_header_requests.begin(); it != m_block_header_requests.end();) {
        if (it->second->m_time + max_ttl < now) {
            LOGW("%s, Expiring headers request from height %d, source %d", coinTicker(),
                 it->second->m_start_height, it->second->m_block_source_id);
            m_block_header_requests.erase(it++);
        } else {
            ++it;
        }
    }
}

std::vector<std::shared_ptr<ElectrumClient>> CoinInterface::electrumServers() const
{
    BSX_SCOPED_LOCK lock(m_mtx_servers);
    return m_electrum_servers;
}

void CoinInterface::addElectrumServer(std::shared_ptr<ElectrumClient> client)
{
    BSX_SCOPED_LOCK lock(m_mtx_servers);
    m_electrum_servers.push_back(std::move(client));
}

void CoinInterface::setNodeClient(std::shared_ptr<NodeClient> client)
{
    BSX_SCOPED_LOCK lock(m_mtx_servers);
    m_node_client = std::move(client);
}

std::shared_ptr<NodeClient> CoinInterface::nodeClient() const
{
    BSX_SCOPED_LOCK lock(m_mtx_servers);
    return m_node_client;
}

std::vector<std::shared_ptr<ChainClient>> CoinInterface::chainClients() const
{
    BSX_SCOPED_LOCK lock(m_mtx_servers);
    if (m_node_client) {
        return {m_node_client};
    }
    return std::vector<std::shared_ptr<ChainClient>>(m_electrum_servers.begin(),
                                                     m_electrum_servers.end());
}

bool CoinInterface::tipUnbacked(int client_id, int claimed, int64_t now)
{
    const int best = m_best_block ? m_best_block->m_height : -1;
    auto it = m_server_ahead.find(client_id);
    if (it == m_server_ahead.end()) {
        if (claimed <= best) {
            return false;
        }
        it = m_server_ahead.emplace(client_id, ServerAhead{now, claimed}).first;
    }
    ServerAhead &ahead = it->second;
    ahead.m_highest = std::max(ahead.m_highest, claimed);
    if (best < ahead.m_highest) {
        ahead.m_backed_since = -1;
    } else if (ahead.m_backed_since < 0) {
        ahead.m_backed_since = now;
    } else if (now - ahead.m_backed_since >= m_backed_tip_hold) {
        m_server_ahead.erase(it);
        return false;
    }
    return now - ahead.m_since >= m_unbacked_tip_timeout;
}

bool CoinInterface::serverUnbacked(int client_id, int64_t now)
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    auto it = m_server_tip_heights.find(client_id);
    return it != m_server_tip_heights.end() && tipUnbacked(client_id, it->second, now);
}

void CoinInterface::forgetServerTip(int client_id)
{
    BSX_SCOPED_LOCK lock(m_mtx_chain);
    m_server_tip_heights.erase(client_id);
}

std::set<int> CoinInterface::unbackedServers(int64_t now)
{
    std::set<int> unbacked;
    for (const auto &[client_id, claimed] : m_server_tip_heights) {
        if (tipUnbacked(client_id, claimed, now)) {
            unbacked.insert(client_id);
        }
    }
    return unbacked;
}

ChainClient *CoinInterface::getElectrumClient()
{
    if (auto node = nodeClient()) {
        return node.get();
    }
    int best_height;
    std::map<int, int> tips;
    std::set<int> unbacked;
    {
        BSX_SCOPED_LOCK lock(m_mtx_chain);
        best_height = m_best_block ? m_best_block->m_height : -1;
        tips = m_server_tip_heights;
        unbacked = unbackedServers(m_db ? m_db->getTime() : 0);
    }
    return pickElectrumClient(best_height, tips, unbacked);
}

ChainClient *CoinInterface::electrumClient()
{
    if (auto node = nodeClient()) {
        return node.get();
    }
    return pickElectrumClient(m_best_block ? m_best_block->m_height : -1, m_server_tip_heights,
                              unbackedServers(m_db ? m_db->getTime() : 0));
}

ElectrumClient *CoinInterface::pickElectrumClient(int best_height, const std::map<int, int> &tips,
                                                  const std::set<int> &unbacked)
{
    const auto servers = electrumServers();
    if (servers.empty()) {
        LOGW("getElectrumClient: No server for coin %s", coinTicker());
        return nullptr;
    }
    if (!m_db) {
        return servers[0].get();
    }
    const int64_t now = m_db->getTime();
    int primary_id;
    {
        BSX_SCOPED_LOCK lock(m_mtx_servers);
        primary_id = m_primary_client_id;
    }
    const auto live = [&](const std::shared_ptr<ElectrumClient> &client) {
        return client->live(now);
    };
    const auto healthy = [&](const std::shared_ptr<ElectrumClient> &client) {
        if (!client->live(now) || client->failing(now) || unbacked.count(client->m_client_id) ||
            now - client->m_time_last_timeout <=
                client->m_ping_interval + client->m_request_timeout) {
            return false;
        }
        auto tip = tips.find(client->m_client_id);
        return tip == tips.end() || tip->second + m_max_server_lag >= best_height;
    };
    const auto active = [](const std::shared_ptr<ElectrumClient> &client) {
        return client->active();
    };
    const auto any = [](const std::shared_ptr<ElectrumClient> &) { return true; };
    const auto choose = [&](const auto &usable) {
        auto chosen = std::find_if(servers.begin(), servers.end(), [&](const auto &client) {
            return client->m_client_id == primary_id && usable(client);
        });
        return chosen != servers.end() ? chosen
                                       : std::find_if(servers.begin(), servers.end(), usable);
    };
    auto chosen = choose(healthy);
    if (chosen == servers.end()) {
        chosen = choose(live);
    }
    if (chosen == servers.end()) {
        chosen = choose(active);
    }
    if (chosen == servers.end()) {
        chosen = choose(any);
    }
    if ((*chosen)->m_client_id != primary_id) {
        LOGI("%s electrum server %s in use", coinTicker(), (*chosen)->m_url.c_str());
        BSX_SCOPED_LOCK lock(m_mtx_servers);
        m_primary_client_id = (*chosen)->m_client_id;
    }
    return chosen->get();
}

void CoinInterface::finalise()
{
    for (auto &client : chainClients()) {
        client->stop();
    }
}

int CoinInterface::requestBlockHeaders(int start_height, int count, int pending_height,
                                       std::shared_ptr<BlockHeader> pending_header)
{
    auto ec = electrumClient();
    if (!ec) {
        LOGE("Could not get electrum client");
        return 1;
    }

    auto block_req = std::make_shared<BlockHeadersRequest>();
    block_req->m_time = ec->getTime();
    block_req->m_start_height = start_height;
    block_req->m_count = count;
    block_req->m_block_source_id = ec->m_client_id;
    if (pending_header) {
        block_req->m_pending_headers[pending_height] = pending_header;
    }
    int block_req_id = m_block_request_count++;
    m_block_header_requests[block_req_id] = block_req;
    return ec->getBlockHeaders(block_req_id, start_height, count);
}

BlockIndex *CoinInterface::insertBlockHeader(int height, std::shared_ptr<BlockHeader> header,
                                             const uint256 &block_hash, const uint256 &prev_hash,
                                             bool processing_batch)
{
    // Called from newBlockHeader or processBlockHeaders

    if (!checkBlockHeader(height, header)) {
        LOGE("insertBlockHeader: %s Block header %s - Failed validation", coinTicker(),
             block_hash.ToString().c_str());
        return nullptr;
    }

    BlockIndex block_index;
    block_index.m_header = header;

    if (prev_hash.IsNull() && height == 0) {
        // Genesis block
        block_index.m_chain_work = GetBlockProof(header->getBits());
    } else {
        auto prev_bi = m_block_index.find(prev_hash);
        if (prev_bi == m_block_index.end()) {
            LOGW("Could not find %s prev block %s in block index for block %s, height %d",
                 coinTicker(), prev_hash.ToString().c_str(), block_hash.ToString().c_str(), height);

            if (processing_batch == false) {
                if (!m_anchor_block) {
                    // A request rooted at genesis cannot connect to the anchor that
                    // follows it, so wait and record what to catch up to.
                    if (height > m_pending_tip_height) {
                        m_pending_tip_height = height;
                    }
                    LOGD("No %s chain anchor yet, not requesting block %d", coinTicker(), height);
                    return nullptr;
                }
                int tip_height = m_best_block ? m_best_block->m_height : 0;
                int start_height = tip_height + 1;
                int count{0};
                if (tip_height >= height) {
                    // LOGW("Not requesting %s block height %d less than tip %d", coinTicker(),
                    // height, tip_height); return nullptr;

                    start_height = height - 1;
                    int anchor_height = m_anchor_block ? m_anchor_block->m_height : 0;
                    int request_previous =
                        std::max(anchor_height + 1, start_height - m_num_request_prev);
                    count = start_height - request_previous;
                    if (count <= 0) {
                        //throw std::runtime_error("TODO: re-anchor block chain");
                        LOGE("TODO: re-anchor block chain");
                        return nullptr;
                    }
                } else {
                    // Check if block appends to existing request
                    for (auto &[req_id, block_req] : m_block_header_requests) {
                        auto it = block_req->m_pending_headers.rbegin();
                        if (it != block_req->m_pending_headers.rend()) {
                            if (it->second->getHash() == prev_hash) {
                                LOGD("Appending block %d %s, to request %d", height,
                                     block_hash.ToString().c_str(), req_id);
                                block_req->m_pending_headers[height] = header;
                                return nullptr;
                            }
                        }
                        int req_height = block_req->m_start_height + block_req->m_count +
                                         block_req->m_pending_headers.size();
                        if (start_height < req_height) {
                            start_height = req_height;
                        }
                    }

                    count = height - start_height;
                    if (count <= 0) {
                        LOGD("Not requesting %s block %d, covered by a pending request",
                             coinTicker(), height);
                        return nullptr;
                    }
                }
                requestBlockHeaders(start_height, count, height, header);
            }
            return nullptr;
        }
        if (prev_bi->second.m_height + 1 != height) {
            LOGE("insertBlockHeader: %s Block header %s at height %d, parent at %d", coinTicker(),
                 block_hash.ToString().c_str(), height, prev_bi->second.m_height);
            return nullptr;
        }
        if (!checkBlockHeaderContext(prev_bi->second, header)) {
            LOGE("insertBlockHeader: %s Block header %s - Failed contextual validation",
                 coinTicker(), block_hash.ToString().c_str());
            return nullptr;
        }
        block_index.m_prev = &prev_bi->second;
        block_index.m_chain_work = prev_bi->second.m_chain_work + GetBlockProof(header->getBits());
    }

    auto [mi, inserted] = m_block_index.try_emplace(block_hash, std::move(block_index));

    if (!inserted) {
        LOGD("Have %s block %s", coinTicker(), block_hash.ToString().c_str());
        return &mi->second;
    }
    auto &inserted_index = mi->second;
    // With debug off processBlockHeaders logs one line for the whole batch
    const bool log_header =
        !m_loading_block_index && (!processing_batch || (m_context && m_context->debug()));
    if (log_header) {
        LOGI("New block header %s: %d, %s, work: %s", coinTicker(), height,
             block_hash.ToString().c_str(),
             ArithToUint256(mi->second.m_chain_work).ToString().c_str());
    }
    inserted_index.m_height = height;
    inserted_index.m_pblock_hash = &(mi->first);

    if (!onFailedBranch(&inserted_index) &&
        (!m_best_block || inserted_index.m_chain_work > m_best_block->m_chain_work)) {
        auto old_best_block = m_best_block;
        auto new_best_block = &inserted_index;
        // LOGD("Old %s best work %s - %d %s", coinTicker(),
        // ArithToUint256(old_best_block->m_chain_work).ToString().c_str(),
        // old_best_block->m_height, old_best_block->getHashHex().c_str()); LOGD("New %s best work
        // %s - %d %s", coinTicker(),
        // ArithToUint256(new_best_block->m_chain_work).ToString().c_str(),
        // new_best_block->m_height, new_best_block->getHashHex().c_str());

        if (old_best_block && old_best_block->m_pblock_hash &&
            *(old_best_block->m_pblock_hash) != prev_hash) {
            LOGW("%s chain reorg detected", coinTicker());
            LOGD("Old best %s block %d %s", coinTicker(), old_best_block->m_height,
                 old_best_block->getHashHex().c_str());
            std::vector<BlockIndex *> new_chain;
            // Check if old best block is still in the main chain
            // Walk chains back to the same height, compare hashes, walk new and old chains back to
            // find fork
            auto new_prev_index = new_best_block->m_prev;
            auto old_prev_index = old_best_block;
            while (old_prev_index && old_prev_index->m_height > new_prev_index->m_height) {
                LOGW("Disconnecting %s block %d %s", coinTicker(), old_prev_index->m_height,
                     old_prev_index->getHashHex().c_str());
                old_prev_index = old_prev_index->m_prev;
            }

            while (new_prev_index) {
                if (new_prev_index->m_height == old_prev_index->m_height) {
                    if (new_prev_index->m_pblock_hash &&
                        *(new_prev_index->m_pblock_hash) != *(old_prev_index->m_pblock_hash)) {

                        while (old_prev_index) {
                            LOGW("Disconnecting %s block %d %s", coinTicker(),
                                 old_prev_index->m_height, old_prev_index->getHashHex().c_str());

                            new_chain.push_back(new_prev_index);
                            old_prev_index = old_prev_index->m_prev;
                            new_prev_index = new_prev_index->m_prev;

                            if (!new_prev_index || !old_prev_index) {
                                break;
                            }
                            if (new_prev_index == old_prev_index) {
                                LOGD("Fork after block %d %s", new_prev_index->m_height,
                                     new_prev_index->getHashHex().c_str());
                                break;
                            }
                        }
                    } else {
                        // old best_block is still in main chain
                        break;
                    }
                    break;
                }
                new_chain.push_back(new_prev_index);
                new_prev_index = new_prev_index->m_prev;
            }
            for (auto it = new_chain.rbegin(); it != new_chain.rend(); ++it) {
                LOGW("Connecting %s block %d %s", coinTicker(), (*it)->m_height,
                     (*it)->getHashHex().c_str());
                writeBlockIndexToDB(**it);
            }
        }
        // LOGW("Connecting %s block %d %s", coinTicker(), (*it)->m_height,
        // (*it)->getHashHex().c_str());
        if (log_header) {
            LOGI("New best block header %s: %d, %s", coinTicker(), height,
                 block_hash.ToString().c_str());
        }
        writeBlockIndexToDB(*new_best_block);
        m_best_block = new_best_block;
    }

    return &inserted_index;
}

int CoinInterface::writeBlockIndexToDB(const BlockIndex &block_index, bool is_anchor)
{
    if (m_loading_block_index) {
        return 0;
    }
    BlockIndexData bi_data;

    if (!m_db) {
        LOGE("writeBlockIndexToDB %s %d, DB is not set", coinTicker(), block_index.m_height);
        return 1;
    }
    const bool open_here = !m_db->isDBOpen();
    if (open_here && 0 != m_db->openDB()) {
        LOGE("writeBlockIndexToDB %s %d, DB open failed", coinTicker(), block_index.m_height);
        return 1;
    }

    bi_data.m_block_height = block_index.m_height;

    if (is_anchor) {
        auto chain_work = ArithToUint256(block_index.m_chain_work);
        bi_data.m_chain_work.assign(chain_work.data(), chain_work.data() + 32);
    }
    if (!block_index.m_header) {
        LOGE("writeBlockIndexToDB %s %d, header data missing", coinTicker(), block_index.m_height);
        if (open_here) {
            m_db->closeDB();
        }
        return 1;
    }
    bi_data.m_block_time = block_index.getBlockTime();
    int bytes_written = block_index.m_header->to_bytes(bi_data.m_header_data);
    if (bytes_written < block_index.m_header->get_bytes_size()) {
        LOGE("writeBlockIndexToDB %s %d, header serialisation failed", coinTicker(),
             block_index.m_height);
        if (open_here) {
            m_db->closeDB();
        }
        return 1;
    }

    int rv = m_db->insertBlockIndex(coinType(), bi_data);
    if (open_here) {
        m_db->closeDB();
    }
    return rv;
}

} // namespace bsx
