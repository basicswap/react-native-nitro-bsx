/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "wallet/xmr/scanner.h"
#include "wallet/xmr/reserve_proof.h"

#include "util/log.h"
#include "util/str.h"

#include <algorithm>
#include <cstring>

namespace bsx {
namespace xmr {

namespace {

std::array<unsigned char, 32> toArray(const std::vector<unsigned char> &v)
{
    std::array<unsigned char, 32> out{};
    memcpy(out.data(), v.data(), std::min(v.size(), out.size()));
    return out;
}

} // namespace

Scanner::Scanner(const Interface &ci, std::vector<std::shared_ptr<DaemonClient>> daemons)
    : m_ci(ci), m_daemons(std::move(daemons))
{
}

// monerod's mainnet forks: 15 brought view tags, 16 requires them, and tx.cpp's scan
// bound keys off the version a block states
static bool belowForkVersion(int chain_type, uint64_t height, uint8_t version)
{
    if (ChainParams::MAINNET != chain_type) {
        return false;
    }
    return (height >= 2689608 && version < 16) || (height >= 2688888 && version < 15);
}

void Scanner::addWatch(const ScanWatch &watch)
{
    m_watches[watch.m_id] = watch;
    m_agreements.erase(watch.m_id);
    m_invalid_seen.erase(watch.m_id);
    std::erase_if(m_outputs, [&](const ScannedOutput &o) { return o.m_watch_id == watch.m_id; });
    std::erase_if(m_spends, [&](const ScannedSpend &s) { return s.m_watch_id == watch.m_id; });
    m_key_images.erase(watch.m_id);
    m_restored.erase(watch.m_id);
    m_watch_next[watch.m_id] = watch.m_start_height;
    if (!m_next_height || watch.m_start_height < *m_next_height) {
        scanBackTo(watch.m_start_height);
    } else {
        // Blocks fetched ahead were scanned without this watch
        resetScan();
        skipUnwatched();
    }
    m_base_height =
        m_base_height ? std::min(*m_base_height, watch.m_start_height) : watch.m_start_height;
}

void Scanner::restoreOutputs(const std::vector<ScannedOutput> &outputs)
{
    for (const auto &o : outputs) {
        const auto it = m_watches.find(o.m_watch_id);
        if (it != m_watches.end()) {
            m_outputs.push_back(o);
            keyImageOf(m_outputs.back(), it->second);
        }
    }
}

std::set<uint64_t> Scanner::untimedHeights() const
{
    std::set<uint64_t> heights;
    for (const auto &o : m_outputs) {
        if (o.m_block_time == 0) {
            heights.insert(o.m_height);
        }
    }
    return heights;
}

void Scanner::setBlockTime(uint64_t height, uint64_t time)
{
    for (auto &o : m_outputs) {
        if (o.m_height == height && o.m_block_time == 0) {
            o.m_block_time = time;
        }
    }
}

bool Scanner::anchorRestored(int64_t watch_id, const RestoreAnchor &anchor, uint64_t from_height)
{
    const auto it = m_watches.find(watch_id);
    // The scan must meet the anchor's block or the next to check it
    if (it == m_watches.end() || from_height > it->second.m_start_height ||
        anchor.m_height + 1 < it->second.m_start_height) {
        return false;
    }
    m_restored[watch_id] = {anchor, from_height};
    return true;
}

std::optional<RestoreAnchor> Scanner::savedAnchor(int64_t watch_id, uint64_t below_height) const
{
    const uint64_t at = below_height > 0 ? below_height - 1 : 0;
    // Until the scan has checked it, the restored anchor is what the outputs rest on
    const auto restored = m_restored.find(watch_id);
    if (restored != m_restored.end() && restored->second.m_anchor.m_height >= at) {
        return restored->second.m_anchor;
    }
    const auto known = m_block_ids.lower_bound(at);
    if (known == m_block_ids.end()) {
        return std::nullopt;
    }
    return RestoreAnchor{known->first, known->second};
}

void Scanner::addWatchKeys(int64_t watch_id,
                           const std::vector<std::vector<unsigned char>> &spend_pubkeys,
                           const std::vector<secure_bytes> &spend_keys,
                           std::optional<uint64_t> from_height)
{
    const auto it = m_watches.find(watch_id);
    if (it == m_watches.end() || spend_pubkeys.size() != spend_keys.size() ||
        it->second.m_spend_keys.size() != it->second.m_spend_pubkeys.size()) {
        LOGE("Scanner: watch %lld takes no spend keys", (long long)watch_id);
        return;
    }
    ScanWatch &watch = it->second;
    watch.m_spend_pubkeys.insert(watch.m_spend_pubkeys.end(), spend_pubkeys.begin(),
                                 spend_pubkeys.end());
    watch.m_spend_keys.insert(watch.m_spend_keys.end(), spend_keys.begin(), spend_keys.end());
    const uint64_t from = from_height ? std::max(*from_height, watch.m_start_height) : 0;
    // The watch's own position: it can be ahead of the scan while another watch rescans
    if (from_height && from < watchNext(watch_id)) {
        m_watch_next[watch_id] = from;
        scanBackTo(m_next_height ? std::min(from, *m_next_height) : from);
    } else {
        // Blocks fetched ahead were scanned without them
        resetScan();
    }
}

std::vector<ScannedSpend> Scanner::spends(int64_t watch_id) const
{
    std::vector<ScannedSpend> found;
    for (const auto &s : m_spends) {
        if (s.m_watch_id == watch_id) {
            found.push_back(s);
        }
    }
    return found;
}

void Scanner::restoreSpends(const std::vector<ScannedSpend> &spends)
{
    for (const auto &s : spends) {
        if (m_watches.count(s.m_watch_id)) {
            m_spends.push_back(s);
        }
    }
}

void Scanner::keyImageOf(ScannedOutput &output, const ScanWatch &watch)
{
    const size_t address = output.m_output.spend_pubkey_index;
    if (watch.m_spend_keys.empty()) {
        return;
    }
    std::vector<std::vector<unsigned char>> images;
    if (address >= watch.m_spend_keys.size() ||
        0 != keyImages(images, watch.m_spend_keys[address], {output}) || images.size() != 1) {
        LOGE("Scanner: no key image for an output of watch %lld", (long long)watch.m_id);
        return;
    }
    output.m_key_image.emplace();
    memcpy(output.m_key_image->data(), images[0].data(), 32);
    m_key_images[watch.m_id].insert(*output.m_key_image);
}

void Scanner::indexKeyImages()
{
    m_key_images.clear();
    for (const auto &o : m_outputs) {
        if (o.m_key_image) {
            m_key_images[o.m_watch_id].insert(*o.m_key_image);
        }
    }
}

void Scanner::removeWatch(int64_t watch_id)
{
    m_watches.erase(watch_id);
    m_watch_next.erase(watch_id);
    m_agreements.erase(watch_id);
    m_invalid_seen.erase(watch_id);
    std::erase_if(m_outputs, [&](const ScannedOutput &o) { return o.m_watch_id == watch_id; });
    std::erase_if(m_spends, [&](const ScannedSpend &s) { return s.m_watch_id == watch_id; });
    m_key_images.erase(watch_id);
    m_restored.erase(watch_id);
    if (m_held && std::none_of(m_watches.begin(), m_watches.end(),
                               [](const auto &w) { return w.second.m_hold; })) {
        releaseHold();
    }
    skipUnwatched();
}

void Scanner::releaseHold()
{
    if (m_held) {
        m_held = false;
        commitBlocks();
    }
}

bool Scanner::request(size_t daemon, Requests kind, uint64_t height, size_t request_id)
{
    if (request_id == 0) {
        LOGW("Scanner: daemon %d refused a request", m_daemons[daemon]->id());
        return false;
    }
    m_pending[{m_daemons[daemon]->id(), request_id}] = {kind, daemon, height, m_scan_epoch};
    return true;
}

void Scanner::update(int64_t now)
{
    m_now = now;
    requestAnchor(now);
    if (m_watches.empty() || m_daemons.empty()) {
        return;
    }
    DaemonClient &primary = *m_daemons[m_primary];
    if (!m_tip_pending && (!m_tip || now - m_tip_at >= m_tip_refresh_seconds)) {
        m_tip_pending = request(m_primary, Requests::TIP, 0, primary.getInfo(0));
        if (!m_tip_pending) {
            failPrimary("refused a request");
            return;
        }
    }
    if (m_tip && m_next_height && now >= m_memory_retry_at) {
        // At 0 monerod reads block ids instead of the height, and the genesis block pays no watch
        if (*m_next_height == 0) {
            m_next_height = 1;
            for (auto &[watch_id, next] : m_watch_next) {
                next = std::max<uint64_t>(next, 1);
            }
        }
        // A pruned tx can't be checked, so only blocks below every non-rescan watch come pruned
        uint64_t checked_from = UINT64_MAX;
        for (const auto &[id, watch] : m_watches) {
            if (!watch.m_hold && !m_rescan_only) {
                checked_from = std::min(checked_from, watch.m_start_height);
            }
        }
        const uint64_t last = m_stop_height ? std::min(*m_tip, *m_stop_height) : *m_tip;
        uint64_t height = *m_next_height;
        while (m_batches.size() < BATCHES_IN_FLIGHT && height <= last &&
               height < *m_next_height + BATCHES_IN_FLIGHT * m_batch_blocks) {
            const auto batch = std::find_if(m_batches.begin(), m_batches.end(), [&](const auto &b) {
                return b.first <= height && height < b.second.m_end;
            });
            if (batch != m_batches.end()) {
                height = batch->second.m_end;
                continue;
            }
            if (m_ahead.count(height)) {
                ++height;
                continue;
            }
            uint64_t count = std::min(m_batch_blocks, last - height + 1);
            const bool pruned = height < checked_from;
            if (pruned) {
                count = std::min(count, checked_from - height);
            }
            if (!request(m_primary, Requests::BLOCKS, height,
                         primary.getBlocksBin(0, height, count, pruned))) {
                failPrimary("refused a request");
                return;
            }
            m_batches[height] = {height + count, pruned, std::chrono::steady_clock::now()};
            LOGD("Scanner: asked daemon %d for blocks %llu to %llu, %s", primary.id(),
                 (unsigned long long)height, (unsigned long long)(height + count - 1),
                 pruned ? "pruned" : "full");
            height += count;
        }
    }
    requestAgreements(now);
}

bool Scanner::handleResponse(const DaemonResponse &response, int64_t now)
{
    const auto it = m_pending.find({response.m_client_id, response.m_request_id});
    if (it == m_pending.end()) {
        return false;
    }
    const Pending pending = it->second;
    m_pending.erase(it);
    const bool from_primary = pending.m_daemon == m_primary;
    switch (pending.m_request) {
        case Requests::TIP:
            m_tip_pending = false;
            if (from_primary) {
                onTip(response, now);
            }
            break;
        case Requests::BLOCKS:
            if (pending.m_scan_epoch == m_scan_epoch) {
                const auto batch = m_batches.find(pending.m_height);
                if (batch != m_batches.end()) {
                    const bool pruned = batch->second.m_pruned;
                    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - batch->second.m_asked)
                                        .count();
                    size_t blocks{0}, txs{0};
                    const auto served = response.m_result.find("blocks");
                    if (served != response.m_result.end() && served->is_array()) {
                        blocks = served->size();
                        for (const auto &b : *served) {
                            const auto t = b.find("txs");
                            txs += t != b.end() && t->is_array() ? t->size() : 0;
                        }
                    }
                    LOGD(
                        "Scanner: daemon %d served %zu blocks from %llu, %zu txs, %s, in %lld ms%s%s",
                        m_daemons[pending.m_daemon]->id(), blocks,
                        (unsigned long long)pending.m_height, txs, pruned ? "pruned" : "full",
                        (long long)ms, response.m_error.empty() ? "" : ", ",
                        response.m_error.c_str());
                    m_batches.erase(batch);
                    if (response.m_out_of_memory) {
                        outOfMemory(now);
                    } else if (from_primary) {
                        try {
                            onBlocks(response, pending.m_height, pruned);
                            if (pending.m_scan_epoch == m_scan_epoch) {
                                batchFitted();
                            }
                        } catch (const std::bad_alloc &) {
                            outOfMemory(now);
                        }
                    }
                }
            }
            break;
        case Requests::AGREEMENT:
            onAgreement(response, pending.m_daemon, pending.m_height, now);
            break;
        case Requests::ANCHOR:
            onAnchor(response, pending.m_daemon, pending.m_height, now);
            break;
    }
    return true;
}

void Scanner::failPrimary(const char *reason)
{
    LOGW("Scanner: daemon %d %s, moving to the next", m_daemons[m_primary]->id(), reason);
    resetScan();
    m_tip.reset();
    m_primary = (m_primary + 1) % m_daemons.size();
}

void Scanner::outOfMemory(int64_t now)
{
    // First, as it frees the blocks fetched ahead
    const bool held = m_held;
    scanBackTo(*m_next_height);
    m_held = held;
    m_batch_blocks = std::max(MIN_BATCH_BLOCKS, m_batch_blocks / 2);
    m_batches_fitted = 0;
    m_memory_retry_at = now + MEMORY_RETRY_SECONDS;
    LOGE("Scanner: out of memory at block %llu, asking for %llu blocks at a time in %d s",
         (unsigned long long)*m_next_height, (unsigned long long)m_batch_blocks,
         (int)MEMORY_RETRY_SECONDS);
}

void Scanner::batchFitted()
{
    if (m_batch_blocks == BATCH_BLOCKS || ++m_batches_fitted < m_grow_after_batches) {
        return;
    }
    m_batches_fitted = 0;
    m_batch_blocks = std::min(BATCH_BLOCKS, m_batch_blocks * 2);
    LOGI("Scanner: asking for %llu blocks at a time again", (unsigned long long)m_batch_blocks);
}

void Scanner::resetScan()
{
    if (!m_ahead.empty() || !m_batches.empty()) {
        LOGD("Scanner: dropping %zu blocks fetched ahead and %zu requests in flight",
             m_ahead.size(), m_batches.size());
    }
    m_ahead.clear();
    m_batches.clear();
    m_scan_epoch++;
}

void Scanner::skipUnwatched()
{
    if (!m_next_height || m_watch_next.empty()) {
        return;
    }
    uint64_t lowest = UINT64_MAX;
    for (const auto &[watch_id, next] : m_watch_next) {
        lowest = std::min(lowest, next);
    }
    if (lowest <= *m_next_height) {
        return;
    }
    LOGI("Scanner: no watch needs the blocks from %llu, continuing at %llu",
         (unsigned long long)*m_next_height, (unsigned long long)lowest);
    resetScan();
    m_next_height = lowest;
    for (auto it = m_block_ids.begin();
         it != m_block_ids.end() && it->first + m_keep_block_ids < lowest;) {
        dropBlockId((it++)->first);
    }
}

void Scanner::rewind(uint64_t height)
{
    m_block_ids.erase(m_block_ids.lower_bound(height), m_block_ids.end());
    for (auto &[watch_id, next] : m_watch_next) {
        next = std::min(next, height);
    }
    scanBackTo(height);
}

void Scanner::scanBackTo(uint64_t height)
{
    resetScan();
    // Below its watch's start a row was restored, and the rescan would never find it again
    auto rescanned = [&](int64_t watch_id, uint64_t at) {
        const auto it = m_watches.find(watch_id);
        return at >= watchNext(watch_id) &&
               (it == m_watches.end() || at >= it->second.m_start_height);
    };
    std::erase_if(m_outputs,
                  [&](const ScannedOutput &o) { return rescanned(o.m_watch_id, o.m_height); });
    std::erase_if(m_spends,
                  [&](const ScannedSpend &s) { return rescanned(s.m_watch_id, s.m_height); });
    indexKeyImages();
    m_next_height = height;
    m_held = false;
}

uint64_t Scanner::watchNext(int64_t watch_id) const
{
    const auto it = m_watch_next.find(watch_id);
    return it == m_watch_next.end() ? 0 : it->second;
}

void Scanner::onTip(const DaemonResponse &response, int64_t now)
{
    if (response.m_out_of_memory) {
        return;
    }
    const auto height = response.m_result.find("height");
    if (!response.m_error.empty() || height == response.m_result.end() ||
        !height->is_number_unsigned() || height->get<uint64_t>() == 0) {
        failPrimary("gave no height");
        return;
    }
    const int64_t max_height = maxHeight();
    if (max_height >= 0 && height->get<uint64_t>() - 1 > (uint64_t)max_height) {
        failPrimary("claims a height beyond what the clock allows since the anchor");
        return;
    }
    m_tip = height->get<uint64_t>() - 1;
    m_tip_at = now;
}

void Scanner::onBlocks(const DaemonResponse &response, uint64_t start, bool pruned)
{
    if (!m_next_height) {
        return;
    }
    const nlohmann::json &result = response.m_result;
    const auto blocks = result.find("blocks");
    const auto indices = result.find("output_indices");
    const auto start_height = result.find("start_height");
    if (!response.m_error.empty() || blocks == result.end() || !blocks->is_array() ||
        blocks->empty() || indices == result.end() || !indices->is_array() ||
        indices->size() != blocks->size() || start_height == result.end() ||
        !start_height->is_number_unsigned() || start_height->get<uint64_t>() != start) {
        failPrimary(response.m_error.empty() ? "served blocks that don't verify"
                                             : "failed a blocks request");
        return;
    }
    // epee leaves an empty array out
    const nlohmann::json none = nlohmann::json::array();
    for (size_t i = 0; i < blocks->size(); ++i) {
        const uint64_t height = start + i;
        if (height < *m_next_height || m_ahead.count(height)) {
            continue;
        }
        const nlohmann::json &entry = (*blocks)[i];
        const auto blob = entry.find("block");
        const auto txs_it = entry.find("txs");
        const auto tx_indices_it = (*indices)[i].find("indices");
        std::vector<unsigned char> block_id, miner_txid;
        Block block;
        if (!entry.is_object() || blob == entry.end() || !blob->is_binary() ||
            0 != m_ci.parseBlock(block, blob->get_binary(), &block_id, &miner_txid) ||
            block.miner_tx.inputs[0].height != height) {
            failPrimary("served a block that doesn't verify");
            return;
        }
        if (belowForkVersion(m_ci.chainType(), height, block.major_version)) {
            failPrimary("served a block below its fork's version");
            return;
        }
        const nlohmann::json &txs = txs_it == entry.end() ? none : *txs_it;
        const nlohmann::json &tx_indices =
            tx_indices_it == (*indices)[i].end() ? none : *tx_indices_it;
        if (!txs.is_array() || txs.size() != block.tx_hashes.size() || !tx_indices.is_array() ||
            tx_indices.size() != txs.size() + 1) {
            failPrimary("served a block without its txs");
            return;
        }

        CurrentBlock current;
        current.m_height = height;
        current.m_time = block.timestamp;
        current.m_block_version = block.major_version;
        current.m_id = toArray(block_id);
        memcpy(current.m_prev_id.data(), block.prev_id.data(), 32);
        current.m_txids.push_back(toArray(miner_txid));
        current.m_txids.insert(current.m_txids.end(), block.tx_hashes.begin(),
                               block.tx_hashes.end());
        if (!scanTx(current, block.miner_tx, current.m_txids[0], tx_indices[0], {})) {
            failPrimary("served a tx without its output indices");
            return;
        }
        for (size_t j = 0; j < txs.size(); ++j) {
            const nlohmann::json &tx_entry = txs[j];
            Tx tx;
            std::vector<unsigned char> tx_data;
            if (pruned) {
                const auto tx_blob = tx_entry.is_object() ? tx_entry.find("blob") : tx_entry.end();
                const std::vector<unsigned char> unknown(32, 0);
                if (tx_blob != tx_entry.end() && tx_blob->is_binary() &&
                    m_ci.isVersion1Tx(tx_blob->get_binary())) {
                    LOGD("Scanner: skipping version 1 tx %zu of block %llu", j,
                         (unsigned long long)height);
                    continue;
                }
                if (tx_blob == tx_entry.end() || !tx_blob->is_binary() ||
                    0 != m_ci.parsePrunedTx(tx, tx_blob->get_binary(), unknown, nullptr, false) ||
                    tx.inputs[0].coinbase) {
                    failPrimary("served a tx that doesn't parse");
                    return;
                }
            } else {
                if (tx_entry.is_binary() && m_ci.isVersion1Tx(tx_entry.get_binary())) {
                    LOGD("Scanner: skipping version 1 tx %zu of block %llu", j,
                         (unsigned long long)height);
                    continue;
                }
                std::vector<unsigned char> txid;
                if (!tx_entry.is_binary() || 0 != m_ci.parseTx(tx, tx_entry.get_binary(), &txid) ||
                    0 != memcmp(txid.data(), block.tx_hashes[j].data(), 32) ||
                    tx.inputs[0].coinbase) {
                    failPrimary("served a tx that isn't the block's");
                    return;
                }
                const auto &full = tx_entry.get_binary();
                std::vector<unsigned char> prunable_hash;
                m_ci.prunableHash(prunable_hash, tx);
                tx_data.assign(full.begin(), full.end() - tx.prunable.size());
                tx_data.insert(tx_data.end(), prunable_hash.begin(), prunable_hash.end());
            }
            if (!scanTx(current, tx, block.tx_hashes[j], tx_indices[j + 1], tx_data)) {
                failPrimary("served a tx without its output indices");
                return;
            }
        }
        current.m_next_tx = current.m_txids.size();
        m_ahead.emplace(height, std::move(current));
    }
    commitBlocks();
}

bool Scanner::scanTx(CurrentBlock &block, const Tx &tx, const std::array<unsigned char, 32> &txid,
                     const nlohmann::json &indices, const std::vector<unsigned char> &tx_data)
{
    const auto list = indices.find("indices");
    if (!indices.is_object() || list == indices.end() || !list->is_array() ||
        list->size() != tx.outputs.size()) {
        return false;
    }
    for (const auto &[watch_id, watch] : m_watches) {
        if (watch.m_start_height > block.m_height) {
            continue;
        }
        std::vector<OwnedOutput> owned;
        if (0 != m_ci.findOwnedOutputs(owned, tx, watch.m_view_key, watch.m_spend_pubkeys,
                                       block.m_block_version)) {
            continue;
        }
        for (const auto &o : owned) {
            const auto &global_index = (*list)[o.index];
            if (!global_index.is_number_unsigned()) {
                return false;
            }
            ScannedOutput scanned;
            scanned.m_watch_id = watch_id;
            scanned.m_txid = txid;
            scanned.m_height = block.m_height;
            scanned.m_block_time = block.m_time;
            scanned.m_unlock_time = tx.unlock_time;
            scanned.m_key = tx.outputs[o.index].key;
            scanned.m_commitment = o.commitment;
            scanned.m_global_index = global_index.get<uint64_t>();
            scanned.m_output = o;
            if (watch.m_lock_depth > 0) {
                scanned.m_tx_data = tx_data;
            }
            keyImageOf(scanned, watch);
            block.m_outputs.push_back(scanned);
        }
    }
    if (watchesSpends()) {
        for (const auto &in : tx.inputs) {
            if (!in.coinbase) {
                block.m_inputs.emplace_back(in.key_image, txid);
            }
        }
    }
    return true;
}

bool Scanner::watchesSpends() const
{
    return std::any_of(m_watches.begin(), m_watches.end(),
                       [](const auto &w) { return !w.second.m_spend_keys.empty(); });
}

void Scanner::commitBlocks()
{
    while (m_next_height && !m_held) {
        const auto it = m_ahead.find(*m_next_height);
        if (it == m_ahead.end() || it->second.m_next_tx < it->second.m_txids.size()) {
            return;
        }
        const CurrentBlock &block = it->second;
        const auto below = m_block_ids.find(block.m_height - 1);
        if (block.m_height > *m_base_height && below != m_block_ids.end() &&
            0 != memcmp(below->second.data(), block.m_prev_id.data(), 32)) {
            LOGI("Scanner: block %llu doesn't follow the one below, rewinding",
                 (unsigned long long)block.m_height);
            rewind(block.m_height - 1);
            return;
        }
        const auto committed = m_block_ids.find(block.m_height);
        if (committed != m_block_ids.end() && committed->second != block.m_id) {
            LOGI("Scanner: block %llu was replaced since its last scan, rewinding",
                 (unsigned long long)block.m_height);
            rewind(block.m_height);
            return;
        }
        for (const auto &[watch_id, restored] : m_restored) {
            const RestoreAnchor &anchor = restored.m_anchor;
            if ((block.m_height == anchor.m_height && block.m_id != anchor.m_id) ||
                (block.m_height == anchor.m_height + 1 && block.m_prev_id != anchor.m_id)) {
                LOGI("Scanner: block %llu was replaced under watch %lld's restored outputs, "
                     "rescanning it from %llu",
                     (unsigned long long)anchor.m_height, (long long)watch_id,
                     (unsigned long long)restored.m_from_height);
                ScanWatch watch = m_watches.at(watch_id);
                watch.m_start_height = restored.m_from_height;
                addWatch(watch);
                return;
            }
        }
        commitBlock(block);
        m_ahead.erase(it);
    }
}

void Scanner::commitBlock(const CurrentBlock &block)
{
    m_block_ids[block.m_height] = block.m_id;
    for (const auto &o : block.m_outputs) {
        const auto it = m_watches.find(o.m_watch_id);
        if (it == m_watches.end()) {
            continue;
        }
        const ScanWatch &watch = it->second;
        if (watchNext(o.m_watch_id) > block.m_height) {
            m_held = m_held || watch.m_hold;
            continue;
        }
        if (watch.m_lock_depth > 0 && o.m_unlock_time != 0) {
            if (m_invalid_seen.insert(o.m_watch_id).second) {
                LOGW("Scanner: watch %lld was paid with unlock time %llu", (long long)o.m_watch_id,
                     (unsigned long long)o.m_unlock_time);
            }
        }
        m_outputs.push_back(o);
        m_held = m_held || watch.m_hold;
    }
    for (const auto &[watch_id, images] : m_key_images) {
        if (!m_watches.count(watch_id) || watchNext(watch_id) > block.m_height) {
            continue;
        }
        for (const auto &[key_image, txid] : block.m_inputs) {
            if (images.count(key_image)) {
                m_spends.push_back({watch_id, key_image, txid, block.m_height});
            }
        }
    }
    for (auto &[watch_id, next] : m_watch_next) {
        if (next == block.m_height) {
            next = block.m_height + 1;
        }
    }
    m_next_height = block.m_height + 1;
    if (block.m_height >= m_keep_block_ids) {
        dropBlockId(block.m_height - m_keep_block_ids);
    }
}

void Scanner::dropBlockId(uint64_t height)
{
    const auto known = m_block_ids.find(height);
    if (known == m_block_ids.end()) {
        return;
    }
    // A lock's depth is counted from this block for as long as it's watched
    for (const auto &[watch_id, watch] : m_watches) {
        const ScannedOutput *lock = watch.m_lock_depth > 0 ? lockOutput(watch) : nullptr;
        if (lock && height == lock->m_height + watch.m_lock_depth - 1) {
            return;
        }
    }
    m_block_ids.erase(known);
}

const ScannedOutput *Scanner::lockOutput(const ScanWatch &watch) const
{
    const ScannedOutput *found = nullptr;
    for (const auto &o : m_outputs) {
        if (o.m_watch_id == watch.m_id && o.m_output.amount == watch.m_lock_amount &&
            o.m_unlock_time == 0 && (!found || o.m_height < found->m_height)) {
            found = &o;
        }
    }
    return found;
}

size_t Scanner::agreementsNeeded() const { return std::min<size_t>(2, m_daemons.size()); }

void Scanner::requestAgreements(int64_t now)
{
    for (const auto &[watch_id, watch] : m_watches) {
        const int64_t scanned = scannedHeight(watch_id);
        const ScannedOutput *lock = watch.m_lock_depth > 0 ? lockOutput(watch) : nullptr;
        if (!lock || scanned < 0 || (uint64_t)scanned + 1 < lock->m_height + watch.m_lock_depth) {
            continue;
        }
        const uint64_t height = lock->m_height + watch.m_lock_depth - 1;
        // Unknown for a lock restored below where this scan began: its depth goes uncounted
        const auto known = m_block_ids.find(height);
        if (known == m_block_ids.end()) {
            continue;
        }
        const std::array<unsigned char, 32> &block_id = known->second;
        Agreement &agreement = m_agreements[watch_id];
        if (agreement.m_height != height || agreement.m_block_id != block_id) {
            agreement = Agreement();
            agreement.m_height = height;
            agreement.m_block_id = block_id;
        }
        for (size_t d = 0; d < m_daemons.size(); ++d) {
            const auto answer = agreement.m_answers.find(d);
            const bool asked = std::any_of(m_pending.begin(), m_pending.end(), [&](const auto &p) {
                return p.second.m_request == Requests::AGREEMENT && p.second.m_daemon == d &&
                       p.second.m_height == height;
            });
            if (asked || (answer != agreement.m_answers.end() &&
                          now - answer->second.m_at < m_agreement_refresh_seconds)) {
                continue;
            }
            request(d, Requests::AGREEMENT, height,
                    m_daemons[d]->getBlockHeadersRange(0, height, height));
        }
    }
}

void Scanner::onAgreement(const DaemonResponse &response, size_t daemon, uint64_t height,
                          int64_t now)
{
    std::vector<unsigned char> hash;
    const auto headers = response.m_result.find("headers");
    const bool answered = response.m_error.empty() && headers != response.m_result.end() &&
                          headers->is_array() && headers->size() == 1 &&
                          (*headers)[0].is_object() && hexField(hash, (*headers)[0], "hash", 32);
    for (auto &[watch_id, agreement] : m_agreements) {
        if (agreement.m_height != height) {
            continue;
        }
        if (!answered) {
            if (response.m_rpc_error_code == RPC_ERROR_TOO_BIG_HEIGHT) {
                const auto prior = agreement.m_answers.find(daemon);
                const int64_t since = prior != agreement.m_answers.end() && prior->second.m_not_yet
                                          ? prior->second.m_not_yet_since
                                          : now;
                agreement.m_answers[daemon] = {false, now, true, since};
            } else {
                agreement.m_answers.erase(daemon);
            }
            continue;
        }
        const bool agrees = 0 == memcmp(hash.data(), agreement.m_block_id.data(), 32);
        if (!agrees) {
            LOGW("Scanner: daemon %d has another block at %llu", m_daemons[daemon]->id(),
                 (unsigned long long)height);
        }
        agreement.m_answers[daemon] = {agrees, now};
    }
}

static bool keptBefore(const ScannedOutput &a, const ScannedOutput &b)
{
    if ((a.m_unlock_time == 0) != (b.m_unlock_time == 0)) {
        return a.m_unlock_time == 0;
    }
    return a.m_output.amount > b.m_output.amount;
}

std::vector<ScannedOutput> Scanner::outputs(int64_t watch_id) const
{
    // Outputs sharing a one-time key share a key image, so one is kept: unlocked first, then largest
    std::vector<ScannedOutput> out;
    for (const auto &o : m_outputs) {
        if (o.m_watch_id != watch_id) {
            continue;
        }
        const auto same = std::find_if(out.begin(), out.end(), [&](const ScannedOutput &kept) {
            return kept.m_key == o.m_key;
        });
        if (same == out.end()) {
            out.push_back(o);
        } else if (keptBefore(o, *same)) {
            *same = o;
        }
    }
    return out;
}

LockBStatus Scanner::lockB(int64_t watch_id) const
{
    LockBStatus status;
    const auto watch = m_watches.find(watch_id);
    if (watch == m_watches.end() || watch->second.m_lock_depth == 0) {
        return status;
    }
    status.m_invalid_seen = m_invalid_seen.count(watch_id) > 0;
    const ScannedOutput *lock = lockOutput(watch->second);
    if (!lock) {
        status.m_state = atTip(watch_id) ? LockBStates::MISSING : LockBStates::SCANNING;
        return status;
    }
    status.m_lock = *lock;
    status.m_depth = cappedDepth(lock->m_height, watch_id);
    status.m_state = LockBStates::CONFIRMING;
    if (status.m_depth < watch->second.m_lock_depth) {
        return status;
    }
    const uint64_t height = lock->m_height + watch->second.m_lock_depth - 1;
    const auto agreement = m_agreements.find(watch_id);
    const auto known = m_block_ids.find(height);
    if (agreement == m_agreements.end() || known == m_block_ids.end() ||
        agreement->second.m_height != height || agreement->second.m_block_id != known->second) {
        return status;
    }
    size_t agree = 0;
    bool waiting = false;
    const int64_t hold = m_not_yet_hold_blocks * std::max<int64_t>(1, m_ci.targetSpacing());
    for (const auto &[daemon, answer] : agreement->second.m_answers) {
        if (answer.m_not_yet) {
            waiting = waiting || m_now - answer.m_not_yet_since < hold;
        } else if (answer.m_agrees) {
            agree++;
        } else {
            status.m_disputed = true;
        }
    }
    if (!status.m_disputed && !waiting && agree >= agreementsNeeded()) {
        status.m_state = LockBStates::CONFIRMED;
    }
    return status;
}

uint64_t Scanner::cappedDepth(uint64_t height, int64_t watch_id) const
{
    const AnchorStates anchor = anchorState();
    if (anchor == AnchorStates::PENDING || anchor == AnchorStates::DISPUTED) {
        return 0;
    }
    int64_t top = scannedHeight(watch_id);
    const int64_t max_height = maxHeight();
    if (max_height >= 0) {
        top = std::min(top, max_height);
    }
    return top < (int64_t)height ? 0 : (uint64_t)top + 1 - height;
}

void Scanner::setAnchor(uint64_t height, const std::array<unsigned char, 32> &hash, int64_t now)
{
    if (m_anchor && m_anchor->m_height == height && m_anchor->m_hash == hash) {
        return;
    }
    m_anchor = Anchor();
    m_anchor->m_height = height;
    m_anchor->m_time = now;
    m_anchor->m_hash = hash;
}

AnchorStates Scanner::anchorState() const
{
    if (!m_anchor) {
        return AnchorStates::NONE;
    }
    std::map<std::array<unsigned char, 32>, size_t> counts;
    for (const auto &[daemon, answer] : m_anchor->m_answers) {
        if (answer.first) {
            counts[*answer.first]++;
        }
    }
    for (const auto &[hash, count] : counts) {
        if (hash != m_anchor->m_hash && count >= agreementsNeeded()) {
            return AnchorStates::DISPUTED;
        }
    }
    const auto agreed = counts.find(m_anchor->m_hash);
    return agreed != counts.end() && agreed->second >= agreementsNeeded() ? AnchorStates::VERIFIED
                                                                          : AnchorStates::PENDING;
}

uint64_t Scanner::anchorHeight() const { return m_anchor ? m_anchor->m_height : 0; }

int64_t Scanner::maxHeight() const
{
    if (!m_anchor || m_ci.chainType() == ChainParams::REGTEST) {
        return -1;
    }
    const int64_t spacing = std::max<int64_t>(1, m_ci.targetSpacing());
    const int64_t elapsed = std::max<int64_t>(0, m_now - m_anchor->m_time);
    // Block times vary, so the allowance grows by about one block for every 30
    const int64_t drift = elapsed / (spacing * 30);
    return (int64_t)m_anchor->m_height + elapsed / spacing + ANCHOR_HEIGHT_AHEAD_TOLERANCE + drift;
}

void Scanner::requestAnchor(int64_t now)
{
    if (!m_anchor || anchorState() == AnchorStates::VERIFIED) {
        return;
    }
    const uint64_t height = m_anchor->m_height;
    for (size_t d = 0; d < m_daemons.size(); ++d) {
        const auto answer = m_anchor->m_answers.find(d);
        const bool asked = std::any_of(m_pending.begin(), m_pending.end(), [&](const auto &p) {
            return p.second.m_request == Requests::ANCHOR && p.second.m_daemon == d &&
                   p.second.m_height == height;
        });
        if (asked || (answer != m_anchor->m_answers.end() &&
                      now - answer->second.second < m_anchor_recheck_seconds)) {
            continue;
        }
        request(d, Requests::ANCHOR, height, m_daemons[d]->getBlockHeadersRange(0, height, height));
    }
}

void Scanner::onAnchor(const DaemonResponse &response, size_t daemon, uint64_t height, int64_t now)
{
    if (!m_anchor || m_anchor->m_height != height) {
        return;
    }
    std::vector<unsigned char> hash;
    const auto headers = response.m_result.find("headers");
    const bool answered = response.m_error.empty() && headers != response.m_result.end() &&
                          headers->is_array() && headers->size() == 1 &&
                          (*headers)[0].is_object() && hexField(hash, (*headers)[0], "hash", 32);
    m_anchor->m_answers[daemon] = {answered ? std::optional(toArray(hash)) : std::nullopt, now};
    if (answered && toArray(hash) != m_anchor->m_hash) {
        LOGW("Scanner: daemon %d has another block at %llu than the glue's anchor",
             m_daemons[daemon]->id(), (unsigned long long)height);
    }
}

int64_t Scanner::scannedHeight() const { return m_next_height ? (int64_t)*m_next_height - 1 : -1; }

int64_t Scanner::scannedHeight(int64_t watch_id) const
{
    return m_watch_next.count(watch_id) ? (int64_t)watchNext(watch_id) - 1 : -1;
}

bool Scanner::atTip() const
{
    return m_tip && m_next_height &&
           *m_next_height > (m_stop_height ? std::min(*m_tip, *m_stop_height) : *m_tip);
}

bool Scanner::atTip(int64_t watch_id) const
{
    return m_tip && m_watch_next.count(watch_id) &&
           watchNext(watch_id) > (m_stop_height ? std::min(*m_tip, *m_stop_height) : *m_tip);
}

std::optional<ScanWatch> Scanner::watch(int64_t watch_id) const
{
    const auto it = m_watches.find(watch_id);
    return it == m_watches.end() ? std::nullopt : std::optional<ScanWatch>(it->second);
}

} // namespace xmr
} // namespace bsx
