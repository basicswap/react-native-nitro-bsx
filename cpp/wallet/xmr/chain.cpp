/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "wallet/xmr/chain.h"

#include "util/log.h"
#include "util/str.h"
#include "util/tinyformat.h"
#include "wallet/xmr/decoys.h"

#include <algorithm>
#include <chrono>

namespace bsx {
namespace xmr {

namespace {

constexpr uint64_t FEE_ESTIMATE_GRACE_BLOCKS = 10;
constexpr uint64_t RECENT_BLOCKS = 10;

void writeVarint(std::vector<unsigned char> &out, uint64_t v)
{
    while (v >= 0x80) {
        out.push_back((unsigned char)(v | 0x80));
        v >>= 7;
    }
    out.push_back((unsigned char)v);
}

bool sameLock(const ViewKeyLock &a, const ViewKeyLock &b)
{
    return a.m_view_key == b.m_view_key && a.m_spend_pubkey == b.m_spend_pubkey &&
           a.m_start_height == b.m_start_height && a.m_amount == b.m_amount &&
           a.m_depth == b.m_depth && a.m_hold == b.m_hold && a.m_spend_key == b.m_spend_key;
}

} // namespace

Chain::Chain(const Interface &ci, std::vector<std::shared_ptr<DaemonClient>> daemons)
    : m_ci(ci), m_daemons(daemons), m_scanner(ci, daemons), m_pool(ci, daemons)
{
}

int Chain::start()
{
    if (m_daemons.empty()) {
        LOGE("Chain::start: no daemons");
        return 1;
    }
    for (auto &daemon : m_daemons) {
        if (0 != daemon->start()) {
            return 1;
        }
    }
    return 0;
}

void Chain::stop()
{
    for (auto &daemon : m_daemons) {
        daemon->stop();
    }
    m_pending.clear();
    m_jobs.clear();
    m_queued_responses.clear();
    m_distribution_pending = false;
    m_pool.refresh();
    for (auto &[id, sent] : m_sent) {
        sent.m_checks_pending = 0;
    }
    for (auto &[id, search] : m_searches) {
        search.m_asked.clear();
    }
    for (auto &[id, check] : m_spent_checks) {
        check.m_asked.clear();
        check.m_answers.clear();
    }
}

bool Chain::track(size_t daemon, size_t request_id, DaemonRequests request)
{
    if (request_id == 0) {
        return false;
    }
    m_pending[{m_daemons[daemon]->id(), request_id}] = request;
    return true;
}

bool Chain::askInfo()
{
    DaemonClient &daemon = *m_daemons[m_daemon];
    return track(m_daemon, daemon.getInfo(0), DaemonRequests::GET_INFO) &&
           track(m_daemon, daemon.getTxpoolBacklog(0), DaemonRequests::GET_TXPOOL_BACKLOG);
}

bool Chain::askFee()
{
    while (m_fee_asked < m_daemons.size()) {
        const size_t d = (m_fee_start + m_fee_asked++) % m_daemons.size();
        if (track(d, m_daemons[d]->getFeeEstimate(0, FEE_ESTIMATE_GRACE_BLOCKS),
                  DaemonRequests::GET_FEE_ESTIMATE)) {
            return true;
        }
    }
    return false;
}

void Chain::refresh(int64_t now)
{
    if (m_daemons.empty() || !m_pending.empty() || now < m_refresh_at) {
        return;
    }
    m_next = Snapshot();
    m_info_tries = 1;
    m_fee_start = m_daemon;
    m_fee_asked = 0;
    bool queued = askInfo();
    for (size_t i = 0; queued && i < m_scanner.agreementsNeeded(); ++i) {
        queued = askFee();
    }
    if (!queued) {
        m_pending.clear();
        m_refresh_at = now + m_info_retry_seconds;
        return;
    }
    m_refresh_at = now + m_info_refresh_seconds;
}

void Chain::fail(const DaemonResponse &response, DaemonRequests request)
{
    LOGW("Chain: daemon %d failed: %s", response.m_client_id, response.m_error.c_str());
    if (request == DaemonRequests::GET_FEE_ESTIMATE) {
        askFee();
        return;
    }
    size_t fees_lost = 0;
    std::erase_if(m_pending, [&](const auto &entry) {
        if (entry.first.first != response.m_client_id) {
            return false;
        }
        fees_lost += entry.second == DaemonRequests::GET_FEE_ESTIMATE;
        return true;
    });
    m_daemon = (m_daemon + 1) % m_daemons.size();
    m_next.m_count.reset();
    m_next.m_backlog.reset();
    m_next.m_recent_weights.reset();
    if (m_info_tries < m_daemons.size()) {
        ++m_info_tries;
        askInfo();
    }
    for (size_t i = 0; i < fees_lost; ++i) {
        askFee();
    }
}

void Chain::finishRound(int64_t now)
{
    const bool complete = m_next.m_count && m_next.m_fee_answers >= m_scanner.agreementsNeeded();
    if (!m_next.m_count) {
        m_next.m_count = m_current.m_count;
        m_next.m_block_weight_limit = m_current.m_block_weight_limit;
    }
    if (m_next.m_fee_answers < m_scanner.agreementsNeeded()) {
        m_next.m_fee_estimate = m_current.m_fee_estimate;
        m_next.m_fee_disputed = m_current.m_fee_disputed;
    }
    m_current = m_next;
    if (!complete) {
        m_refresh_at = now + m_info_retry_seconds;
    }
}

void Chain::handle(const DaemonResponse &response, int64_t now)
{
    const auto pending = m_pending.find({response.m_client_id, response.m_request_id});
    if (pending == m_pending.end()) {
        return;
    }
    const DaemonRequests request = pending->second;
    m_pending.erase(pending);
    if (!response.m_error.empty() || !response.m_result.is_object() || !handleResult(response)) {
        fail(response, request);
    }
    if (m_next.m_count) {
        m_current.m_count = m_next.m_count;
        m_current.m_block_weight_limit = m_next.m_block_weight_limit;
    }
    if (m_next.m_fee_answers >= m_scanner.agreementsNeeded()) {
        if (m_next.m_fee_disputed && !m_current.m_fee_disputed) {
            LOGE(
                "Chain: the daemons' fee estimates differ by more than %llux, the higher is capped",
                (unsigned long long)FEE_DISPUTE_RATIO);
        }
        m_current.m_fee_estimate = m_next.m_fee_estimate;
        m_current.m_fee_disputed = m_next.m_fee_disputed;
    }
    if (m_pending.empty()) {
        finishRound(now);
    }
}

bool Chain::handleResult(const DaemonResponse &response)
{
    const nlohmann::json &result = response.m_result;
    switch (response.m_request) {
        case DaemonRequests::GET_INFO: {
            const auto count = result.find("height");
            const auto limit = result.find("block_weight_limit");
            if (count == result.end() || !count->is_number_unsigned() || limit == result.end() ||
                !limit->is_number_unsigned() || count->get<uint64_t>() < RECENT_BLOCKS) {
                return false;
            }
            m_next.m_count = count->get<uint64_t>();
            m_next.m_block_weight_limit = limit->get<uint64_t>();
            return track(m_daemon,
                         m_daemons[m_daemon]->getBlockHeadersRange(
                             0, *m_next.m_count - RECENT_BLOCKS, *m_next.m_count - 1),
                         DaemonRequests::GET_BLOCK_HEADERS_RANGE);
        }
        case DaemonRequests::GET_BLOCK_HEADERS_RANGE: {
            const auto headers = result.find("headers");
            std::vector<uint64_t> weights;
            if (headers != result.end() && headers->is_array()) {
                for (const auto &header : *headers) {
                    if (header.is_object() && header.contains("block_weight") &&
                        header["block_weight"].is_number_unsigned()) {
                        weights.push_back(header["block_weight"].get<uint64_t>());
                    }
                }
            }
            if (weights.size() != RECENT_BLOCKS) {
                return false;
            }
            m_next.m_recent_weights = weights;
            return true;
        }
        case DaemonRequests::GET_FEE_ESTIMATE: {
            FeeEstimate estimate;
            if (0 != parseFeeEstimate(estimate, result)) {
                return false;
            }
            m_next.m_fee_estimates.push_back(estimate);
            FeeEstimate merged;
            m_next.m_fee_disputed = mergeFeeEstimates(merged, m_next.m_fee_estimates);
            floorFees(merged);
            m_next.m_fee_estimate = merged;
            m_next.m_fee_answers++;
            return true;
        }
        case DaemonRequests::GET_TXPOOL_BACKLOG: {
            std::vector<BacklogEntry> backlog;
            if (0 != parseTxpoolBacklog(backlog, result)) {
                return false;
            }
            m_next.m_backlog = backlog;
            return true;
        }
        default:
            return true;
    }
}

void Chain::update(int64_t now)
{
    m_scanner.update(now);
    if (m_catch_up) {
        m_catch_up->update(now);
    }
    refresh(now);
    m_pool.update(now, chainHeight(), scannedHeight());
    for (auto &daemon : m_daemons) {
        for (auto &response : daemon->takeResponses()) {
            m_queued_responses.push_back(std::move(response));
        }
    }
    const auto started = std::chrono::steady_clock::now();
    while (!m_queued_responses.empty()) {
        const DaemonResponse response = std::move(m_queued_responses.front());
        m_queued_responses.pop_front();
        if (!m_scanner.handleResponse(response, now) &&
            !(m_catch_up && m_catch_up->handleResponse(response, now)) &&
            !m_pool.handleResponse(response, now, chainHeight()) && !handleJob(response, now)) {
            handle(response, now);
        }
        if (std::chrono::steady_clock::now() - started >=
            std::chrono::milliseconds(m_response_budget_ms)) {
            break;
        }
    }
    updateJobs(now);
}

void Chain::refreshTip()
{
    m_refresh_at = 0;
    m_scanner.refreshTip();
}

int64_t Chain::scannedHeight() const { return m_scanner.scannedHeight(); }

int64_t Chain::scannedHeight(int64_t id) const { return m_scanner.scannedHeight(id); }

// About twice Monero's height in 2026, so no daemon's claim can size a distribution beyond it
static constexpr uint64_t MAX_DISTRIBUTION_ENTRIES = 8'000'000;

int64_t Chain::chainHeight() const
{
    if (!m_current.m_count) {
        return -1;
    }
    const int64_t max_height = m_scanner.maxHeight();
    const int64_t height = (int64_t)*m_current.m_count - 1;
    return max_height < 0 ? height : std::min(height, max_height);
}

uint64_t Chain::trustedCount() const
{
    const AnchorStates anchor = m_scanner.anchorState();
    if (!m_current.m_count || anchor == AnchorStates::PENDING || anchor == AnchorStates::DISPUTED) {
        return 0;
    }
    const int64_t max_height = m_scanner.maxHeight();
    return max_height < 0 ? *m_current.m_count
                          : std::min<uint64_t>(*m_current.m_count, (uint64_t)max_height + 1);
}

void Chain::setAnchor(uint64_t height, const std::array<unsigned char, 32> &hash, int64_t now)
{
    m_scanner.setAnchor(height, hash, now);
}

int Chain::anchorState() const
{
    switch (m_scanner.anchorState()) {
        case AnchorStates::NONE:
            return ViewKeyAnchorStates::NONE;
        case AnchorStates::PENDING:
            return ViewKeyAnchorStates::PENDING;
        case AnchorStates::VERIFIED:
            return ViewKeyAnchorStates::VERIFIED;
        case AnchorStates::DISPUTED:
            return ViewKeyAnchorStates::DISPUTED;
    }
    return ViewKeyAnchorStates::NONE;
}

uint64_t Chain::anchorHeight() const { return m_scanner.anchorHeight(); }

int Chain::feeRate(uint32_t &tier, uint64_t &base_fee, uint64_t &quantization_mask,
                   uint32_t priority) const
{
    const Snapshot &s = m_current;
    if (!s.m_fee_estimate) {
        return 1;
    }
    tier = priority > 0 ? std::min<uint32_t>(priority, 4)
           : s.m_backlog && s.m_recent_weights
               ? adjustPriority(0, *s.m_fee_estimate, *s.m_backlog, s.m_block_weight_limit,
                                *s.m_recent_weights)
               : 1;
    quantization_mask = s.m_fee_estimate->quantization_mask;
    return baseFee(base_fee, *s.m_fee_estimate, tier);
}

void Chain::getInfo(nlohmann::json &j) const
{
    j["chain_height"] = chainHeight();
    j["scanned_height"] = m_scanner.scannedHeight();
    j["at_tip"] = m_scanner.atTip();
    if (m_catch_up) {
        j["catch_up_height"] = m_catch_up->scannedHeight();
    }
    j["daemons"] = m_daemons.size();
    uint32_t tier = 0;
    uint64_t base_fee = 0, mask = 0;
    if (0 == feeRate(tier, base_fee, mask)) {
        j["fee_tier"] = tier;
        j["base_fee"] = base_fee;
    }
}

void Chain::watchLock(int64_t id, const ViewKeyLock &lock)
{
    const auto it = m_locks.find(id);
    if (it != m_locks.end() && sameLock(it->second, lock)) {
        return;
    }
    m_locks[id] = lock;
    ScanWatch watch;
    watch.m_id = id;
    watch.m_view_key = lock.m_view_key;
    watch.m_spend_pubkeys = {lock.m_spend_pubkey};
    if (!lock.m_spend_key.empty()) {
        watch.m_spend_keys = {lock.m_spend_key};
    }
    watch.m_start_height = lock.m_start_height;
    watch.m_lock_amount = lock.m_amount;
    watch.m_lock_depth = lock.m_depth;
    watch.m_hold = lock.m_hold;
    m_scanner.addWatch(watch);
}

std::vector<ViewKeyOutput> Chain::poolPayments(int64_t id)
{
    std::vector<ViewKeyOutput> rv;
    const auto lock = m_locks.find(id);
    const auto wallet = m_wallets.find(id);
    if (lock != m_locks.end()) {
        rv = m_pool.payments(id, lock->second.m_view_key, {lock->second.m_spend_pubkey},
                             scannedHeight(id));
    } else if (wallet != m_wallets.end()) {
        rv = m_pool.payments(id, wallet->second.m_view_key, wallet->second.m_spend_pubkeys,
                             scannedHeight(id));
    }
    std::set<std::vector<unsigned char>> mined;
    for (const auto &output : outputs(id)) {
        mined.insert(output.m_txid);
    }
    std::erase_if(rv, [&](const ViewKeyOutput &o) { return mined.count(o.m_txid) > 0; });
    return rv;
}

void Chain::watchWallet(int64_t id, const ViewKeyWallet &wallet)
{
    if (wallet.m_spend_keys.size() != wallet.m_spend_pubkeys.size()) {
        LOGE("Chain: wallet %lld needs a spend key for each address", (long long)id);
        return;
    }
    const auto it = m_wallets.find(id);
    if (it != m_wallets.end() && it->second.m_view_key == wallet.m_view_key &&
        it->second.m_start_height == wallet.m_start_height &&
        it->second.m_spend_pubkeys.size() <= wallet.m_spend_pubkeys.size() &&
        std::equal(it->second.m_spend_pubkeys.begin(), it->second.m_spend_pubkeys.end(),
                   wallet.m_spend_pubkeys.begin())) {
        const size_t known = it->second.m_spend_pubkeys.size();
        if (wallet.m_spend_pubkeys.size() > known) {
            const std::vector<std::vector<unsigned char>> pubkeys(
                wallet.m_spend_pubkeys.begin() + known, wallet.m_spend_pubkeys.end());
            const std::vector<secure_bytes> keys(wallet.m_spend_keys.begin() + known,
                                                 wallet.m_spend_keys.end());
            m_scanner.addWatchKeys(id, pubkeys, keys, wallet.m_keys_from_height);
            if (m_catch_up && m_catch_up->watch(id)) {
                m_catch_up->addWatchKeys(id, pubkeys, keys, wallet.m_keys_from_height);
            }
        }
        it->second = wallet;
        return;
    }
    m_wallets[id] = wallet;
    ScanWatch watch;
    watch.m_id = id;
    watch.m_view_key = wallet.m_view_key;
    watch.m_spend_pubkeys = wallet.m_spend_pubkeys;
    watch.m_spend_keys = wallet.m_spend_keys;
    watch.m_start_height = wallet.m_start_height;
    m_scanner.addWatch(watch);
}

std::vector<ViewKeySeenSpend> Chain::spends(int64_t id) const
{
    std::vector<ViewKeySeenSpend> seen;
    for (const auto &s : m_scanner.spends(id)) {
        ViewKeySeenSpend spend;
        spend.m_key_image.assign(s.m_key_image.begin(), s.m_key_image.end());
        spend.m_txid.assign(s.m_txid.begin(), s.m_txid.end());
        spend.m_height = s.m_height;
        seen.push_back(std::move(spend));
    }
    return seen;
}

void Chain::startCatchUp(uint64_t from_height, uint64_t to_height,
                         const std::map<int64_t, uint64_t> &below)
{
    m_catch_up = std::make_unique<Scanner>(m_ci, m_daemons);
    m_catch_up->m_tip_refresh_seconds = m_scanner.m_tip_refresh_seconds;
    m_catch_up->m_agreement_refresh_seconds = m_scanner.m_agreement_refresh_seconds;
    m_catch_up->m_anchor_recheck_seconds = m_scanner.m_anchor_recheck_seconds;
    m_catch_up->m_rescan_only = true;
    m_catch_up->m_stop_height = to_height;
    m_catch_up_below.clear();
    for (const auto &[id, height] : below) {
        std::optional<ScanWatch> watch = m_scanner.watch(id);
        if (!watch) {
            continue;
        }
        watch->m_start_height = from_height;
        watch->m_hold = false;
        m_catch_up->addWatch(*watch);
        m_catch_up_below[id] = height;
    }
}

int Chain::catchUpState() const
{
    return !m_catch_up           ? ViewKeyCatchUpStates::NONE
           : m_catch_up->atTip() ? ViewKeyCatchUpStates::DONE
                                 : ViewKeyCatchUpStates::RUNNING;
}

void Chain::finishCatchUp()
{
    if (!m_catch_up) {
        return;
    }
    for (const auto &[id, height] : m_catch_up_below) {
        std::vector<ScannedOutput> earlier = m_catch_up->outputs(id);
        std::erase_if(earlier, [&](const ScannedOutput &o) { return o.m_height >= height; });
        m_scanner.restoreOutputs(earlier);
        std::vector<ScannedSpend> spent = m_catch_up->spends(id);
        std::erase_if(spent, [&](const ScannedSpend &s) { return s.m_height >= height; });
        m_scanner.restoreSpends(spent);
    }
    m_catch_up.reset();
    m_catch_up_below.clear();
}

void Chain::forget(int64_t id)
{
    m_scanner.removeWatch(id);
    if (m_catch_up) {
        m_catch_up->removeWatch(id);
        m_catch_up_below.erase(id);
        if (m_catch_up_below.empty()) {
            m_catch_up.reset();
        }
    }
    m_locks.erase(id);
    m_wallets.erase(id);
    m_pool.forget(id);
    m_sweeps.erase(id);
    m_sent.erase(id);
    m_searches.erase(id);
    m_spent_checks.erase(id);
    std::erase_if(m_jobs, [&](const auto &j) {
        return j.second.first != Jobs::DISTRIBUTION && j.second.second == id;
    });
}

ViewKeyLockStatus Chain::lockStatus(int64_t id) const
{
    const LockBStatus lock = m_scanner.lockB(id);
    ViewKeyLockStatus status;
    switch (lock.m_state) {
        case LockBStates::SCANNING:
            status.m_state = ViewKeyLockStates::SCANNING;
            break;
        case LockBStates::MISSING:
            status.m_state = ViewKeyLockStates::MISSING;
            break;
        case LockBStates::CONFIRMING:
            status.m_state = ViewKeyLockStates::CONFIRMING;
            break;
        case LockBStates::CONFIRMED:
            status.m_state = ViewKeyLockStates::CONFIRMED;
            break;
    }
    status.m_invalid_seen = lock.m_invalid_seen;
    status.m_disputed = lock.m_disputed;
    status.m_depth = lock.m_depth;
    if (lock.m_lock) {
        status.m_txid.assign(lock.m_lock->m_txid.begin(), lock.m_lock->m_txid.end());
        status.m_height = lock.m_lock->m_height;
        status.m_value = lock.m_lock->m_output.amount;
        status.m_tx_data = lock.m_lock->m_tx_data;
    }
    return status;
}

std::string Chain::savedOutputs(int64_t id, uint64_t below_height) const
{
    nlohmann::json rows = nlohmann::json::array();
    for (const auto &o : m_scanner.outputs(id)) {
        if (o.m_height >= below_height) {
            continue;
        }
        rows.push_back({{"txid", hex_str(o.m_txid.data(), 32)},
                        {"height", o.m_height},
                        {"block_time", o.m_block_time},
                        {"unlock_time", o.m_unlock_time},
                        {"key", hex_str(o.m_key.data(), 32)},
                        {"global_index", o.m_global_index},
                        {"index", o.m_output.index},
                        {"spend_pubkey_index", o.m_output.spend_pubkey_index},
                        {"amount", o.m_output.amount},
                        {"mask", hex_str(o.m_output.mask.data(), 32)},
                        {"commitment", hex_str(o.m_output.commitment.data(), 32)},
                        {"derivation", hex_str(o.m_output.derivation.data(), 32)},
                        {"tx_pubkey", hex_str(o.m_output.tx_pubkey.data(), 32)}});
    }
    nlohmann::json saved = {{"outputs", rows}};
    const auto anchor = rows.empty() ? std::nullopt : m_scanner.savedAnchor(id, below_height);
    if (anchor) {
        saved["block"] = {{"height", anchor->m_height}, {"id", hex_str(anchor->m_id.data(), 32)}};
    }
    return saved.dump();
}

int Chain::restoreOutputs(int64_t id, const std::string &saved, uint64_t from_height)
{
    const nlohmann::json parsed = nlohmann::json::parse(saved, nullptr, false);
    if (!parsed.is_object() || !parsed.contains("outputs") || !parsed["outputs"].is_array()) {
        return 1;
    }
    const nlohmann::json &j = parsed["outputs"];
    const auto hex32 = [](std::array<unsigned char, 32> &out, const nlohmann::json &e,
                          const char *name) {
        std::vector<unsigned char> bytes;
        if (!hexField(bytes, e, name, 32)) {
            return false;
        }
        memcpy(out.data(), bytes.data(), 32);
        return true;
    };
    std::vector<ScannedOutput> outputs;
    for (const auto &e : j) {
        ScannedOutput o;
        o.m_watch_id = id;
        if (!e.is_object() || !hex32(o.m_txid, e, "txid") || !hex32(o.m_key, e, "key") ||
            !hex32(o.m_output.mask, e, "mask") || !hex32(o.m_output.commitment, e, "commitment") ||
            !hex32(o.m_output.derivation, e, "derivation") ||
            !hex32(o.m_output.tx_pubkey, e, "tx_pubkey") ||
            !e.value("height", nlohmann::json()).is_number_unsigned() ||
            !e.value("global_index", nlohmann::json()).is_number_unsigned() ||
            !e.value("index", nlohmann::json()).is_number_unsigned() ||
            !e.value("spend_pubkey_index", nlohmann::json()).is_number_unsigned() ||
            !e.value("amount", nlohmann::json()).is_number_unsigned() ||
            !e.value("unlock_time", nlohmann::json()).is_number_unsigned() ||
            !e.value("block_time", nlohmann::json(0)).is_number_unsigned()) {
            return 1;
        }
        o.m_height = e["height"];
        // Saved before block times were kept: 0
        o.m_block_time = e.value("block_time", (uint64_t)0);
        o.m_unlock_time = e["unlock_time"];
        o.m_global_index = e["global_index"];
        o.m_output.index = e["index"];
        o.m_output.spend_pubkey_index = e["spend_pubkey_index"];
        o.m_output.amount = e["amount"];
        o.m_commitment = o.m_output.commitment;
        outputs.push_back(std::move(o));
    }
    const auto block = parsed.find("block");
    if (block != parsed.end()) {
        RestoreAnchor anchor;
        std::array<unsigned char, 32> block_id{};
        if (!block->is_object() || !block->value("height", nlohmann::json()).is_number_unsigned() ||
            !hex32(block_id, *block, "id")) {
            return 1;
        }
        anchor.m_height = (*block)["height"];
        anchor.m_id = block_id;
        if (std::any_of(outputs.begin(), outputs.end(),
                        [&](const ScannedOutput &o) { return o.m_height > anchor.m_height; }) ||
            !m_scanner.anchorRestored(id, anchor, from_height)) {
            return 1;
        }
    }
    m_scanner.restoreOutputs(outputs);
    return 0;
}

std::vector<ViewKeyOutput> Chain::outputs(int64_t id) const
{
    uint32_t tier = 0;
    uint64_t base_fee = 0, quantization_mask = 0;
    const bool rated = m_current.m_count && 0 == feeRate(tier, base_fee, quantization_mask);
    std::vector<ViewKeyOutput> found;
    for (const auto &output : m_scanner.outputs(id)) {
        ViewKeyOutput o;
        o.m_txid.assign(output.m_txid.begin(), output.m_txid.end());
        o.m_index = (uint32_t)output.m_output.index;
        o.m_height = output.m_height;
        o.m_amount = output.m_output.amount;
        o.m_unlock_time = output.m_unlock_time;
        o.m_spendable = rated && canSpend(output, trustedCount(), base_fee);
        o.m_address = (uint32_t)output.m_output.spend_pubkey_index;
        if (output.m_key_image) {
            o.m_key_image.assign(output.m_key_image->begin(), output.m_key_image->end());
        }
        found.push_back(std::move(o));
    }
    return found;
}

int Chain::beginSpend(int64_t id, Sweep &sweep)
{
    if (sweep.m_inputs.empty()) {
        return 1;
    }
    std::erase_if(m_jobs, [&](const auto &j) {
        return j.second.second == id &&
               (j.second.first == Jobs::OUTS || j.second.first == Jobs::KEY_IMAGES);
    });
    sweep.m_result.m_state = ViewKeySweepStates::BUILDING;
    m_sweeps[id] = std::move(sweep);
    m_distribution_fresh_to.reset();
    return 0;
}

int Chain::startLockSweep(int64_t id, const secure_bytes &spend_key,
                          const std::vector<unsigned char> &dest, uint32_t priority)
{
    const auto existing = m_sweeps.find(id);
    if (existing != m_sweeps.end() &&
        existing->second.m_result.m_state != ViewKeySweepStates::FAILED) {
        return 0;
    }
    if (m_locks.count(id) == 0 || !m_current.m_count) {
        return 1;
    }
    Sweep sweep;
    uint32_t tier = 0;
    if (0 != feeRate(tier, sweep.m_base_fee, sweep.m_quantization_mask, priority)) {
        return 1;
    }
    for (const auto &output : m_scanner.outputs(id)) {
        if (canSpend(output, trustedCount(), sweep.m_base_fee)) {
            sweep.m_inputs.push_back(output);
        }
    }
    // Anyone can pay the lock's address; more inputs could push get_outs past MAX_OUTS
    std::stable_sort(sweep.m_inputs.begin(), sweep.m_inputs.end(),
                     [](const ScannedOutput &a, const ScannedOutput &b) {
                         return a.m_output.amount > b.m_output.amount;
                     });
    if (sweep.m_inputs.empty()) {
        return 2;
    }
    if (sweep.m_inputs.size() > MAX_LOCK_SWEEP_INPUTS) {
        sweep.m_inputs.resize(MAX_LOCK_SWEEP_INPUTS);
    }
    sweep.m_source = id;
    sweep.m_spend_key = spend_key;
    sweep.m_dest = dest;
    return beginSpend(id, sweep);
}

int Chain::startSpend(int64_t id, const ViewKeySpend &spend)
{
    const auto existing = m_sweeps.find(id);
    if (existing != m_sweeps.end() &&
        existing->second.m_result.m_state != ViewKeySweepStates::FAILED &&
        existing->second.m_source == spend.m_source && existing->second.m_named == spend.m_inputs &&
        existing->second.m_dest == spend.m_dest && existing->second.m_amount == spend.m_amount &&
        existing->second.m_outputs == spend.m_outputs &&
        existing->second.m_subtract_fee == spend.m_subtract_fee) {
        return 0;
    }
    const auto refuse = [&](const std::string &reason) {
        LOGW("Chain::startSpend %lld refused: %s; trusted count %llu, anchor %d, tip %lld",
             (long long)id, reason.c_str(), (unsigned long long)trustedCount(),
             (int)m_scanner.anchorState(),
             m_current.m_count ? (long long)*m_current.m_count : -1LL);
        return 1;
    };
    const auto wallet = m_wallets.find(spend.m_source);
    if (wallet == m_wallets.end() && m_locks.count(spend.m_source) == 0) {
        return refuse(strprintf("unknown source %lld", (long long)spend.m_source));
    }
    if (!m_current.m_count) {
        return refuse("no chain tip");
    }
    if (spend.m_inputs.empty() || (spend.m_amount == 0 && !spend.m_outputs.empty()) ||
        (spend.m_amount == 0 && spend.m_subtract_fee)) {
        return refuse("no inputs or no amount");
    }
    Sweep sweep;
    uint32_t tier = 0;
    if (0 != feeRate(tier, sweep.m_base_fee, sweep.m_quantization_mask, spend.m_priority)) {
        return refuse("no fee rate");
    }
    const std::vector<ScannedOutput> found = m_scanner.outputs(spend.m_source);
    for (const auto &[txid, index] : spend.m_inputs) {
        const auto it = std::find_if(found.begin(), found.end(), [&](const ScannedOutput &o) {
            return o.m_output.index == index && txid.size() == o.m_txid.size() &&
                   std::equal(txid.begin(), txid.end(), o.m_txid.begin());
        });
        if (it == found.end()) {
            return refuse(strprintf("input %s:%u not scanned", hex_str(txid), (unsigned)index));
        }
        if (!canSpend(*it, trustedCount(), sweep.m_base_fee)) {
            return refuse(strprintf(
                "input %s:%u at height %llu, unlock time %llu, amount %llu "
                "not spendable",
                hex_str(txid), (unsigned)index, (unsigned long long)it->m_height,
                (unsigned long long)it->m_unlock_time, (unsigned long long)it->m_output.amount));
        }
        sweep.m_inputs.push_back(*it);
        if (wallet != m_wallets.end()) {
            const size_t address = it->m_output.spend_pubkey_index;
            if (address >= wallet->second.m_spend_keys.size()) {
                return refuse(
                    strprintf("input %s:%u has no spend key", hex_str(txid), (unsigned)index));
            }
            sweep.m_input_keys.push_back(wallet->second.m_spend_keys[address]);
        }
    }
    sweep.m_source = spend.m_source;
    sweep.m_named = spend.m_inputs;
    sweep.m_spend_key = spend.m_spend_key;
    sweep.m_dest = spend.m_dest;
    sweep.m_amount = spend.m_amount;
    sweep.m_outputs = spend.m_outputs;
    sweep.m_subtract_fee = spend.m_subtract_fee;
    return beginSpend(id, sweep);
}

int Chain::feePerKb(uint64_t &rate) const
{
    uint32_t tier = 0;
    uint64_t base_fee = 0, quantization_mask = 0;
    if (0 != feeRate(tier, base_fee, quantization_mask)) {
        return 1;
    }
    rate = base_fee * 1000;
    return 0;
}

int Chain::reserveProof(std::string &proof, int64_t id,
                        const std::vector<std::pair<std::vector<unsigned char>, uint32_t>> &outputs,
                        const secure_bytes &spend_key, const secure_bytes &view_key,
                        const std::string &message) const
{
    const std::vector<ScannedOutput> found = m_scanner.outputs(id);
    std::vector<ScannedOutput> proven;
    for (const auto &[txid, index] : outputs) {
        const auto it = std::find_if(found.begin(), found.end(), [&](const ScannedOutput &o) {
            return o.m_output.index == index && txid.size() == o.m_txid.size() &&
                   std::equal(txid.begin(), txid.end(), o.m_txid.begin());
        });
        if (it == found.end()) {
            return 1;
        }
        proven.push_back(*it);
    }
    return xmr::reserveProof(proof, spend_key, view_key, proven, message);
}

uint64_t Chain::spendableDepth() const { return spendableAge(); }

int Chain::fractionalThreshold(uint64_t &threshold, uint32_t priority) const
{
    uint32_t tier = 0;
    uint64_t base_fee = 0, quantization_mask = 0;
    if (0 != feeRate(tier, base_fee, quantization_mask, priority)) {
        return 1;
    }
    threshold = bsx::xmr::fractionalThreshold(base_fee);
    return 0;
}

int Chain::estimateFee(uint64_t &fee, size_t n_inputs, size_t n_outputs, uint32_t priority) const
{
    uint32_t tier = 0;
    uint64_t base_fee = 0, quantization_mask = 0;
    if (n_inputs == 0 || n_outputs < 2 ||
        0 != feeRate(tier, base_fee, quantization_mask, priority)) {
        return 1;
    }
    fee = feeFromWeight(base_fee, estimateTxWeight(n_inputs, n_outputs, 0), quantization_mask);
    return 0;
}

void Chain::dropSweep(int64_t id)
{
    m_sweeps.erase(id);
    std::erase_if(m_jobs, [&](const auto &j) {
        return j.second.second == id &&
               (j.second.first == Jobs::OUTS || j.second.first == Jobs::KEY_IMAGES);
    });
}

ViewKeySweep Chain::sweep(int64_t id) const
{
    const auto it = m_sweeps.find(id);
    return it == m_sweeps.end() ? ViewKeySweep() : it->second.m_result;
}

void Chain::sendTx(int64_t id, const std::vector<unsigned char> &txid,
                   const std::vector<unsigned char> &tx_data)
{
    trackTx(id, txid);
    for (size_t d = 0; d < m_daemons.size(); ++d) {
        if (!job(Jobs::SEND, id, d, m_daemons[d]->sendRawTransaction(id, tx_data))) {
            LOGW("Chain: daemon %d refused to queue a send", m_daemons[d]->id());
        }
    }
}

void Chain::trackTx(int64_t id, const std::vector<unsigned char> &txid)
{
    Sent &sent = m_sent[id];
    if (sent.m_txid != txid) {
        std::erase_if(m_jobs, [&](const auto &j) {
            return j.second.second == id &&
                   (j.second.first == Jobs::SEND || j.second.first == Jobs::TX);
        });
        sent = Sent();
        sent.m_txid = txid;
    }
}

ViewKeyTxStatus Chain::txStatus(int64_t id) const
{
    const auto it = m_sent.find(id);
    if (it == m_sent.end()) {
        return ViewKeyTxStatus();
    }
    ViewKeyTxStatus status = it->second.m_status;
    if (trustedCount() == 0) {
        status.m_depth = 0;
        status.m_height = 0;
    }
    return status;
}

void Chain::startHeightSearch(int64_t id, uint64_t timestamp)
{
    std::erase_if(m_jobs, [&](const auto &j) {
        return j.second.first == Jobs::SEARCH && j.second.second == id;
    });
    Search &search = m_searches[id];
    search = Search();
    search.m_search.m_result.m_state = ViewKeySearchStates::SEARCHING;
    search.m_search.m_target = timestamp;
}

ViewKeyHeightSearch Chain::heightSearch(int64_t id) const
{
    const auto it = m_searches.find(id);
    return it == m_searches.end() ? ViewKeyHeightSearch() : it->second.m_search.m_result;
}

void Chain::startSpentCheck(int64_t id, const secure_bytes &spend_key)
{
    std::erase_if(m_jobs, [&](const auto &j) {
        return j.second.first == Jobs::SPENT && j.second.second == id;
    });
    SpentCheck &check = m_spent_checks[id];
    check = SpentCheck();
    const std::vector<ScannedOutput> found = m_scanner.outputs(id);
    if (0 != keyImages(check.m_key_images, spend_key, found)) {
        check.m_result.m_state = ViewKeySearchStates::FAILED;
        check.m_result.m_error = "an output isn't the address's";
        return;
    }
    for (const auto &output : found) {
        ViewKeyOutput o;
        o.m_txid.assign(output.m_txid.begin(), output.m_txid.end());
        o.m_index = (uint32_t)output.m_output.index;
        o.m_height = output.m_height;
        o.m_amount = output.m_output.amount;
        check.m_outputs.push_back(std::move(o));
    }
    check.m_result.m_state =
        found.empty() ? ViewKeySearchStates::FOUND : ViewKeySearchStates::SEARCHING;
}

ViewKeySpentCheck Chain::spentCheck(int64_t id) const
{
    const auto it = m_spent_checks.find(id);
    return it == m_spent_checks.end() ? ViewKeySpentCheck() : it->second.m_result;
}

void Chain::startProofCheck(int64_t id, const ReserveProof &proof,
                            const std::array<unsigned char, 32> &spend_pubkey,
                            const std::array<unsigned char, 32> &view_pubkey,
                            const std::string &message)
{
    dropProofCheck(id);
    ProofCheck &check = m_proof_checks[id];
    check.m_status.m_state = ProofCheckStates::CHECKING;
    check.m_proof = proof;
    check.m_spend_pubkey = spend_pubkey;
    check.m_view_pubkey = view_pubkey;
    check.m_message = message;
    if (proof.entries.size() > DaemonClient::MAX_TRANSACTIONS) {
        failProofCheck(check, strprintf("A proof of more than %zu outputs is more than a "
                                        "restricted daemon returns",
                                        DaemonClient::MAX_TRANSACTIONS));
    } else if (proof.entries.empty()) {
        finishProofCheck(check);
    }
}

Chain::ProofCheckStatus Chain::proofCheck(int64_t id) const
{
    const auto it = m_proof_checks.find(id);
    if (it == m_proof_checks.end()) {
        ProofCheckStatus unknown;
        unknown.m_error = "Unknown reserve proof check";
        return unknown;
    }
    return it->second.m_status;
}

void Chain::dropProofCheck(int64_t id)
{
    std::erase_if(m_jobs, [&](const auto &j) {
        return (j.second.first == Jobs::PROOF_TXS || j.second.first == Jobs::PROOF_SPENT) &&
               j.second.second == id;
    });
    m_proof_checks.erase(id);
}

void Chain::failProofCheck(ProofCheck &check, const std::string &error)
{
    check.m_status.m_state = ProofCheckStates::FAILED;
    check.m_status.m_error = error;
    check.m_txs.clear();
    check.m_spent.clear();
    LOGW("Chain: reserve proof check failed: %s", error.c_str());
}

int Chain::parseDaemonTx(Tx &tx, std::string &error, const nlohmann::json &entry,
                         std::span<const unsigned char> txid) const
{
    if (!entry.is_object()) {
        error = "Failed to parse transaction from daemon";
        return 1;
    }
    const auto in_pool = entry.find("in_pool");
    if (in_pool != entry.end() && in_pool->is_boolean() && in_pool->get<bool>()) {
        error = "Tx is unconfirmed";
        return 1;
    }
    std::vector<unsigned char> data, prunable_hash, read_txid;
    if (!entry.contains("pruned_as_hex") || !entry["pruned_as_hex"].is_string() ||
        !entry.contains("prunable_hash") || !entry["prunable_hash"].is_string() ||
        0 != decode_hex(data, entry["pruned_as_hex"].get<std::string>()) ||
        0 != decode_hex(prunable_hash, entry["prunable_hash"].get<std::string>()) ||
        0 != m_ci.parsePrunedTx(tx, data, prunable_hash, &read_txid)) {
        error = "Failed to parse transaction from daemon";
        return 1;
    }
    if (read_txid.size() != 32 || txid.size() != 32 ||
        0 != memcmp(read_txid.data(), txid.data(), 32)) {
        error = "Failed to get the right transaction from daemon";
        return 1;
    }
    return 0;
}

void Chain::startTxMatch(int64_t id, const std::array<unsigned char, 32> &txid,
                         std::vector<TxMatchKey> keys)
{
    dropTxMatch(id);
    TxMatch &match = m_tx_matches[id];
    match.m_status.m_state = TxMatchStates::CHECKING;
    match.m_txid = txid;
    match.m_keys = std::move(keys);
}

Chain::TxMatchStatus Chain::txMatch(int64_t id) const
{
    const auto it = m_tx_matches.find(id);
    if (it == m_tx_matches.end()) {
        TxMatchStatus unknown;
        unknown.m_error = "Unknown tx match";
        return unknown;
    }
    return it->second.m_status;
}

void Chain::dropTxMatch(int64_t id)
{
    std::erase_if(m_jobs, [&](const auto &j) {
        return j.second.first == Jobs::MATCH_TX && j.second.second == id;
    });
    m_tx_matches.erase(id);
}

void Chain::failTxMatch(TxMatch &match, const std::string &error)
{
    match.m_status.m_state = TxMatchStates::FAILED;
    match.m_status.m_error = error;
    match.m_txs.clear();
    LOGW("Chain: tx match failed: %s", error.c_str());
}

void Chain::onMatchTx(TxMatch &match, const DaemonResponse &response)
{
    const auto txs =
        response.m_result.is_object() ? response.m_result.find("txs") : response.m_result.end();
    if (!response.m_error.empty() || txs == response.m_result.end() || !txs->is_array() ||
        txs->size() != 1) {
        m_daemon = (m_daemon + 1) % m_daemons.size();
        failTxMatch(match,
                    strprintf("daemon %d: %s", response.m_client_id,
                              response.m_error.empty() ? "Failed to get transaction from daemon"
                                                       : response.m_error.c_str()));
        return;
    }
    Tx tx;
    std::string error;
    if (0 != parseDaemonTx(tx, error, (*txs)[0], match.m_txid)) {
        failTxMatch(match, error);
        return;
    }
    match.m_txs[response.m_client_id] = std::move(tx);
    finishTxMatch(match);
}

void Chain::finishTxMatch(TxMatch &match)
{
    if (match.m_txs.size() < m_scanner.agreementsNeeded()) {
        return;
    }
    const Tx tx = match.m_txs.begin()->second;
    if (std::any_of(match.m_txs.begin(), match.m_txs.end(),
                    [&](const auto &answer) { return answer.second != tx; })) {
        failTxMatch(match, "The daemons disagree on the tx");
        return;
    }
    std::vector<TxMatchOutput> outputs;
    for (const auto &key : match.m_keys) {
        std::vector<OwnedOutput> owned;
        if (0 != m_ci.findOwnedOutputs(owned, tx, key.m_view_key,
                                       {std::vector<unsigned char>(key.m_spend_pubkey.begin(),
                                                                   key.m_spend_pubkey.end())})) {
            failTxMatch(match, "Failed to read the tx's outputs");
            return;
        }
        for (const auto &output : owned) {
            outputs.push_back({key.m_key, output.index, output.amount});
        }
    }
    match.m_status.m_state = TxMatchStates::DONE;
    match.m_status.m_outputs = std::move(outputs);
    match.m_txs.clear();
}

void Chain::onProofTxs(ProofCheck &check, const DaemonResponse &response)
{
    const auto txs =
        response.m_result.is_object() ? response.m_result.find("txs") : response.m_result.end();
    if (!response.m_error.empty() || txs == response.m_result.end() || !txs->is_array() ||
        txs->size() != check.m_proof.entries.size()) {
        m_daemon = (m_daemon + 1) % m_daemons.size();
        failProofCheck(check,
                       strprintf("daemon %d: %s", response.m_client_id,
                                 response.m_error.empty() ? "Failed to get transaction from daemon"
                                                          : response.m_error.c_str()));
        return;
    }
    std::vector<Tx> parsed(check.m_proof.entries.size());
    for (size_t i = 0; i < parsed.size(); ++i) {
        std::string error;
        if (0 != parseDaemonTx(parsed[i], error, (*txs)[i], check.m_proof.entries[i].txid)) {
            failProofCheck(check, error);
            return;
        }
    }
    check.m_txs[response.m_client_id] = std::move(parsed);
    finishProofCheck(check);
}

void Chain::onProofSpent(ProofCheck &check, const DaemonResponse &response)
{
    const auto statuses = response.m_result.is_object() ? response.m_result.find("spent_status")
                                                        : response.m_result.end();
    bool usable = response.m_error.empty() && statuses != response.m_result.end() &&
                  statuses->is_array() && statuses->size() == check.m_proof.entries.size();
    std::vector<uint64_t> answer;
    for (size_t i = 0; usable && i < check.m_proof.entries.size(); ++i) {
        usable = (*statuses)[i].is_number_unsigned();
        if (usable) {
            answer.push_back((*statuses)[i].get<uint64_t>());
        }
    }
    if (!usable) {
        m_daemon = (m_daemon + 1) % m_daemons.size();
        failProofCheck(check, strprintf("daemon %d: %s", response.m_client_id,
                                        response.m_error.empty()
                                            ? "Failed to get key image spent status from daemon"
                                            : response.m_error.c_str()));
        return;
    }
    check.m_spent[response.m_client_id] = std::move(answer);
    finishProofCheck(check);
}

void Chain::finishProofCheck(ProofCheck &check)
{
    const size_t needed = m_scanner.agreementsNeeded();
    const size_t n = check.m_proof.entries.size();
    if (n > 0 && (check.m_txs.size() < needed || check.m_spent.size() < needed)) {
        return;
    }
    std::vector<Tx> txs(n);
    if (n > 0) {
        txs = check.m_txs.begin()->second;
        if (std::any_of(check.m_txs.begin(), check.m_txs.end(),
                        [&](const auto &answer) { return answer.second != txs; })) {
            failProofCheck(check, "The daemons disagree on the proof's txs");
            return;
        }
    }
    // Spent where any daemon asked has it spent, in a block or in its pool, as wallet2 counts it
    std::vector<bool> spent(n, false);
    for (size_t i = 0; i < n; ++i) {
        spent[i] = std::any_of(check.m_spent.begin(), check.m_spent.end(),
                               [&](const auto &answer) { return answer.second[i] != 0; });
    }
    std::string error;
    if (0 != checkReserveProof(check.m_status.m_result, error, m_ci, check.m_proof,
                               check.m_spend_pubkey, check.m_view_pubkey, check.m_message, txs,
                               spent)) {
        failProofCheck(check, error);
        return;
    }
    check.m_status.m_state = ProofCheckStates::DONE;
    check.m_txs.clear();
    check.m_spent.clear();
}

void Chain::loadCache(const std::vector<unsigned char> &data)
{
    m_rct_offsets.clear();
    m_rct_start = 0;
    m_cached = 0;
    m_distribution_fresh_to.reset();
    if (data.empty()) {
        return;
    }
    size_t o = 0;
    uint64_t start = 0, count = 0;
    if (!readVarint(start, data, o) || !readVarint(count, data, o) || count > data.size() - o) {
        LOGW("Chain: unreadable output distribution cache");
        return;
    }
    std::vector<uint64_t> offsets;
    offsets.reserve(count);
    uint64_t total = 0;
    for (uint64_t i = 0; i < count; ++i) {
        uint64_t delta = 0;
        if (!readVarint(delta, data, o) || delta > UINT64_MAX - total) {
            LOGW("Chain: unreadable output distribution cache");
            return;
        }
        total += delta;
        offsets.push_back(total);
    }
    if (o != data.size()) {
        LOGW("Chain: unreadable output distribution cache");
        return;
    }
    m_rct_start = start;
    m_rct_offsets = std::move(offsets);
    m_cached = m_rct_offsets.size();
}

bool Chain::takeCache(std::vector<unsigned char> &data)
{
    if (!m_cache_changed) {
        return false;
    }
    m_cache_changed = false;
    data.clear();
    if (m_cached == 0) {
        return true;
    }
    writeVarint(data, m_rct_start);
    writeVarint(data, m_cached);
    uint64_t previous = 0;
    for (size_t i = 0; i < m_cached; ++i) {
        writeVarint(data, m_rct_offsets[i] - previous);
        previous = m_rct_offsets[i];
    }
    return true;
}

bool Chain::job(Jobs kind, int64_t id, size_t daemon, size_t request_id)
{
    if (request_id == 0) {
        return false;
    }
    m_jobs[{m_daemons[daemon]->id(), request_id}] = {kind, id};
    return true;
}

void Chain::failSweep(int64_t id, const std::string &error)
{
    LOGW("Chain: sweep %lld failed: %s", (long long)id, error.c_str());
    Sweep &sweep = m_sweeps[id];
    sweep.m_result.m_state = ViewKeySweepStates::FAILED;
    sweep.m_result.m_error = error;
    sweep.m_spend_key.clear();
}

void Chain::updateJobs(int64_t now)
{
    if (m_daemons.empty()) {
        return;
    }
    const auto waiting = [](const Sweep &sweep) {
        return sweep.m_result.m_state == ViewKeySweepStates::BUILDING &&
               sweep.m_stage == Sweep::Stages::DISTRIBUTION;
    };
    const bool any_waiting = std::any_of(m_sweeps.begin(), m_sweeps.end(),
                                         [&](const auto &s) { return waiting(s.second); });
    if (any_waiting && !m_distribution_fresh_to && !m_distribution_pending && chainHeight() >= 0) {
        const uint64_t tip = (uint64_t)chainHeight();
        if (m_cached > 0 && m_rct_start + m_cached > tip) {
            LOGW("Chain: the output distribution cache is above the tip; dropping it");
            m_cached = 0;
            m_cache_changed = true;
        }
        m_rct_offsets.resize(m_cached);
        const uint64_t from = m_cached > 0 ? m_rct_start + m_cached : 0;
        m_distribution_from = from;
        m_distribution_to = std::min(tip, from + MAX_DISTRIBUTION_ENTRIES - 1);
        m_distribution_pending =
            job(Jobs::DISTRIBUTION, 0, m_daemon,
                m_daemons[m_daemon]->getOutputDistribution(0, from, m_distribution_to));
    }
    if (m_distribution_fresh_to) {
        for (auto &[id, sweep] : m_sweeps) {
            if (waiting(sweep)) {
                requestOuts(id, sweep);
            }
        }
    }
    for (auto &[id, sent] : m_sent) {
        if (sent.m_checks_pending > 0 || now < sent.m_check_at) {
            continue;
        }
        sent.m_check_at = now + m_tx_refresh_seconds;
        for (size_t d = 0; d < m_daemons.size(); ++d) {
            if (job(Jobs::TX, id, d, m_daemons[d]->getTransactions(id, {sent.m_txid}, true))) {
                sent.m_checks_pending++;
            }
        }
    }
    for (auto &[id, search] : m_searches) {
        if (search.m_search.m_result.m_state == ViewKeySearchStates::SEARCHING) {
            stepSearch(id, search);
        }
    }
    askBlockTimes(now);
    const size_t needed = m_scanner.agreementsNeeded();
    for (auto &[id, check] : m_spent_checks) {
        if (check.m_result.m_state != ViewKeySearchStates::SEARCHING) {
            continue;
        }
        for (size_t i = 0; i < m_daemons.size() && check.m_asked.size() < needed; ++i) {
            const size_t d = (m_daemon + i) % m_daemons.size();
            if (!check.m_asked.count(d) &&
                job(Jobs::SPENT, id, d, m_daemons[d]->isKeyImageSpent(id, check.m_key_images))) {
                check.m_asked.insert(d);
            }
        }
    }
    for (auto &[id, check] : m_proof_checks) {
        if (check.m_status.m_state != ProofCheckStates::CHECKING) {
            continue;
        }
        std::vector<std::vector<unsigned char>> txids, key_images;
        for (const auto &entry : check.m_proof.entries) {
            txids.emplace_back(entry.txid.begin(), entry.txid.end());
            key_images.emplace_back(entry.key_image.begin(), entry.key_image.end());
        }
        for (size_t i = 0; i < m_daemons.size(); ++i) {
            const size_t d = (m_daemon + i) % m_daemons.size();
            if (check.m_asked_txs.size() < needed && !check.m_asked_txs.count(d) &&
                job(Jobs::PROOF_TXS, id, d, m_daemons[d]->getTransactions(id, txids, true))) {
                check.m_asked_txs.insert(d);
            }
            if (check.m_asked_spent.size() < needed && !check.m_asked_spent.count(d) &&
                job(Jobs::PROOF_SPENT, id, d, m_daemons[d]->isKeyImageSpent(id, key_images))) {
                check.m_asked_spent.insert(d);
            }
        }
    }
    for (auto &[id, match] : m_tx_matches) {
        if (match.m_status.m_state != TxMatchStates::CHECKING) {
            continue;
        }
        const std::vector<std::vector<unsigned char>> txids{
            std::vector<unsigned char>(match.m_txid.begin(), match.m_txid.end())};
        for (size_t i = 0; i < m_daemons.size() && match.m_asked.size() < needed; ++i) {
            const size_t d = (m_daemon + i) % m_daemons.size();
            if (!match.m_asked.count(d) &&
                job(Jobs::MATCH_TX, id, d, m_daemons[d]->getTransactions(id, txids, true))) {
                match.m_asked.insert(d);
            }
        }
    }
}

bool Chain::handleJob(const DaemonResponse &response, int64_t now)
{
    const auto it = m_jobs.find({response.m_client_id, response.m_request_id});
    if (it == m_jobs.end()) {
        return false;
    }
    const auto [kind, id] = it->second;
    m_jobs.erase(it);
    if (kind == Jobs::DISTRIBUTION) {
        m_distribution_pending = false;
        try {
            onDistribution(response);
        } catch (const std::bad_alloc &) {
            LOGE("Chain: out of memory reading the output distribution");
            DaemonResponse failed;
            failed.m_client_id = response.m_client_id;
            failed.m_error = "out of memory";
            failed.m_out_of_memory = true;
            onDistribution(failed);
        }
        return true;
    }
    if (kind == Jobs::SEND || kind == Jobs::TX) {
        const auto sent = m_sent.find(id);
        if (sent != m_sent.end()) {
            kind == Jobs::SEND ? onSend(sent->second, response) : onTx(sent->second, response);
        }
        return true;
    }
    if (kind == Jobs::SEARCH) {
        const auto search = m_searches.find(id);
        if (search != m_searches.end() &&
            search->second.m_search.m_result.m_state == ViewKeySearchStates::SEARCHING) {
            onSearchBlock(id, search->second, response);
        }
        return true;
    }
    if (kind == Jobs::PROOF_TXS || kind == Jobs::PROOF_SPENT) {
        const auto check = m_proof_checks.find(id);
        if (check != m_proof_checks.end() &&
            check->second.m_status.m_state == ProofCheckStates::CHECKING) {
            kind == Jobs::PROOF_TXS ? onProofTxs(check->second, response)
                                    : onProofSpent(check->second, response);
        }
        return true;
    }
    if (kind == Jobs::MATCH_TX) {
        const auto match = m_tx_matches.find(id);
        if (match != m_tx_matches.end() &&
            match->second.m_status.m_state == TxMatchStates::CHECKING) {
            onMatchTx(match->second, response);
        }
        return true;
    }
    if (kind == Jobs::SPENT) {
        const auto check = m_spent_checks.find(id);
        if (check != m_spent_checks.end() &&
            check->second.m_result.m_state == ViewKeySearchStates::SEARCHING) {
            onSpentCheck(check->second, response);
        }
        return true;
    }
    if (kind == Jobs::BLOCK_TIME) {
        onBlockTime((uint64_t)id, response, now);
        return true;
    }
    const auto sweep = m_sweeps.find(id);
    if (sweep == m_sweeps.end() || sweep->second.m_result.m_state != ViewKeySweepStates::BUILDING) {
        return true;
    }
    if (!response.m_error.empty() || !response.m_result.is_object()) {
        failSweep(id, strprintf("daemon %d: %s", response.m_client_id, response.m_error.c_str()));
        m_daemon = (m_daemon + 1) % m_daemons.size();
        return true;
    }
    if (kind == Jobs::OUTS) {
        onOuts(id, sweep->second, response);
    } else {
        onKeyImages(id, sweep->second, response);
    }
    return true;
}

void Chain::onDistribution(const DaemonResponse &response)
{
    std::vector<uint64_t> offsets;
    uint64_t start = 0;
    const bool appends = !m_rct_offsets.empty();
    std::string error;
    if (!response.m_error.empty() || !response.m_result.is_object() ||
        0 != parseDistribution(offsets, response.m_result, &start,
                               m_distribution_to - m_distribution_from + 1) ||
        offsets.empty() || !std::is_sorted(offsets.begin(), offsets.end())) {
        error = "unusable output distribution: " + response.m_error;
    } else if (start < m_distribution_from || start > m_distribution_to ||
               offsets.size() != m_distribution_to - start + 1) {
        error = "output distribution outside the heights asked for";
    } else if (appends && (start != m_rct_start + m_rct_offsets.size() ||
                           offsets.front() < m_rct_offsets.back())) {
        LOGW("Chain: daemon %d's output distribution doesn't continue the cache; dropping it",
             response.m_client_id);
        m_rct_offsets.clear();
        m_cached = 0;
        m_cache_changed = true;
        return;
    }
    if (!error.empty()) {
        if (!response.m_out_of_memory) {
            m_daemon = (m_daemon + 1) % m_daemons.size();
        }
        for (auto &[id, sweep] : m_sweeps) {
            if (sweep.m_result.m_state == ViewKeySweepStates::BUILDING &&
                sweep.m_stage == Sweep::Stages::DISTRIBUTION) {
                failSweep(id, strprintf("daemon %d: %s", response.m_client_id, error.c_str()));
            }
        }
        return;
    }
    if (appends) {
        // Exactly, as the insert would double a list of millions
        m_rct_offsets.reserve(m_rct_offsets.size() + offsets.size());
        m_rct_offsets.insert(m_rct_offsets.end(), offsets.begin(), offsets.end());
    } else {
        m_rct_start = start;
        m_rct_offsets = std::move(offsets);
    }
    const uint64_t top = m_rct_start + m_rct_offsets.size() - 1;
    m_distribution_fresh_to = top;
    const size_t keep =
        top >= m_rct_start + m_cache_margin ? (size_t)(top - m_cache_margin - m_rct_start + 1) : 0;
    if (keep > m_cached) {
        m_cached = keep;
        m_cache_changed = true;
    }
}

void Chain::requestOuts(int64_t id, Sweep &sweep)
{
    uint64_t max_index = 0;
    for (const auto &input : sweep.m_inputs) {
        max_index = std::max(max_index, input.m_global_index);
    }
    GammaPicker picker;
    if (0 != checkDistribution(m_rct_offsets, max_index) || 0 != picker.init(m_rct_offsets)) {
        failSweep(id, "the output distribution doesn't cover the inputs");
        return;
    }
    sweep.m_requests.clear();
    sweep.m_orders.clear();
    std::vector<uint64_t> all;
    for (const auto &input : sweep.m_inputs) {
        std::vector<uint64_t> request, order;
        if (0 != pickRingCandidates(request, order, picker, input.m_global_index)) {
            LOGW("Chain: no ring candidates from the output distribution; dropping it");
            m_rct_offsets.clear();
            m_cached = 0;
            m_cache_changed = true;
            m_distribution_fresh_to.reset();
            m_daemon = (m_daemon + 1) % m_daemons.size();
            failSweep(id, "no ring candidates");
            return;
        }
        all.insert(all.end(), request.begin(), request.end());
        sweep.m_requests.push_back(std::move(request));
        sweep.m_orders.push_back(std::move(order));
    }
    sweep.m_outs_chunks.clear();
    sweep.m_outs_sizes.clear();
    sweep.m_outs_parts.clear();
    for (size_t at = 0; at < all.size(); at += OUTS_CHUNK) {
        const std::vector<uint64_t> chunk(all.begin() + at,
                                          all.begin() + std::min(all.size(), at + OUTS_CHUNK));
        const size_t request_id = m_daemons[m_daemon]->getOuts(id, chunk);
        if (!job(Jobs::OUTS, id, m_daemon, request_id)) {
            failSweep(id, "get_outs not queued");
            return;
        }
        sweep.m_outs_chunks[request_id] = sweep.m_outs_sizes.size();
        sweep.m_outs_sizes.push_back(chunk.size());
    }
    sweep.m_outs_parts.resize(sweep.m_outs_sizes.size());
    sweep.m_stage = Sweep::Stages::OUTS;
}

void Chain::onOuts(int64_t id, Sweep &sweep, const DaemonResponse &response)
{
    const auto chunk = sweep.m_outs_chunks.find(response.m_request_id);
    std::vector<OutsEntry> answered;
    if (chunk == sweep.m_outs_chunks.end() || 0 != parseOuts(answered, response.m_result) ||
        answered.size() != sweep.m_outs_sizes[chunk->second]) {
        failSweep(id, "get_outs answered other outputs");
        return;
    }
    sweep.m_outs_parts[chunk->second] = std::move(answered);
    sweep.m_outs_chunks.erase(chunk);
    if (!sweep.m_outs_chunks.empty()) {
        return;
    }
    std::vector<OutsEntry> outs;
    for (auto &part : sweep.m_outs_parts) {
        outs.insert(outs.end(), part.begin(), part.end());
    }
    secure_bytes view_key;
    std::vector<unsigned char> main_spend_pubkey;
    if (const auto lock = m_locks.find(sweep.m_source); lock != m_locks.end()) {
        view_key = lock->second.m_view_key;
        main_spend_pubkey = lock->second.m_spend_pubkey;
    } else if (const auto wallet = m_wallets.find(sweep.m_source);
               wallet != m_wallets.end() && !wallet->second.m_spend_pubkeys.empty()) {
        view_key = wallet->second.m_view_key;
        main_spend_pubkey = wallet->second.m_spend_pubkeys[0];
    } else {
        failSweep(id, "the spent watch is gone");
        return;
    }
    std::vector<SpendSource> sources;
    size_t at = 0;
    for (size_t i = 0; i < sweep.m_inputs.size(); ++i) {
        const ScannedOutput &input = sweep.m_inputs[i];
        const std::vector<OutsEntry> slice(outs.begin() + at,
                                           outs.begin() + at + sweep.m_requests[i].size());
        at += sweep.m_requests[i].size();
        SpendSource source;
        const RingMember real{input.m_global_index, input.m_key, input.m_commitment};
        if (0 != buildRing(source.ring, source.real_position, sweep.m_requests[i], slice,
                           sweep.m_orders[i], real)) {
            failSweep(id, "the daemon's ring members are unusable");
            return;
        }
        source.owned = input.m_output;
        source.spend_key = sweep.m_input_keys.empty() ? sweep.m_spend_key : sweep.m_input_keys[i];
        sources.push_back(std::move(source));
    }
    SpendAccount account;
    account.view_key = view_key;
    std::vector<unsigned char> view_pubkey;
    if (0 != m_ci.getPubkey(view_pubkey, view_key)) {
        failSweep(id, "invalid view key");
        return;
    }
    account.main_dest = {DestKinds::STANDARD};
    account.main_dest.insert(account.main_dest.end(), main_spend_pubkey.begin(),
                             main_spend_pubkey.end());
    account.main_dest.insert(account.main_dest.end(), view_pubkey.begin(), view_pubkey.end());
    if (sweep.m_amount == 0 && 0 != buildSweep(sweep.m_built, m_ci, account, sources, sweep.m_dest,
                                               sweep.m_base_fee, sweep.m_quantization_mask)) {
        failSweep(id, "the sweep didn't build");
        return;
    }
    std::vector<Payment> payments{{sweep.m_dest, sweep.m_amount}};
    for (const auto &[dest, amount] : sweep.m_outputs) {
        payments.push_back({dest, amount});
    }
    if (sweep.m_amount > 0 &&
        0 != buildTransfer(sweep.m_built, m_ci, account, sources, payments, sweep.m_base_fee,
                           sweep.m_quantization_mask, sweep.m_subtract_fee)) {
        failSweep(id, "the transfer didn't build");
        return;
    }
    sweep.m_result.m_fee = sweep.m_built.tx.fee;
    sweep.m_result.m_amount = sweep.m_built.amount;
    sweep.m_result.m_change = sweep.m_built.change;
    std::vector<std::vector<unsigned char>> key_images;
    for (const auto &key_image : sweep.m_built.key_images) {
        key_images.emplace_back(key_image.begin(), key_image.end());
    }
    if (!job(Jobs::KEY_IMAGES, id, m_daemon,
             m_daemons[m_daemon]->isKeyImageSpent(id, key_images))) {
        failSweep(id, "is_key_image_spent not queued");
        return;
    }
    sweep.m_stage = Sweep::Stages::KEY_IMAGES;
}

void Chain::onKeyImages(int64_t id, Sweep &sweep, const DaemonResponse &response)
{
    const auto statuses = response.m_result.find("spent_status");
    if (statuses == response.m_result.end() || !statuses->is_array() ||
        statuses->size() != sweep.m_built.key_images.size()) {
        failSweep(id, "is_key_image_spent answered other key images");
        return;
    }
    for (const auto &status : *statuses) {
        if (!status.is_number_unsigned()) {
            failSweep(id, "is_key_image_spent answered other key images");
            return;
        }
        if (status.get<uint64_t>() != 0) {
            failSweep(id, "an input is already spent");
            return;
        }
    }
    sweep.m_result.m_state = ViewKeySweepStates::BUILT;
    sweep.m_result.m_txid = sweep.m_built.txid;
    sweep.m_result.m_tx_data = sweep.m_built.data;
    sweep.m_spend_key.clear();
}

void Chain::onSend(Sent &sent, const DaemonResponse &response)
{
    if (response.m_error.empty()) {
        sent.m_status.m_accepted = true;
        sent.m_status.m_error.clear();
        return;
    }
    std::string error = response.m_error;
    if (response.m_result.is_object()) {
        const auto reason = response.m_result.find("reason");
        if (reason != response.m_result.end() && reason->is_string() &&
            !reason->get<std::string>().empty()) {
            error += ": " + reason->get<std::string>();
        }
    }
    LOGW("Chain: daemon %d refused tx %s: %s", response.m_client_id, hex_str(sent.m_txid).c_str(),
         error.c_str());
    if (!sent.m_status.m_accepted) {
        sent.m_status.m_error = error;
    }
}

void Chain::onTx(Sent &sent, const DaemonResponse &response)
{
    if (sent.m_checks_pending > 0) {
        sent.m_checks_pending--;
    }
    if (!response.m_error.empty() || !response.m_result.is_object()) {
        return;
    }
    sent.m_heights.erase(response.m_client_id);
    bool seen{false};
    const auto txs = response.m_result.find("txs");
    if (txs != response.m_result.end() && txs->is_array()) {
        const std::string txid_hex = hex_str(sent.m_txid);
        for (const auto &entry : *txs) {
            if (!entry.is_object() || !entry.contains("tx_hash") || entry["tx_hash"] != txid_hex) {
                continue;
            }
            seen = true;
            const auto in_pool = entry.find("in_pool");
            const auto height = entry.find("block_height");
            if (in_pool != entry.end() && in_pool->is_boolean() && in_pool->get<bool>()) {
                sent.m_status.m_accepted = true;
            } else if (height != entry.end() && height->is_number_unsigned() && m_current.m_count &&
                       height->get<uint64_t>() < *m_current.m_count) {
                sent.m_status.m_accepted = true;
                sent.m_heights[response.m_client_id] = height->get<uint64_t>();
            }
        }
    }
    sent.m_seen[response.m_client_id] = seen;
    // As lock B: k daemons put the tx in one block, and none in another
    sent.m_status.m_depth = 0;
    sent.m_status.m_height = 0;
    std::set<uint64_t> heights;
    for (const auto &[daemon, height] : sent.m_heights) {
        heights.insert(height);
    }
    if (heights.size() == 1 && sent.m_heights.size() >= m_scanner.agreementsNeeded()) {
        const uint64_t count = trustedCount();
        sent.m_status.m_depth = count > *heights.begin() ? count - *heights.begin() : 0;
        sent.m_status.m_height = *heights.begin();
    }
    size_t without{0};
    bool with{false};
    for (const auto &[daemon, had] : sent.m_seen) {
        if (had) {
            with = true;
        } else {
            ++without;
        }
    }
    sent.m_status.m_missing = !with && without >= m_scanner.agreementsNeeded();
    sent.m_status.m_unseen = without >= m_scanner.agreementsNeeded();
}

void Chain::failSearch(Search &search, const std::string &error)
{
    LOGW("Chain: height search failed: %s", error.c_str());
    search.m_search.m_result.m_state = ViewKeySearchStates::FAILED;
    search.m_search.m_result.m_error = error;
}

void Chain::stepSearch(int64_t id, Search &search)
{
    if (!search.m_started) {
        if (!m_current.m_count) {
            return;
        }
        search.m_search.m_max = *m_current.m_count - 1;
        search.m_started = true;
    }
    for (const uint64_t height : stepHeightSearch(search.m_search)) {
        if (!search.m_asked.count(height) &&
            job(Jobs::SEARCH, id, m_daemon, m_daemons[m_daemon]->getBlock(id, height))) {
            search.m_asked.insert(height);
        }
    }
    if (search.m_search.m_result.m_state == ViewKeySearchStates::FAILED) {
        LOGW("Chain: height search failed: %s", search.m_search.m_result.m_error.c_str());
    }
}

void Chain::onSearchBlock(int64_t id, Search &search, const DaemonResponse &response)
{
    std::vector<unsigned char> blob;
    Block block;
    if (!response.m_error.empty() || !response.m_result.is_object() ||
        !hexField(blob, response.m_result, "blob") || 0 != m_ci.parseBlock(block, blob) ||
        0 == search.m_asked.erase(block.miner_tx.inputs[0].height)) {
        m_daemon = (m_daemon + 1) % m_daemons.size();
        failSearch(search, strprintf("daemon %d: %s", response.m_client_id,
                                     response.m_error.empty() ? "served a block that doesn't verify"
                                                              : response.m_error));
        return;
    }
    search.m_search.m_timestamps[block.miner_tx.inputs[0].height] = block.timestamp;
    stepSearch(id, search);
}

void Chain::askBlockTimes(int64_t now)
{
    if (now < m_block_times_at) {
        return;
    }
    for (const uint64_t height : m_scanner.untimedHeights()) {
        if (m_block_times_asked.size() >= BLOCK_TIMES_IN_FLIGHT) {
            return;
        }
        if (!m_block_times_asked.count(height) && job(Jobs::BLOCK_TIME, (int64_t)height, m_daemon,
                                                      m_daemons[m_daemon]->getBlock(0, height))) {
            m_block_times_asked.insert(height);
        }
    }
}

void Chain::onBlockTime(uint64_t height, const DaemonResponse &response, int64_t now)
{
    m_block_times_asked.erase(height);
    std::vector<unsigned char> blob;
    Block block;
    if (!response.m_error.empty() || !response.m_result.is_object() ||
        !hexField(blob, response.m_result, "blob") || 0 != m_ci.parseBlock(block, blob) ||
        block.miner_tx.inputs[0].height != height) {
        LOGW("Chain: daemon %d gave no block %llu for its time: %s", response.m_client_id,
             (unsigned long long)height,
             response.m_error.empty() ? "served a block that doesn't verify"
                                      : response.m_error.c_str());
        m_daemon = (m_daemon + 1) % m_daemons.size();
        m_block_times_at = now + m_info_retry_seconds;
        return;
    }
    m_scanner.setBlockTime(height, block.timestamp);
}

void Chain::onSpentCheck(SpentCheck &check, const DaemonResponse &response)
{
    const auto statuses = response.m_result.is_object() ? response.m_result.find("spent_status")
                                                        : response.m_result.end();
    bool usable = response.m_error.empty() && statuses != response.m_result.end() &&
                  statuses->is_array() && statuses->size() == check.m_outputs.size();
    std::vector<uint64_t> answer;
    for (size_t i = 0; usable && i < check.m_outputs.size(); ++i) {
        const auto &status = (*statuses)[i];
        usable = status.is_number_unsigned();
        if (usable) {
            answer.push_back(status.get<uint64_t>());
        }
    }
    if (!usable) {
        m_daemon = (m_daemon + 1) % m_daemons.size();
        check.m_result.m_spent.clear();
        check.m_result.m_unspent.clear();
        check.m_result.m_state = ViewKeySearchStates::FAILED;
        check.m_result.m_error =
            strprintf("daemon %d: %s", response.m_client_id,
                      response.m_error.empty() ? "is_key_image_spent answered other key images"
                                               : response.m_error);
        LOGW("Chain: spent check failed: %s", check.m_result.m_error.c_str());
        return;
    }
    check.m_answers[response.m_client_id] = std::move(answer);
    if (check.m_answers.size() < m_scanner.agreementsNeeded()) {
        return;
    }
    // Spent only when every daemon asked has it in a block: 2 is a pool spend, which can vanish
    for (size_t i = 0; i < check.m_outputs.size(); ++i) {
        const bool spent = std::all_of(check.m_answers.begin(), check.m_answers.end(),
                                       [&](const auto &a) { return a.second[i] == 1; });
        (spent ? check.m_result.m_spent : check.m_result.m_unspent).push_back(check.m_outputs[i]);
    }
    check.m_result.m_state = ViewKeySearchStates::FOUND;
}

} // namespace xmr
} // namespace bsx
