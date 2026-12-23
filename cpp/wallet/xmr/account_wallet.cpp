/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "wallet/xmr/account_wallet.h"

#include "util/log.h"
#include "util/str.h"
#include "util/tinyformat.h"
#include "wallet/xmr/builder.h"
#include "wallet/xmr/chain.h"
#include "wallet/xmr/reserve_proof.h"

#include <algorithm>
#include <limits>
#include <map>

namespace bsx {
namespace xmr {

AccountWallet::AccountWallet(std::unique_ptr<WalletStore> store, const Interface &ci,
                             int64_t watch_id, int64_t search_id, const secure_bytes &view_key,
                             const secure_bytes &spend_key, int64_t restore_time,
                             std::function<int64_t()> next_id)
    : m_store(std::move(store)), m_ci(ci), m_watch_id(watch_id), m_search_id(search_id),
      m_view_key(view_key), m_spend_key(spend_key), m_restore_time(restore_time),
      m_next_id(std::move(next_id))
{
}

int AccountWallet::load()
{
    int64_t value{0};
    m_issued = 0 == m_store->getInt("issued", value) ? value : 0;
    m_start_height = 0 == m_store->getInt("start", value) ? value : -1;
    m_resume_height = 0 == m_store->getInt("resume", value) ? value : m_start_height;
    std::vector<WalletSend> sends;
    if (0 != m_store->loadOutputs(m_outputs) || 0 != m_store->loadSends(sends)) {
        return 1;
    }
    for (auto &send : sends) {
        m_sent[send.m_txid] = std::move(send);
    }
    // Outputs stored before block times were kept are scanned again from the start for them
    if (std::any_of(m_outputs.begin(), m_outputs.end(),
                    [](const XmrWalletOutput &o) { return o.m_block_time == 0; })) {
        LOGI("%s wallet: scanning again from its start for its outputs' block times",
             m_ci.coinTicker());
        m_resume_height = m_start_height;
    }
    m_loaded = true;
    return 0;
}

int AccountWallet::findStart(ViewKeyChain &chain, int64_t now)
{
    int64_t height{-1};
    if (m_restore_height >= 0) {
        height = m_restore_height;
    } else if (m_restore_time > 0) {
        if (!m_searching) {
            if (now < m_search_after) {
                return 0;
            }
            chain.startHeightSearch(m_search_id, (uint64_t)m_restore_time);
            m_searching = true;
        }
        const ViewKeyHeightSearch search = chain.heightSearch(m_search_id);
        if (search.m_state == ViewKeySearchStates::SEARCHING) {
            return 0;
        }
        chain.forget(m_search_id);
        m_searching = false;
        if (search.m_state != ViewKeySearchStates::FOUND) {
            LOGE("%s wallet: no height for the restore's birthday: %s", m_ci.coinTicker(),
                 search.m_error.c_str());
            m_search_after = now + SEARCH_RETRY_SECONDS;
            return 0;
        }
        height = (int64_t)search.m_height;
    } else {
        height = chain.chainHeight();
        if (height < 0) {
            return 0;
        }
    }
    if (0 != m_store->setInt("start", height) || 0 != m_store->setInt("resume", height)) {
        return 1;
    }
    m_start_height = m_resume_height = height;
    LOGI("%s wallet: scanning from %lld", m_ci.coinTicker(), (long long)height);
    return 0;
}

int AccountWallet::window(ViewKeyWallet &wallet)
{
    const size_t wanted = (size_t)m_issued + m_gap_limit + 1;
    while (m_keys.size() < wanted) {
        const uint32_t minor = (uint32_t)m_keys.size();
        secure_bytes key;
        if (minor == 0) {
            key = m_spend_key;
        } else if (0 != m_ci.subaddressSpendKey(key, m_view_key, m_spend_key, 0, minor)) {
            return 1;
        }
        std::vector<unsigned char> pubkey;
        if (0 != m_ci.getPubkey(pubkey, key)) {
            return 1;
        }
        m_keys.push_back(std::move(key));
        m_pubkeys.push_back(std::move(pubkey));
    }
    wallet.m_view_key = m_view_key;
    wallet.m_spend_pubkeys = m_pubkeys;
    wallet.m_spend_keys = m_keys;
    return 0;
}

std::string AccountWallet::savedBelow(int64_t height) const
{
    nlohmann::json saved = nlohmann::json::array();
    for (const auto &o : m_outputs) {
        if (o.m_height >= height) {
            continue;
        }
        saved.push_back({{"txid", hex_str(o.m_txid)},
                         {"height", o.m_height},
                         {"block_time", o.m_block_time},
                         {"unlock_time", o.m_unlock_time},
                         {"key", hex_str(o.m_output_key)},
                         {"global_index", o.m_global_index},
                         {"index", o.m_txout_n},
                         {"spend_pubkey_index", o.m_subaddress_index},
                         {"amount", o.m_amount},
                         {"mask", hex_str(o.m_mask)},
                         {"commitment", hex_str(o.m_commitment)},
                         {"derivation", hex_str(o.m_derivation)},
                         {"tx_pubkey", hex_str(o.m_tx_pubkey)}});
    }
    return nlohmann::json({{"outputs", saved}}).dump();
}

int AccountWallet::update(ViewKeyChain &chain, int64_t now)
{
    if (!m_loaded && 0 != load()) {
        return 1;
    }
    if (m_start_height < 0 && 0 != findStart(chain, now)) {
        return 1;
    }
    if (m_start_height < 0) {
        return 0;
    }
    ViewKeyWallet wallet;
    if (0 != window(wallet)) {
        LOGE("%s wallet: unable to derive its addresses", m_ci.coinTicker());
        return 1;
    }
    if (!m_watching) {
        m_watch_start = std::max(m_start_height, m_resume_height);
        wallet.m_start_height = (uint64_t)m_watch_start;
        chain.watchWallet(m_watch_id, wallet);
        if (0 !=
            chain.restoreOutputs(m_watch_id, savedBelow(m_watch_start), (uint64_t)m_start_height)) {
            LOGE("%s wallet: unable to restore its outputs", m_ci.coinTicker());
            return 1;
        }
        m_watching = true;
    } else {
        wallet.m_start_height = (uint64_t)m_watch_start;
        wallet.m_keys_from_height = m_keys_from;
        chain.watchWallet(m_watch_id, wallet);
        m_keys_from.reset();
    }
    if (0 != reconcile(chain)) {
        return 1;
    }
    if (!m_tracking) {
        trackPending(chain);
        m_tracking = true;
    }
    return stepSends(chain, now);
}

static bool hex32(std::vector<unsigned char> &out, const nlohmann::json &e, const char *name)
{
    const auto it = e.find(name);
    return it != e.end() && it->is_string() && 0 == decode_hex(out, it->get<std::string>()) &&
           out.size() == 32;
}

int AccountWallet::reconcile(ViewKeyChain &chain)
{
    const nlohmann::json saved =
        nlohmann::json::parse(chain.savedOutputs(m_watch_id, UINT64_MAX), nullptr, false);
    if (!saved.is_object() || !saved.contains("outputs") || !saved["outputs"].is_array()) {
        return 1;
    }
    using OutPoint = std::pair<std::vector<unsigned char>, int>;
    std::map<OutPoint, ViewKeyOutput> found;
    for (auto &o : chain.outputs(m_watch_id)) {
        found[{o.m_txid, (int)o.m_index}] = o;
    }
    std::map<std::vector<unsigned char>, ViewKeySeenSpend> spends;
    for (auto &s : chain.spends(m_watch_id)) {
        spends[s.m_key_image] = s;
    }
    const int64_t scanned = chain.scannedHeight();
    const int64_t depth = (int64_t)chain.spendableDepth();
    const int64_t trusted = (int64_t)chain.trustedCount();
    std::map<OutPoint, XmrWalletOutput> stored;
    for (const auto &o : m_outputs) {
        stored[{o.m_txid, o.m_txout_n}] = o;
    }

    bool changed = false;
    std::set<OutPoint> present, spendable;
    for (const auto &e : saved["outputs"]) {
        XmrWalletOutput o;
        o.m_coin_type = m_ci.coinType();
        if (!e.is_object() || !hex32(o.m_txid, e, "txid") || !hex32(o.m_output_key, e, "key") ||
            !hex32(o.m_commitment, e, "commitment") || !hex32(o.m_mask, e, "mask") ||
            !hex32(o.m_derivation, e, "derivation") || !hex32(o.m_tx_pubkey, e, "tx_pubkey")) {
            return 1;
        }
        o.m_txout_n = e.value("index", 0);
        o.m_height = e.value("height", (int64_t)0);
        o.m_amount = e.value("amount", (int64_t)0);
        o.m_subaddress_index = e.value("spend_pubkey_index", 0);
        o.m_global_index = e.value("global_index", (int64_t)0);
        o.m_unlock_time = e.value("unlock_time", (int64_t)0);
        o.m_block_time = e.value("block_time", (int64_t)0);
        const OutPoint outpoint{o.m_txid, o.m_txout_n};
        present.insert(outpoint);
        const auto f = found.find(outpoint);
        if (f != found.end()) {
            o.m_key_image = f->second.m_key_image;
        }
        if (unlockTimePassed((uint64_t)o.m_unlock_time, (uint64_t)trusted) &&
            o.m_height + depth <= trusted) {
            spendable.insert(outpoint);
        }
        const auto was = stored.find(outpoint);
        const auto spend = spends.find(o.m_key_image);
        if (spend != spends.end()) {
            o.m_spend_txid = spend->second.m_txid;
            o.m_spend_height = (int64_t)spend->second.m_height;
        } else if (was != stored.end() && !was->second.m_spend_txid.empty() &&
                   (was->second.m_spend_height < m_watch_start ||
                    was->second.m_spend_height > scanned)) {
            o.m_spend_txid = was->second.m_spend_txid;
            o.m_spend_height = was->second.m_spend_height;
        }
        if (was == stored.end() || was->second.m_height != o.m_height ||
            was->second.m_block_time != o.m_block_time ||
            was->second.m_key_image != o.m_key_image ||
            was->second.m_spend_txid != o.m_spend_txid ||
            was->second.m_spend_height != o.m_spend_height) {
            if (0 != m_store->saveOutput(o)) {
                return 1;
            }
            stored[outpoint] = o;
            changed = true;
        }
    }
    // Rows the scan has passed without finding were taken by a reorg; those above it wait
    for (auto it = stored.begin(); it != stored.end();) {
        if (present.count(it->first) || it->second.m_height > scanned) {
            ++it;
            continue;
        }
        if (0 != m_store->deleteOutput(it->first.first, it->first.second)) {
            return 1;
        }
        it = stored.erase(it);
        changed = true;
    }
    m_outputs.clear();
    for (auto &[outpoint, o] : stored) {
        m_outputs.push_back(std::move(o));
    }
    std::sort(
        m_outputs.begin(), m_outputs.end(),
        [](const XmrWalletOutput &a, const XmrWalletOutput &b) { return a.m_height < b.m_height; });
    // A subaddress paid past those given out was given out before a restore: the window moves
    // on past it, as wallet2's does at the output
    int64_t paid_index = m_issued;
    for (const auto &o : m_outputs) {
        if (o.m_subaddress_index > m_issued) {
            paid_index = std::max<int64_t>(paid_index, o.m_subaddress_index);
            const uint64_t height = (uint64_t)std::max<int64_t>(o.m_height, 0);
            m_keys_from = m_keys_from ? std::min(*m_keys_from, height) : height;
        }
    }
    if (paid_index > m_issued) {
        if (0 != m_store->setInt("issued", paid_index)) {
            return 1;
        }
        m_issued = paid_index;
    }
    if (spendable != m_spendable) {
        m_spendable = std::move(spendable);
        changed = true;
    }
    const int64_t tip = chain.chainHeight();
    const bool synced = scanned >= 0 && tip >= 0 && scanned >= tip;
    if (synced != m_synced) {
        m_synced = synced;
        changed = true;
    }
    if (scanned >= 0) {
        int64_t resume = std::max(m_start_height, scanned - RESCAN_DEPTH);
        if (m_keys_from) {
            resume = std::min(resume, (int64_t)*m_keys_from);
        }
        if (resume > m_resume_height) {
            if (0 != m_store->setInt("resume", resume)) {
                return 1;
            }
            m_resume_height = resume;
        }
    }
    m_balance_changed = m_balance_changed || changed;
    return 0;
}

void AccountWallet::balance(WalletBalance &balance) const
{
    balance = WalletBalance();
    std::set<std::vector<unsigned char>> spending;
    for (const auto &o : m_outputs) {
        if (!o.m_spend_txid.empty()) {
            spending.insert(o.m_spend_txid);
        }
    }
    std::map<std::vector<unsigned char>, int64_t> pending;
    for (const auto &o : m_outputs) {
        if (o.m_spend_height == PENDING_HEIGHT && !o.m_spend_txid.empty()) {
            pending[o.m_spend_txid] += o.m_amount;
        }
        if (!o.m_spend_txid.empty() || m_frozen.count({o.m_txid, o.m_txout_n})) {
            continue;
        }
        if (m_spendable.count({o.m_txid, o.m_txout_n})) {
            balance.m_confirmed += o.m_amount;
        } else if (spending.count(o.m_txid)) {
            balance.m_unconfirmed_change += o.m_amount;
        } else {
            balance.m_unconfirmed_incoming += o.m_amount;
        }
    }
    for (const auto &[txid, spent] : pending) {
        const auto sent = m_sent.find(txid);
        if (sent != m_sent.end() && spent > sent->second.m_amount + sent->second.m_fee) {
            balance.m_unconfirmed_change += spent - sent->second.m_amount - sent->second.m_fee;
        }
    }
}

bool AccountWallet::isOwnSend(const std::vector<unsigned char> &txid) const
{
    return m_sent.count(txid) > 0 ||
           std::any_of(m_outputs.begin(), m_outputs.end(),
                       [&](const XmrWalletOutput &o) { return o.m_spend_txid == txid; });
}

int AccountWallet::addressOf(std::string &address, uint32_t minor) const
{
    std::vector<unsigned char> B, dest;
    if (0 != m_ci.getPubkey(B, m_spend_key) ||
        0 != m_ci.subaddressDest(dest, m_view_key, B, 0, minor)) {
        return 1;
    }
    return m_ci.getAddressForScript(address, dest);
}

bool AccountWallet::ownsAddress(const std::string &address) const
{
    std::vector<unsigned char> dest;
    if (m_pubkeys.empty() || 0 != m_ci.getScriptForAddress(dest, address) || dest.size() < 33) {
        return false;
    }
    const std::vector<unsigned char> spend_pubkey(dest.begin() + 1, dest.begin() + 33);
    const auto it = std::find(m_pubkeys.begin(), m_pubkeys.end(), spend_pubkey);
    std::vector<unsigned char> ours;
    return it != m_pubkeys.end() &&
           0 == m_ci.subaddressDest(ours, m_view_key, m_pubkeys[0], 0,
                                    (uint32_t)(it - m_pubkeys.begin())) &&
           ours == dest;
}

int AccountWallet::receiveAddress(std::string &address, bool new_address)
{
    if (!m_loaded && 0 != load()) {
        return 1;
    }
    int64_t minor{0};
    for (int64_t i = 1; !new_address && i <= m_issued; ++i) {
        if (std::none_of(m_outputs.begin(), m_outputs.end(),
                         [&](const XmrWalletOutput &o) { return o.m_subaddress_index == i; })) {
            minor = i;
            break;
        }
    }
    if (minor == 0) {
        minor = m_issued + 1;
        if (0 != m_store->setInt("issued", minor)) {
            return 1;
        }
        m_issued = minor;
    }
    return addressOf(address, (uint32_t)minor);
}

bool AccountWallet::sendingTo(const std::string &address) const
{
    return std::any_of(m_sends.begin(), m_sends.end(), [&](const auto &entry) {
        const Send &send = entry.second;
        return send.m_address == address &&
               std::any_of(send.m_parts.begin(), send.m_parts.end(),
                           [](const Part &part) { return part.m_stage != Part::Stages::FAILED; });
    });
}

void AccountWallet::unspentOutputs(nlohmann::json &outputs) const
{
    outputs = nlohmann::json::array();
    for (const auto &o : m_outputs) {
        if (!o.m_spend_txid.empty()) {
            continue;
        }
        outputs.push_back({{"txid", hex_str(o.m_txid)},
                           {"index", o.m_txout_n},
                           {"amount", o.m_amount},
                           {"subaddress", o.m_subaddress_index},
                           {"key_image", hex_str(o.m_key_image)},
                           {"global_index", o.m_global_index},
                           {"height", o.m_height},
                           {"spendable", m_spendable.count({o.m_txid, o.m_txout_n}) > 0},
                           {"frozen", m_frozen.count({o.m_txid, o.m_txout_n}) > 0}});
    }
}

void AccountWallet::history(nlohmann::json &transactions) const
{
    struct Entry {
        int64_t m_amount{0};
        int64_t m_height{0};
        int64_t m_time{0};
    };
    std::map<std::vector<unsigned char>, Entry> by_txid;
    for (const auto &o : m_outputs) {
        Entry &received = by_txid[o.m_txid];
        received.m_amount += o.m_amount;
        received.m_height = o.m_height;
        received.m_time = std::max(received.m_time, o.m_block_time);
        if (!o.m_spend_txid.empty()) {
            Entry &spent = by_txid[o.m_spend_txid];
            spent.m_amount -= o.m_amount;
            spent.m_height = std::max<int64_t>(0, o.m_spend_height);
        }
    }
    for (auto &[txid, entry] : by_txid) {
        const auto sent = m_sent.find(txid);
        if (entry.m_height == 0 && sent != m_sent.end()) {
            entry.m_amount = -(sent->second.m_amount + sent->second.m_fee);
        }
    }
    std::vector<std::pair<std::vector<unsigned char>, Entry>> entries(by_txid.begin(),
                                                                      by_txid.end());
    std::stable_sort(entries.begin(), entries.end(), [](const auto &a, const auto &b) {
        if ((a.second.m_height <= 0) != (b.second.m_height <= 0)) {
            return a.second.m_height <= 0;
        }
        return a.second.m_height > b.second.m_height;
    });
    transactions = nlohmann::json::array();
    for (const auto &[txid, entry] : entries) {
        nlohmann::json j = {{"txid", hex_str(txid)},
                            {"amount", m_ci.formatAmount(entry.m_amount)},
                            {"height", entry.m_height}};
        const auto sent = m_sent.find(txid);
        // A spend's own block time is known only through its change
        int64_t time = entry.m_time;
        if (sent != m_sent.end()) {
            j["address"] = sent->second.m_address;
            j["fee"] = m_ci.formatAmount(sent->second.m_fee);
            j["sent_at"] = sent->second.m_sent_at;
            time = time > 0 ? time : sent->second.m_sent_at;
        }
        j["time"] = time;
        transactions.push_back(std::move(j));
    }
}

int AccountWallet::send(nlohmann::json &jr, ViewKeyChain &chain, const std::string &address,
                        int64_t amount, bool subtract_fee, bool spend_all, uint32_t priority,
                        bool dry_run, int64_t *key_out, bool keep)
{
    const auto fail = [&](const std::string &error) {
        jr = {{"error", error}};
        return 1;
    };
    if (!m_watching) {
        return fail(strprintf("The %s wallet isn't scanning yet", m_ci.coinTicker()));
    }
    std::vector<unsigned char> dest;
    if (0 != m_ci.getScriptForAddress(dest, address)) {
        return fail("Invalid address");
    }
    if (!spend_all && amount <= 0) {
        return fail("The amount must be above zero");
    }
    if (priority > 4) {
        return fail("The priority must be 1 to 4, or 0 for the wallet's choice");
    }
    const auto estimateFee = [&](int64_t &fee, size_t n_inputs) {
        uint64_t estimate{0};
        if (0 != chain.estimateFee(estimate, n_inputs, 2, priority)) {
            return false;
        }
        fee = (int64_t)estimate;
        return true;
    };
    std::vector<const XmrWalletOutput *> spendable;
    int64_t available{0};
    if (0 != unheldOutputs(spendable, available, chain, priority)) {
        return fail(strprintf("No %s fee estimate yet", m_ci.coinTicker()));
    }

    // As wallet2's create_transactions_2 and _from: a tx takes inputs until it pays what's left
    // or reaches the weight target, then the next tx goes on
    struct Planned {
        std::vector<const XmrWalletOutput *> m_inputs;
        int64_t m_sum{0}, m_fee{0}, m_pays{0}, m_change{0};
        uint64_t m_amount{0};
        bool m_subtract_fee{false};
    };
    std::vector<Planned> planned;
    Planned current;
    int64_t remaining = amount;
    bool covered = false;
    for (size_t i = 0; i < spendable.size() && !covered; ++i) {
        current.m_inputs.push_back(spendable[i]);
        current.m_sum += spendable[i]->m_amount;
        const size_t k = current.m_inputs.size();
        if (!estimateFee(current.m_fee, k)) {
            return fail(strprintf("No %s fee estimate yet", m_ci.coinTicker()));
        }
        const bool full = estimateTxWeight(k, 2, 0) >= m_tx_weight_target;
        const bool last_input = i + 1 == spendable.size();
        if (spend_all) {
            if (!full && !last_input) {
                continue;
            }
            current.m_pays = current.m_sum - current.m_fee;
            covered = last_input;
        } else if (subtract_fee && current.m_sum >= remaining) {
            current.m_amount = (uint64_t)remaining;
            current.m_subtract_fee = true;
            current.m_pays = remaining - current.m_fee;
            current.m_change = current.m_sum - remaining;
            covered = true;
        } else if (!subtract_fee && current.m_sum >= remaining + current.m_fee) {
            current.m_amount = (uint64_t)remaining;
            current.m_pays = remaining;
            current.m_change = current.m_sum - remaining - current.m_fee;
            covered = true;
        } else if (full) {
            current.m_pays = current.m_sum - current.m_fee;
            remaining -= subtract_fee ? current.m_sum : current.m_pays;
        } else {
            continue;
        }
        if (current.m_pays <= 0) {
            return fail("The fee is more than the amount");
        }
        planned.push_back(std::move(current));
        current = Planned();
    }
    if (!covered) {
        return fail(strprintf("Insufficient funds: %s %s spendable", m_ci.formatAmount(available),
                              m_ci.coinTicker()));
    }
    int64_t fee{0}, pays{0}, change{0};
    uint64_t weight{0};
    for (const auto &p : planned) {
        fee += p.m_fee;
        pays += p.m_pays;
        change += p.m_change;
        weight += estimateTxWeight(p.m_inputs.size(), 2, 0);
    }
    if (dry_run) {
        jr = {{"fee", m_ci.formatAmount(fee)},
              {"change", m_ci.formatAmount(change)},
              {"amount", m_ci.formatAmount(pays)},
              {"parts", planned.size()},
              {"weight", weight}};
        return 0;
    }

    Send send;
    send.m_address = address;
    send.m_keep = keep;
    if (!spend_all && !subtract_fee && planned.size() > 1) {
        send.m_total = (uint64_t)amount;
    }
    for (size_t i = 0; i < planned.size(); ++i) {
        Part part;
        part.m_id = m_next_id();
        part.m_spend.m_source = m_watch_id;
        for (const auto *o : planned[i].m_inputs) {
            part.m_inputs.emplace_back(o->m_txid, o->m_txout_n);
            part.m_spend.m_inputs.emplace_back(o->m_txid, (uint32_t)o->m_txout_n);
        }
        part.m_spend.m_dest = dest;
        part.m_spend.m_amount = planned[i].m_amount;
        part.m_spend.m_priority = priority;
        part.m_spend.m_subtract_fee = planned[i].m_subtract_fee;
        if (send.m_total > 0 && i + 1 == planned.size()) {
            part.m_stage = Part::Stages::WAITING;
        } else if (0 != chain.startSpend(part.m_id, part.m_spend)) {
            chain.forget(part.m_id);
            for (const auto &started : send.m_parts) {
                chain.forget(started.m_id);
            }
            return fail("Unable to start the send");
        }
        send.m_parts.push_back(std::move(part));
    }
    LOGI("%s wallet: building a send of %s to %s in %d txs", m_ci.coinTicker(),
         m_ci.formatAmount(pays).c_str(), address.c_str(), (int)planned.size());
    const int64_t key = send.m_parts[0].m_id;
    m_sends[key] = std::move(send);
    if (key_out) {
        *key_out = key;
    }
    jr = {{"pending", true}, {"parts", planned.size()}};
    return 0;
}

std::set<AccountWallet::OutPoint> AccountWallet::heldBySends() const
{
    std::set<OutPoint> held;
    for (const auto &[key, s] : m_sends) {
        for (const auto &part : s.m_parts) {
            if (part.m_stage < Part::Stages::SENT ||
                (s.m_keep && part.m_stage == Part::Stages::FAILED)) {
                held.insert(part.m_inputs.begin(), part.m_inputs.end());
            }
        }
    }
    return held;
}

std::set<AccountWallet::OutPoint> AccountWallet::heldOutpoints() const
{
    std::set<OutPoint> held = heldBySends();
    held.insert(m_frozen.begin(), m_frozen.end());
    return held;
}

int64_t AccountWallet::frozenAmount() const
{
    int64_t amount{0};
    for (const auto &o : m_outputs) {
        if (o.m_spend_txid.empty() && m_frozen.count({o.m_txid, o.m_txout_n})) {
            amount += o.m_amount;
        }
    }
    return amount;
}

std::vector<AccountWallet::OutPoint> AccountWallet::frozenSpentBy(int64_t height) const
{
    std::vector<OutPoint> spent;
    if (m_frozen.empty()) {
        return spent;
    }
    for (const auto &o : m_outputs) {
        const OutPoint outpoint{o.m_txid, o.m_txout_n};
        if (!o.m_spend_txid.empty() && o.m_spend_height != PENDING_HEIGHT &&
            o.m_spend_height <= height && m_frozen.count(outpoint)) {
            spent.push_back(outpoint);
        }
    }
    return spent;
}

bool AccountWallet::isFree(const OutPoint &outpoint) const
{
    return heldBySends().count(outpoint) == 0 &&
           std::any_of(m_outputs.begin(), m_outputs.end(), [&](const XmrWalletOutput &o) {
               return o.m_spend_txid.empty() && o.m_txid == outpoint.first &&
                      o.m_txout_n == outpoint.second;
           });
}

int AccountWallet::reserveProof(nlohmann::json &jr, int64_t amount, const std::string &message,
                                const std::vector<OutPoint> &exclude, ProofOutputs pick) const
{
    const auto fail = [&](const std::string &error) {
        jr = {{"error", error}};
        return 1;
    };
    if (amount <= 0) {
        return fail("The proved amount must be above zero");
    }
    const std::set<OutPoint> held = heldOutpoints();
    const std::set<OutPoint> excluded(exclude.begin(), exclude.end());
    std::vector<const XmrWalletOutput *> candidates;
    for (const auto &o : m_outputs) {
        const OutPoint outpoint{o.m_txid, o.m_txout_n};
        if (o.m_spend_txid.empty() && m_spendable.count(outpoint) && !held.count(outpoint) &&
            !excluded.count(outpoint)) {
            candidates.push_back(&o);
        }
    }
    std::stable_sort(candidates.begin(), candidates.end(),
                     [](const XmrWalletOutput *a, const XmrWalletOutput *b) {
                         return a->m_amount > b->m_amount;
                     });
    const auto wallet2Pick = [](std::vector<const XmrWalletOutput *> sorted, int64_t need) {
        while (sorted.size() >= 2 && sorted[1]->m_amount >= need) {
            sorted.erase(sorted.begin());
        }
        std::vector<const XmrWalletOutput *> taken;
        int64_t total{0};
        for (const auto *o : sorted) {
            if (total >= need) {
                break;
            }
            taken.push_back(o);
            total += o->m_amount;
        }
        return taken;
    };
    std::vector<const XmrWalletOutput *> main, others;
    int64_t main_total{0};
    for (const auto *o : candidates) {
        if (o->m_subaddress_index == 0) {
            main.push_back(o);
            main_total += o->m_amount;
        } else {
            others.push_back(o);
        }
    }
    std::vector<const XmrWalletOutput *> chosen;
    if (pick == ProofOutputs::ALL) {
        chosen = wallet2Pick(candidates, amount);
    } else if (pick == ProofOutputs::MAIN || main_total >= amount) {
        chosen = wallet2Pick(main, amount);
    } else {
        chosen = main;
        const auto rest = wallet2Pick(others, amount - main_total);
        chosen.insert(chosen.end(), rest.begin(), rest.end());
    }
    std::vector<ScannedOutput> outputs;
    std::vector<secure_bytes> spend_keys;
    int64_t total{0};
    nlohmann::json named = nlohmann::json::array();
    for (const auto *o : chosen) {
        if (o->m_subaddress_index < 0 || (size_t)o->m_subaddress_index >= m_keys.size() ||
            o->m_txid.size() != 32 || o->m_output_key.size() != 32 ||
            o->m_derivation.size() != 32 || o->m_tx_pubkey.size() != 32) {
            return fail("An output can't be proved: " + hex_str(o->m_txid));
        }
        ScannedOutput scanned;
        std::copy(o->m_txid.begin(), o->m_txid.end(), scanned.m_txid.begin());
        std::copy(o->m_output_key.begin(), o->m_output_key.end(), scanned.m_key.begin());
        std::copy(o->m_derivation.begin(), o->m_derivation.end(),
                  scanned.m_output.derivation.begin());
        std::copy(o->m_tx_pubkey.begin(), o->m_tx_pubkey.end(), scanned.m_output.tx_pubkey.begin());
        scanned.m_output.index = (size_t)o->m_txout_n;
        scanned.m_output.spend_pubkey_index = (size_t)o->m_subaddress_index;
        outputs.push_back(scanned);
        spend_keys.push_back(m_keys[(size_t)o->m_subaddress_index]);
        total += o->m_amount;
        named.push_back({hex_str(o->m_txid), o->m_txout_n});
    }
    if (total < amount) {
        return fail(strprintf("Insufficient funds to prove: %s %s provable",
                              m_ci.formatAmount(total), m_ci.coinTicker()));
    }
    std::string proof;
    if (0 != xmr::reserveProof(proof, m_spend_key, m_view_key, outputs, spend_keys, message)) {
        return fail("The reserve proof failed");
    }
    jr = {{"proof", proof}, {"total", total}, {"outputs", named}};
    return 0;
}

int AccountWallet::unheldOutputs(std::vector<const XmrWalletOutput *> &spendable,
                                 int64_t &available, ViewKeyChain &chain, uint32_t priority) const
{
    uint64_t fractional{0};
    if (0 != chain.fractionalThreshold(fractional, priority)) {
        return 1;
    }
    const std::set<OutPoint> held = heldOutpoints();
    spendable.clear();
    available = 0;
    for (const auto &o : m_outputs) {
        const OutPoint outpoint{o.m_txid, o.m_txout_n};
        if (o.m_spend_txid.empty() && m_spendable.count(outpoint) && !held.count(outpoint)) {
            available += o.m_amount;
            // As wallet2, leaving out what costs more to spend than it's worth
            if ((uint64_t)o.m_amount >= fractional) {
                spendable.push_back(&o);
            }
        }
    }
    std::stable_sort(spendable.begin(), spendable.end(),
                     [](const XmrWalletOutput *a, const XmrWalletOutput *b) {
                         return a->m_amount > b->m_amount;
                     });
    return 0;
}

int AccountWallet::planOneTx(std::vector<const XmrWalletOutput *> &inputs, int64_t &fee,
                             std::string &error, ViewKeyChain &chain, int64_t total,
                             size_t n_outputs, uint32_t priority,
                             const std::vector<OutPoint> &required,
                             const std::vector<OutPoint> &preferred) const
{
    const auto refuse = [&](const std::string &reason) {
        error = reason;
        return 1;
    };
    std::vector<const XmrWalletOutput *> spendable;
    int64_t available{0};
    if (0 != unheldOutputs(spendable, available, chain, priority)) {
        return refuse(strprintf("No %s fee estimate yet", m_ci.coinTicker()));
    }
    if (!preferred.empty()) {
        const std::set<OutPoint> wanted(preferred.begin(), preferred.end());
        const std::set<OutPoint> held = heldBySends();
        std::vector<const XmrWalletOutput *> first;
        for (const auto &o : m_outputs) {
            const OutPoint outpoint{o.m_txid, o.m_txout_n};
            if (wanted.count(outpoint) && o.m_spend_txid.empty() && m_spendable.count(outpoint) &&
                !held.count(outpoint)) {
                first.push_back(&o);
                available += m_frozen.count(outpoint) ? o.m_amount : 0;
            }
        }
        std::stable_sort(first.begin(), first.end(),
                         [](const XmrWalletOutput *a, const XmrWalletOutput *b) {
                             return a->m_amount > b->m_amount;
                         });
        for (const auto *o : spendable) {
            if (!wanted.count({o->m_txid, o->m_txout_n})) {
                first.push_back(o);
            }
        }
        spendable = std::move(first);
    }
    // With change. As send's plan: inputs go in until they cover it or the tx reaches the weight
    // target, past which send would start another tx
    inputs.clear();
    int64_t sum{0};
    bool covered{false};
    const auto take = [&](const XmrWalletOutput *o) {
        inputs.push_back(o);
        sum += o->m_amount;
        uint64_t estimate{0};
        if (0 != chain.estimateFee(estimate, inputs.size(), n_outputs, priority)) {
            return false;
        }
        fee = (int64_t)estimate;
        covered = sum >= total + fee;
        return true;
    };
    for (const auto &outpoint : required) {
        const auto o = std::find_if(m_outputs.begin(), m_outputs.end(), [&](const auto &output) {
            return output.m_txid == outpoint.first && output.m_txout_n == outpoint.second;
        });
        if (o == m_outputs.end() || !o->m_spend_txid.empty()) {
            return refuse("An input of the tx it replaces is spent or unknown: " +
                          hex_str(outpoint.first) + ":" + std::to_string(outpoint.second));
        }
        if (!take(&*o)) {
            return refuse(strprintf("No %s fee estimate yet", m_ci.coinTicker()));
        }
    }
    for (const auto *o : spendable) {
        if (covered) {
            break;
        }
        if (estimateTxWeight(inputs.size(), n_outputs, 0) >= m_tx_weight_target) {
            return refuse("The payments need more than one tx");
        }
        if (std::find(required.begin(), required.end(), OutPoint{o->m_txid, o->m_txout_n}) !=
            required.end()) {
            continue;
        }
        if (!take(o)) {
            return refuse(strprintf("No %s fee estimate yet", m_ci.coinTicker()));
        }
    }
    if (!covered && !inputs.empty() &&
        estimateTxWeight(inputs.size(), n_outputs, 0) >= m_tx_weight_target) {
        return refuse("The payments need more than one tx");
    }
    if (!covered) {
        return refuse(strprintf("Insufficient funds: %s %s spendable", m_ci.formatAmount(available),
                                m_ci.coinTicker()));
    }
    return 0;
}

int AccountWallet::oneTxEstimate(nlohmann::json &jr, ViewKeyChain &chain, int64_t amount,
                                 size_t n_payments, uint32_t priority) const
{
    const auto fail = [&](const std::string &error) {
        jr = {{"error", error}};
        return 1;
    };
    if (!m_watching) {
        return fail(strprintf("The %s wallet isn't scanning yet", m_ci.coinTicker()));
    }
    if (n_payments == 0 || amount < 0) {
        return fail("An estimate needs a payment and an amount");
    }
    std::vector<const XmrWalletOutput *> spendable;
    int64_t available{0};
    if (0 != unheldOutputs(spendable, available, chain, priority)) {
        return fail(strprintf("No %s fee estimate yet", m_ci.coinTicker()));
    }
    // The largest inputs, as many as planOneTx would take before the weight target stops it
    const size_t n_outputs = n_payments + 1;
    int64_t sum{0}, max_amount{0};
    for (size_t k = 0; k < spendable.size(); ++k) {
        if (k > 0 && estimateTxWeight(k, n_outputs, 0) >= m_tx_weight_target) {
            break;
        }
        sum += spendable[k]->m_amount;
        uint64_t estimate{0};
        if (0 != chain.estimateFee(estimate, k + 1, n_outputs, priority)) {
            return fail(strprintf("No %s fee estimate yet", m_ci.coinTicker()));
        }
        max_amount = std::max(max_amount, sum - (int64_t)estimate);
    }
    jr = {{"max_amount", max_amount}};
    if (amount > 0) {
        std::vector<const XmrWalletOutput *> inputs;
        int64_t fee{0};
        std::string error;
        if (0 == planOneTx(inputs, fee, error, chain, amount, n_outputs, priority, {})) {
            jr["fee"] = fee;
        } else {
            jr["error"] = error;
        }
    }
    return 0;
}

int AccountWallet::sendOneTx(nlohmann::json &jr, int64_t &key, ViewKeyChain &chain,
                             const std::vector<std::pair<std::string, int64_t>> &payments,
                             uint32_t priority, const std::vector<OutPoint> &required,
                             const std::vector<OutPoint> &preferred)
{
    const auto fail = [&](const std::string &error) {
        jr = {{"error", error}};
        return 1;
    };
    if (!m_watching) {
        return fail(strprintf("The %s wallet isn't scanning yet", m_ci.coinTicker()));
    }
    if (payments.empty()) {
        return fail("No payments");
    }
    if (priority > 4) {
        return fail("The priority must be 1 to 4, or 0 for the wallet's choice");
    }
    std::vector<std::pair<std::vector<unsigned char>, uint64_t>> dests;
    int64_t total{0};
    for (const auto &[address, amount] : payments) {
        std::vector<unsigned char> dest;
        if (0 != m_ci.getScriptForAddress(dest, address)) {
            return fail("Invalid address " + address);
        }
        if (amount <= 0 || amount > std::numeric_limits<int64_t>::max() / 2 - total) {
            return fail("Each amount must be above zero");
        }
        total += amount;
        dests.emplace_back(std::move(dest), (uint64_t)amount);
    }
    std::vector<const XmrWalletOutput *> inputs;
    int64_t fee{0};
    std::string error;
    if (0 != planOneTx(inputs, fee, error, chain, total, dests.size() + 1, priority, required,
                       preferred)) {
        return fail(error);
    }
    int64_t sum{0};
    for (const auto *o : inputs) {
        sum += o->m_amount;
    }
    Send send;
    send.m_address = payments[0].first;
    send.m_numbered = false;
    send.m_hold = true;
    send.m_keep = true;
    Part part;
    part.m_id = m_next_id();
    part.m_spend.m_source = m_watch_id;
    for (const auto *o : inputs) {
        part.m_inputs.emplace_back(o->m_txid, o->m_txout_n);
        part.m_spend.m_inputs.emplace_back(o->m_txid, (uint32_t)o->m_txout_n);
    }
    part.m_spend.m_dest = dests[0].first;
    part.m_spend.m_amount = dests[0].second;
    part.m_spend.m_outputs.assign(dests.begin() + 1, dests.end());
    part.m_spend.m_priority = priority;
    if (0 != chain.startSpend(part.m_id, part.m_spend)) {
        chain.forget(part.m_id);
        return fail("Unable to start the send");
    }
    key = part.m_id;
    LOGI("%s wallet: building one tx paying %s to %d destinations", m_ci.coinTicker(),
         m_ci.formatAmount(total).c_str(), (int)dests.size());
    send.m_parts.push_back(std::move(part));
    m_sends[key] = std::move(send);
    jr = {{"fee", m_ci.formatAmount(fee)},
          {"change", m_ci.formatAmount(sum - total - fee)},
          {"amount", m_ci.formatAmount(total)}};
    return 0;
}

int AccountWallet::resumeSend(int64_t &key, const std::string &address,
                              const std::vector<unsigned char> &txid,
                              const std::vector<unsigned char> &tx_data,
                              const std::vector<OutPoint> &inputs, int64_t amount, int64_t fee)
{
    if (txid.size() != 32 || tx_data.empty() || inputs.empty()) {
        return 1;
    }
    for (auto &[k, send] : m_sends) {
        for (auto &part : send.m_parts) {
            if (part.m_txid != txid) {
                continue;
            }
            send.m_keep = true;
            send.m_hold = false;
            if (part.m_stage == Part::Stages::FAILED) {
                part.m_stage = Part::Stages::BUILT;
                part.m_tx_data = tx_data;
                part.m_unseen_at = -1;
                part.m_error.clear();
            }
            key = k;
            return 0;
        }
    }
    Send send;
    send.m_address = address;
    send.m_numbered = false;
    send.m_keep = true;
    Part part;
    part.m_stage = Part::Stages::BUILT;
    part.m_id = m_next_id();
    part.m_txid = txid;
    part.m_tx_data = tx_data;
    part.m_inputs = inputs;
    part.m_amount = (uint64_t)amount;
    part.m_fee = (uint64_t)fee;
    key = part.m_id;
    send.m_parts.push_back(std::move(part));
    m_sends[key] = std::move(send);
    LOGI("%s wallet: sending %s again", m_ci.coinTicker(), hex_str(txid).c_str());
    return 0;
}

static const char *const SEND_STAGES[] = {"waiting", "building", "built", "sending",
                                          "sent",    "mined",    "failed"};

int AccountWallet::sendState(nlohmann::json &out, int64_t key) const
{
    const auto it = m_sends.find(key);
    if (it == m_sends.end() || it->second.m_parts.size() != 1) {
        return 1;
    }
    const Part &part = it->second.m_parts[0];
    nlohmann::json inputs = nlohmann::json::array();
    for (const auto &[txid, n] : part.m_inputs) {
        inputs.push_back({hex_str(txid), n});
    }
    out = {{"state", SEND_STAGES[(int)part.m_stage]},
           {"txid", hex_str(part.m_txid)},
           {"tx", hex_str(part.m_tx_data)},
           {"inputs", inputs},
           {"amount", part.m_amount},
           {"fee", part.m_fee},
           {"error", part.m_error}};
    return 0;
}

int AccountWallet::sendParts(nlohmann::json &out, int64_t key) const
{
    const auto it = m_sends.find(key);
    if (it == m_sends.end()) {
        return 1;
    }
    nlohmann::json parts = nlohmann::json::array();
    for (const auto &part : it->second.m_parts) {
        parts.push_back({{"state", SEND_STAGES[(int)part.m_stage]},
                         {"txid", hex_str(part.m_txid)},
                         {"amount", part.m_amount},
                         {"fee", part.m_fee},
                         {"error", part.m_error}});
    }
    out = {{"parts", parts}};
    return 0;
}

int AccountWallet::releaseSend(int64_t key)
{
    const auto it = m_sends.find(key);
    if (it == m_sends.end()) {
        return 1;
    }
    it->second.m_hold = false;
    return 0;
}

void AccountWallet::dropSend(ViewKeyChain &chain, int64_t key)
{
    const auto it = m_sends.find(key);
    if (it == m_sends.end()) {
        return;
    }
    if (it->second.m_hold) {
        for (const auto &part : it->second.m_parts) {
            chain.forget(part.m_id);
        }
        m_sends.erase(it);
        return;
    }
    it->second.m_keep = false;
}

void AccountWallet::trackPending(ViewKeyChain &chain)
{
    std::map<std::vector<unsigned char>, std::vector<OutPoint>> pending;
    for (const auto &o : m_outputs) {
        if (o.m_spend_height == PENDING_HEIGHT && !o.m_spend_txid.empty()) {
            pending[o.m_spend_txid].emplace_back(o.m_txid, o.m_txout_n);
        }
    }
    // A resumed send already follows its tx
    for (const auto &[k, send] : m_sends) {
        for (const auto &part : send.m_parts) {
            pending.erase(part.m_txid);
        }
    }
    for (auto &[txid, inputs] : pending) {
        Part part;
        part.m_stage = Part::Stages::SENT;
        part.m_id = m_next_id();
        part.m_txid = txid;
        part.m_inputs = std::move(inputs);
        Send send;
        send.m_numbered = false;
        const auto sent = m_sent.find(txid);
        if (sent != m_sent.end()) {
            send.m_address = sent->second.m_address;
            part.m_amount = (uint64_t)sent->second.m_amount;
            part.m_fee = (uint64_t)sent->second.m_fee;
        }
        chain.trackTx(part.m_id, txid);
        send.m_parts.push_back(std::move(part));
        const int64_t key = send.m_parts[0].m_id;
        m_sends[key] = std::move(send);
    }
}

void AccountWallet::partEvent(const Send &send, size_t index, nlohmann::json event)
{
    if (send.m_numbered) {
        event["part"] = index + 1;
        event["parts"] = send.m_parts.size();
    }
    if (!send.m_parts[index].m_txid.empty()) {
        event["txid"] = hex_str(send.m_parts[index].m_txid);
    }
    m_send_events.push_back(std::move(event));
}

void AccountWallet::failPart(ViewKeyChain &chain, Send &send, size_t index,
                             const std::string &error)
{
    LOGW("%s wallet: %s", m_ci.coinTicker(), error.c_str());
    for (size_t i = 0; i < send.m_parts.size(); ++i) {
        Part &part = send.m_parts[i];
        if (i != index && part.m_stage >= Part::Stages::SENDING) {
            continue;
        }
        part.m_stage = Part::Stages::FAILED;
        part.m_error = i == index ? error : strprintf("Cancelled: part %d failed", (int)index + 1);
        chain.forget(part.m_id);
        partEvent(send, i, {{"error", part.m_error}});
    }
}

int AccountWallet::stepSends(ViewKeyChain &chain, int64_t now)
{
    // A daemon that keeps a send no other has outweighed, once a confirmation depth on agrees
    const auto lost = [&](Part &part, const ViewKeyTxStatus &status) {
        const int64_t height = chain.chainHeight();
        if (!status.m_unseen || status.m_depth > 0 || height < 0) {
            part.m_unseen_at = -1;
            return false;
        }
        if (part.m_unseen_at < 0) {
            part.m_unseen_at = height;
        }
        return height >= part.m_unseen_at + (int64_t)chain.spendableDepth();
    };
    for (auto it = m_sends.begin(); it != m_sends.end();) {
        Send &send = it->second;
        auto &parts = send.m_parts;
        for (size_t i = 0; i < parts.size(); ++i) {
            Part &part = parts[i];
            if (part.m_stage == Part::Stages::WAITING &&
                std::all_of(parts.begin(), parts.end(), [&](const Part &p) {
                    return &p == &part || p.m_stage == Part::Stages::BUILT;
                })) {
                uint64_t paid{0};
                for (const auto &p : parts) {
                    paid += &p == &part ? 0 : p.m_amount;
                }
                part.m_spend.m_amount = send.m_total > paid ? send.m_total - paid : 0;
                if (part.m_spend.m_amount == 0 || 0 != chain.startSpend(part.m_id, part.m_spend)) {
                    failPart(chain, send, i, "Unable to start the send's last part");
                    break;
                }
                part.m_stage = Part::Stages::BUILDING;
            }
            if (part.m_stage == Part::Stages::BUILDING) {
                const ViewKeySweep built = chain.sweep(part.m_id);
                if (built.m_state == ViewKeySweepStates::FAILED) {
                    failPart(chain, send, i, "The send didn't build: " + built.m_error);
                    break;
                }
                if (built.m_state == ViewKeySweepStates::BUILT) {
                    part.m_txid = built.m_txid;
                    part.m_tx_data = built.m_tx_data;
                    part.m_amount = built.m_amount;
                    part.m_fee = built.m_fee;
                    part.m_stage = Part::Stages::BUILT;
                }
            }
        }
        const bool all_built = std::all_of(parts.begin(), parts.end(), [](const Part &p) {
            return p.m_stage >= Part::Stages::BUILT && p.m_stage != Part::Stages::FAILED;
        });
        for (size_t i = 0; i < parts.size(); ++i) {
            Part &part = parts[i];
            if (part.m_stage == Part::Stages::BUILT && all_built && !send.m_hold &&
                (i == 0 || parts[i - 1].m_stage == Part::Stages::SENT ||
                 parts[i - 1].m_stage == Part::Stages::MINED)) {
                chain.sendTx(part.m_id, part.m_txid, part.m_tx_data);
                part.m_stage = Part::Stages::SENDING;
            }
            if (part.m_stage != Part::Stages::SENDING && part.m_stage != Part::Stages::SENT) {
                continue;
            }
            const ViewKeyTxStatus status = chain.txStatus(part.m_id);
            if (part.m_stage == Part::Stages::SENDING && status.m_accepted) {
                if (0 != markSent(send, part, now)) {
                    return 1;
                }
                part.m_stage = Part::Stages::SENT;
                partEvent(send, i,
                          {{"amount", m_ci.formatAmount((int64_t)part.m_amount)},
                           {"fee", m_ci.formatAmount((int64_t)part.m_fee)}});
            } else if (part.m_stage == Part::Stages::SENDING && status.m_missing) {
                failPart(chain, send, i,
                         strprintf("No daemon took the send %s%s", hex_str(part.m_txid),
                                   status.m_error.empty() ? "" : ": " + status.m_error));
            } else if (part.m_stage == Part::Stages::SENT && status.m_depth > 0) {
                part.m_stage = Part::Stages::MINED;
                chain.forget(part.m_id);
            } else if (part.m_stage == Part::Stages::SENT &&
                       (status.m_missing || lost(part, status))) {
                if (0 != unmarkSent(part.m_txid)) {
                    return 1;
                }
                const std::string error =
                    strprintf("The send %s left the daemons' pools unmined", hex_str(part.m_txid));
                LOGW("%s wallet: %s", m_ci.coinTicker(), error.c_str());
                part.m_stage = Part::Stages::FAILED;
                part.m_error = error;
                chain.forget(part.m_id);
                partEvent(send, i, {{"error", error}});
            }
        }
        if (!send.m_keep && std::all_of(parts.begin(), parts.end(), [](const Part &p) {
                return p.m_stage == Part::Stages::MINED || p.m_stage == Part::Stages::FAILED;
            })) {
            it = m_sends.erase(it);
        } else {
            ++it;
        }
    }
    return 0;
}

int AccountWallet::markSent(const Send &send, const Part &part, int64_t now)
{
    for (auto &o : m_outputs) {
        if (!o.m_spend_txid.empty() ||
            std::find(part.m_inputs.begin(), part.m_inputs.end(),
                      OutPoint{o.m_txid, o.m_txout_n}) == part.m_inputs.end()) {
            continue;
        }
        o.m_spend_txid = part.m_txid;
        o.m_spend_height = PENDING_HEIGHT;
        if (0 != m_store->saveOutput(o)) {
            return 1;
        }
    }
    const WalletSend record{m_ci.coinType(),        part.m_txid,         send.m_address,
                            (int64_t)part.m_amount, (int64_t)part.m_fee, now};
    if (0 != m_store->saveSend(record)) {
        return 1;
    }
    m_sent[part.m_txid] = record;
    m_balance_changed = true;
    LOGI("%s wallet: sent %s to %s in %s", m_ci.coinTicker(),
         m_ci.formatAmount((int64_t)part.m_amount).c_str(), send.m_address.c_str(),
         hex_str(part.m_txid).c_str());
    return 0;
}

int AccountWallet::unmarkSent(const std::vector<unsigned char> &txid)
{
    for (auto &o : m_outputs) {
        if (o.m_spend_txid != txid || o.m_spend_height != PENDING_HEIGHT) {
            continue;
        }
        o.m_spend_txid.clear();
        o.m_spend_height = 0;
        if (0 != m_store->saveOutput(o)) {
            return 1;
        }
    }
    m_balance_changed = true;
    return 0;
}

} // namespace xmr
} // namespace bsx
