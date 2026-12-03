/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "engine/xmr_engine.h"

#include "BSXContext.h"
#include "BSXModule.h"
#include "coins/chainparams.h"
#include "coins/xmr/xmr.h"
#include "contrib/sqlite3mc_amalgamation.h"
#include "schema.h"
#include "util/log.h"
#include "util/random.h"
#include "util/str.h"
#include "util/tinyformat.h"
#include "wallet/xmr/chain.h"
#include "wallet/xmr/daemon.h"

#include <algorithm>
#include <chrono>
#include <ctime>

namespace bsx {

namespace {

const char *SCHEMA[] = {
    "CREATE TABLE IF NOT EXISTS kv (name TEXT PRIMARY KEY, value INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS watches (watch_key BLOB PRIMARY KEY, view_key BLOB NOT NULL,"
    " spend_pubkey BLOB NOT NULL, start_height INTEGER NOT NULL,"
    " resume_height INTEGER NOT NULL, outputs TEXT NOT NULL DEFAULT '',"
    " last_used INTEGER NOT NULL DEFAULT 0)",
};

int exec(sqlite3 *db, const char *sql, std::string &error)
{
    char *msg = nullptr;
    if (SQLITE_OK != sqlite3_exec(db, sql, nullptr, nullptr, &msg)) {
        error = msg ? msg : sqlite3_errmsg(db);
        sqlite3_free(msg);
        return 1;
    }
    return 0;
}

struct Statement {
    sqlite3_stmt *m_stmt{nullptr};
    Statement(sqlite3 *db, const char *sql) { sqlite3_prepare_v2(db, sql, -1, &m_stmt, nullptr); }
    ~Statement() { sqlite3_finalize(m_stmt); }
    explicit operator bool() const { return m_stmt != nullptr; }
    void blob(int i, const unsigned char *data, size_t size)
    {
        sqlite3_bind_blob(m_stmt, i, data, (int)size, SQLITE_TRANSIENT);
    }
    std::vector<unsigned char> columnBlob(int i) const
    {
        const auto *data = (const unsigned char *)sqlite3_column_blob(m_stmt, i);
        return std::vector<unsigned char>(data, data + sqlite3_column_bytes(m_stmt, i));
    }
};

int64_t now() { return (int64_t)std::time(nullptr); }

int chainType(int &out, const std::string &network)
{
    if (network == "mainnet") {
        out = ChainParams::MAINNET;
    } else if (network == "testnet") {
        out = ChainParams::TESTNET;
    } else if (network == "regtest") {
        out = ChainParams::REGTEST;
    } else {
        return 1;
    }
    return 0;
}

int dbKey(secure_bytes &key, const unsigned char *salt, const SecureString &password)
{
    return password.empty() ? 0 : BSXModule::deriveDbKey(key, salt, password);
}

} // namespace

int XmrEngine::open(std::unique_ptr<XmrEngine> &out, const nlohmann::json &config,
                    const SecureString &password, std::string &error)
{
    std::unique_ptr<XmrEngine> engine(new XmrEngine());
    int chain_type{0};
    if (!config.is_object() || 0 != chainType(chain_type, config.value("network", ""))) {
        error = "network must be mainnet, testnet or regtest";
        return 1;
    }
    const std::string log_file = config.value("log_file", "");
    const int64_t max_log_bytes = config.value("max_logfile_bytes", (int64_t)10 * 1024 * 1024);
    const int max_log_files = std::clamp(config.value("max_logfiles", 5), 1, 100);
    if (!log_file.empty() && 0 != SetLogFile(log_file, max_log_bytes, max_log_files)) {
        error = "Cannot open the log file " + log_file;
        return 1;
    }
    engine->m_idle_seconds = config.value("watch_idle_seconds", (int64_t)0);
    if (0 != engine->openDb(config.value("db_path", ""), password, error)) {
        return 1;
    }

    engine->m_context = std::make_unique<BSXContext>();
    engine->m_ci = std::make_unique<xmr::Interface>(engine->m_context.get(), chain_type);
    ProxyOptions proxy;
    if (config.contains("proxy") && config["proxy"].is_object()) {
        proxy.host = config["proxy"].value("host", "");
        proxy.port = (uint16_t)config["proxy"].value("port", 0);
    }
    std::vector<std::shared_ptr<xmr::DaemonClient>> daemons;
    for (const auto &url : config.value("daemons", nlohmann::json::array())) {
        if (!url.is_string() || url.get<std::string>().rfind("http://", 0) != 0) {
            error = "Only http:// daemons are supported: " + url.dump();
            return 1;
        }
        auto daemon = std::make_shared<xmr::DaemonClient>();
        if (0 != daemon->initialise(url.get<std::string>(), (int)daemons.size())) {
            error = "Unable to parse the daemon url " + url.get<std::string>();
            return 1;
        }
        daemon->setProxy(proxy);
        daemon->setNotify([e = engine.get()]() { e->wake(); });
        daemons.push_back(daemon);
    }
    if (daemons.empty()) {
        error = "No daemons";
        return 1;
    }
    engine->m_chain = std::make_unique<xmr::Chain>(*engine->m_ci, daemons);
    if (0 != engine->restoreWatches(error)) {
        return 1;
    }
    if (0 != engine->m_chain->start()) {
        error = "The daemons didn't start";
        return 1;
    }
    engine->m_thread = std::thread(&XmrEngine::run, engine.get());
    out = std::move(engine);
    return 0;
}

XmrEngine::~XmrEngine()
{
    {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_stop = true;
    }
    wake();
    if (m_thread.joinable()) {
        m_thread.join();
    }
    if (m_chain) {
        m_chain->stop();
        m_chain.reset();
    }
    if (m_db) {
        sqlite3_close(m_db);
    }
}

int XmrEngine::openDb(const std::string &db_path, const SecureString &password, std::string &error)
{
    if (db_path.empty()) {
        error = "No db_path";
        return 1;
    }
    m_db_path = db_path;
    unsigned char header[db::DB_HEADER_LEN]{};
    bool have_header{false}, encrypted{false};
    db::read_db_header(db_path, header, have_header, encrypted);
    if (encrypted && password.empty()) {
        error = "The engine db is encrypted and no password was given";
        return 1;
    }
    unsigned char salt[db::DB_HEADER_LEN];
    if (encrypted) {
        memcpy(salt, header, sizeof(salt));
    } else if (0 != get_strong_random_bytes(salt, sizeof(salt))) {
        error = "No random salt";
        return 1;
    }
    secure_bytes key;
    if (0 != dbKey(key, salt, password)) {
        error = "Deriving the db key failed";
        return 1;
    }
    // A key can't open a plain db, so an existing plain one opens without it and is rekeyed
    const bool plain_existing = have_header && !encrypted;
    if (0 != db::open_db(&m_db, db_path, plain_existing ? secure_bytes() : key)) {
        error = "Cannot open the engine db " + db_path;
        return 1;
    }
    if (0 != exec(m_db, "SELECT count(*) FROM sqlite_master", error)) {
        error = "The engine db did not open with this password";
        return 1;
    }
    if (plain_existing && !key.empty() && 0 != db::rekey_db(m_db, key)) {
        error = "Encrypting the engine db failed";
        return 1;
    }
    for (const char *sql : SCHEMA) {
        if (0 != exec(m_db, sql, error)) {
            return 1;
        }
    }
    Statement version(m_db, "SELECT value FROM kv WHERE name = 'db_version'");
    if (!version) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    if (SQLITE_ROW == sqlite3_step(version.m_stmt)) {
        const int64_t found = sqlite3_column_int64(version.m_stmt, 0);
        if (found > DB_VERSION) {
            error = strprintf("The engine db is version %lld, newer than %d", (long long)found,
                              DB_VERSION);
            return 1;
        }
    } else if (0 !=
               exec(m_db,
                    strprintf("INSERT INTO kv (name, value) VALUES ('db_version', %d)", DB_VERSION)
                        .c_str(),
                    error)) {
        return 1;
    }
    return 0;
}

int XmrEngine::restoreWatches(std::string &error)
{
    Statement rows(m_db, "SELECT watch_key, view_key, spend_pubkey, start_height, resume_height,"
                         " outputs, last_used FROM watches");
    if (!rows) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    while (SQLITE_ROW == sqlite3_step(rows.m_stmt)) {
        const std::vector<unsigned char> key = rows.columnBlob(0);
        const std::vector<unsigned char> view_key = rows.columnBlob(1);
        ViewKeyLock lock;
        lock.m_view_key.assign(view_key.begin(), view_key.end());
        lock.m_spend_pubkey = rows.columnBlob(2);
        const uint64_t start = (uint64_t)sqlite3_column_int64(rows.m_stmt, 3);
        lock.m_start_height = (uint64_t)sqlite3_column_int64(rows.m_stmt, 4);
        const auto *saved = (const char *)sqlite3_column_text(rows.m_stmt, 5);
        const int64_t id = m_next_id++;
        m_chain->watchLock(id, lock);
        if (saved && *saved && 0 != m_chain->restoreOutputs(id, saved, start)) {
            LOGW("XmrEngine: watch %s's saved outputs don't read, rescanning it",
                 hex_str(key).c_str());
            lock.m_start_height = start;
            m_chain->watchLock(id, lock);
        }
        m_ids[key] = id;
        lock.m_start_height = start;
        m_locks[id] = lock;
        const int64_t last_used = sqlite3_column_int64(rows.m_stmt, 6);
        m_last_used[id] = last_used > 0 ? last_used : now();
    }
    return 0;
}

int XmrEngine::addLockWatch(const std::vector<unsigned char> &key, const secure_bytes &view_key,
                            const std::vector<unsigned char> &spend_pubkey, uint64_t start_height,
                            std::string &error)
{
    if (key.empty() || view_key.size() != 32 || spend_pubkey.size() != 32) {
        error = "A watch needs a key, a 32 byte view key and a 32 byte spend pubkey";
        return 1;
    }
    std::lock_guard<std::mutex> lk(m_mtx);
    if (m_ids.count(key)) {
        return 0;
    }
    Statement insert(m_db, "INSERT INTO watches (watch_key, view_key, spend_pubkey, start_height,"
                           " resume_height, last_used) VALUES (?, ?, ?, ?, ?, ?)");
    if (!insert) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    insert.blob(1, key.data(), key.size());
    insert.blob(2, view_key.data(), view_key.size());
    insert.blob(3, spend_pubkey.data(), spend_pubkey.size());
    sqlite3_bind_int64(insert.m_stmt, 4, (int64_t)start_height);
    sqlite3_bind_int64(insert.m_stmt, 5, (int64_t)start_height);
    const int64_t t = now();
    sqlite3_bind_int64(insert.m_stmt, 6, t);
    if (SQLITE_DONE != sqlite3_step(insert.m_stmt)) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    ViewKeyLock lock;
    lock.m_view_key = view_key;
    lock.m_spend_pubkey = spend_pubkey;
    lock.m_start_height = start_height;
    const int64_t id = m_next_id++;
    m_chain->watchLock(id, lock);
    m_ids[key] = id;
    m_locks[id] = lock;
    m_last_used[id] = t;
    wake();
    return 0;
}

int XmrEngine::removeWatch(const std::vector<unsigned char> &key, std::string &error)
{
    std::lock_guard<std::mutex> lk(m_mtx);
    return dropWatch(key, error);
}

int XmrEngine::dropWatch(const std::vector<unsigned char> &key, std::string &error)
{
    const auto it = m_ids.find(key);
    if (it == m_ids.end()) {
        return 0;
    }
    Statement remove(m_db, "DELETE FROM watches WHERE watch_key = ?");
    if (!remove) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    remove.blob(1, key.data(), key.size());
    if (SQLITE_DONE != sqlite3_step(remove.m_stmt)) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    m_chain->forget(it->second);
    m_locks.erase(it->second);
    m_last_used.erase(it->second);
    m_ids.erase(it);
    return 0;
}

void XmrEngine::pruneIdle(int64_t t)
{
    std::vector<std::vector<unsigned char>> idle;
    for (const auto &[key, id] : m_ids) {
        if (m_last_used[id] < t - m_idle_seconds) {
            idle.push_back(key);
        }
    }
    for (const auto &key : idle) {
        std::string error;
        if (0 != dropWatch(key, error)) {
            LOGE("XmrEngine: dropping idle watch %s failed: %s", hex_str(key).c_str(),
                 error.c_str());
        }
    }
}

int XmrEngine::watchOutputs(nlohmann::json &out, const std::vector<unsigned char> &key,
                            std::string &error)
{
    std::lock_guard<std::mutex> lk(m_mtx);
    const int64_t *id = usedWatch(key, error);
    if (!id) {
        return 1;
    }
    nlohmann::json outputs = nlohmann::json::array();
    for (const auto &o : m_chain->outputs(*id)) {
        outputs.push_back({{"txid", hex_str(o.m_txid)},
                           {"index", o.m_index},
                           {"height", o.m_height},
                           {"amount", o.m_amount},
                           {"unlock_time", o.m_unlock_time}});
    }
    nlohmann::json spends = nlohmann::json::array();
    for (const auto &spend : m_chain->spends(*id)) {
        spends.push_back({{"txid", hex_str(spend.m_txid)},
                          {"height", spend.m_height},
                          {"key_image", hex_str(spend.m_key_image)}});
    }
    out = {{"scanned_height", m_chain->scannedHeight(*id)},
           {"outputs", outputs},
           {"spend_key_set", !m_locks[*id].m_spend_key.empty()},
           {"spends", spends}};
    return 0;
}

const int64_t *XmrEngine::usedWatch(const std::vector<unsigned char> &key, std::string &error)
{
    const auto it = m_ids.find(key);
    if (it == m_ids.end()) {
        error = "Unknown watch";
        return nullptr;
    }
    m_last_used[it->second] = now();
    return &it->second;
}

int XmrEngine::setLockSpendKey(const std::vector<unsigned char> &key, const secure_bytes &spend_key,
                               std::string &error)
{
    std::lock_guard<std::mutex> lk(m_mtx);
    const int64_t *id = usedWatch(key, error);
    if (!id) {
        return 1;
    }
    ViewKeyLock &lock = m_locks[*id];
    if (lock.m_spend_key == spend_key) {
        return 0;
    }
    std::vector<unsigned char> spend_pubkey;
    if (spend_key.size() != 32 || 0 != m_ci->getPubkey(spend_pubkey, spend_key) ||
        spend_pubkey != lock.m_spend_pubkey) {
        error = "The spend key isn't the watch's";
        return 1;
    }
    lock.m_spend_key = spend_key;
    m_chain->watchLock(*id, lock);
    wake();
    return 0;
}

int XmrEngine::startLockSweep(const std::vector<unsigned char> &key, const std::string &address,
                              uint32_t priority, std::string &error)
{
    std::lock_guard<std::mutex> lk(m_mtx);
    const int64_t *id = usedWatch(key, error);
    if (!id) {
        return 1;
    }
    const ViewKeyLock &lock = m_locks[*id];
    if (lock.m_spend_key.empty()) {
        error = "The watch has no spend key";
        return 1;
    }
    const int64_t chain_height = m_chain->chainHeight();
    if (chain_height < 0 || m_chain->scannedHeight(*id) < chain_height) {
        error = "The watch hasn't scanned to the tip";
        return 1;
    }
    std::vector<unsigned char> dest;
    if (0 != m_ci->getScriptForAddress(dest, address)) {
        error = "The address doesn't decode";
        return 1;
    }
    const int rv = m_chain->startLockSweep(*id, lock.m_spend_key, dest, priority);
    if (rv == 2) {
        error = "The lock has no spendable output yet";
        return 1;
    }
    if (rv != 0) {
        error = "The sweep can't start: no fee rate from the daemons";
        return 1;
    }
    wake();
    return 0;
}

int XmrEngine::lockSweep(nlohmann::json &out, const std::vector<unsigned char> &key,
                         std::string &error)
{
    static const char *const STATES[] = {"none", "building", "built", "failed"};
    std::lock_guard<std::mutex> lk(m_mtx);
    const int64_t *id = usedWatch(key, error);
    if (!id) {
        return 1;
    }
    const ViewKeySweep sweep = m_chain->sweep(*id);
    if (sweep.m_state < 0 || sweep.m_state > ViewKeySweepStates::FAILED) {
        error = "Unknown sweep state";
        return 1;
    }
    out = {{"state", STATES[sweep.m_state]}, {"txid", hex_str(sweep.m_txid)},
           {"tx", hex_str(sweep.m_tx_data)}, {"fee", sweep.m_fee},
           {"amount", sweep.m_amount},       {"error", sweep.m_error}};
    return 0;
}

int XmrEngine::dropSweep(const std::vector<unsigned char> &key, std::string &error)
{
    std::lock_guard<std::mutex> lk(m_mtx);
    const int64_t *id = usedWatch(key, error);
    if (!id) {
        return 1;
    }
    m_chain->dropSweep(*id);
    return 0;
}

void XmrEngine::refreshTip()
{
    std::lock_guard<std::mutex> lk(m_mtx);
    m_chain->refreshTip();
    wake();
}

void XmrEngine::status(nlohmann::json &out)
{
    std::lock_guard<std::mutex> lk(m_mtx);
    nlohmann::json info;
    m_chain->getInfo(info);
    out = {{"chain_height", m_chain->chainHeight()},
           {"scanned_height", m_chain->scannedHeight()},
           {"watches", m_ids.size()},
           {"info", info}};
}

int XmrEngine::rekey(const SecureString &password, std::string &error)
{
    std::lock_guard<std::mutex> lk(m_mtx);
    unsigned char salt[db::DB_HEADER_LEN];
    secure_bytes key;
    if (0 != get_strong_random_bytes(salt, sizeof(salt)) || 0 != dbKey(key, salt, password)) {
        error = "Deriving the db key failed";
        return 1;
    }
    if (0 != db::rekey_db(m_db, key)) {
        error = "Rekeying the engine db failed";
        return 1;
    }
    return 0;
}

void XmrEngine::wake()
{
    {
        std::lock_guard<std::mutex> lk(m_wake_mtx);
        m_woken = true;
    }
    m_wake_cv.notify_all();
}

void XmrEngine::save()
{
    std::string error;
    if (0 != exec(m_db, "BEGIN", error)) {
        LOGE("XmrEngine: saving failed: %s", error.c_str());
        return;
    }
    Statement update(m_db, "UPDATE watches SET resume_height = ?, outputs = ?, last_used = ?"
                           " WHERE watch_key = ?");
    for (const auto &[key, id] : m_ids) {
        const uint64_t start = m_locks[id].m_start_height;
        const uint64_t resume = std::max<int64_t>(
            (int64_t)start, m_chain->scannedHeight(id) - BSXModule::VIEW_KEY_SCAN_RESUME_MARGIN);
        const std::string outputs = m_chain->savedOutputs(id, resume);
        sqlite3_reset(update.m_stmt);
        sqlite3_bind_int64(update.m_stmt, 1, (int64_t)resume);
        sqlite3_bind_text(update.m_stmt, 2, outputs.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(update.m_stmt, 3, m_last_used[id]);
        update.blob(4, key.data(), key.size());
        if (SQLITE_DONE != sqlite3_step(update.m_stmt)) {
            LOGE("XmrEngine: saving watch %s failed: %s", hex_str(key).c_str(),
                 sqlite3_errmsg(m_db));
        }
    }
    if (0 != exec(m_db, "COMMIT", error)) {
        LOGE("XmrEngine: saving failed: %s", error.c_str());
    }
}

void XmrEngine::run()
{
    while (true) {
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            if (m_stop) {
                save();
                return;
            }
            const int64_t t = now();
            m_chain->update(t);
            if (m_idle_seconds > 0) {
                pruneIdle(t);
            }
            if (t >= m_save_at) {
                save();
                m_save_at = t + SAVE_SECONDS;
            }
        }
        std::unique_lock<std::mutex> wl(m_wake_mtx);
        m_wake_cv.wait_for(wl, std::chrono::seconds(1), [this] { return m_woken; });
        m_woken = false;
    }
}

} // namespace bsx
