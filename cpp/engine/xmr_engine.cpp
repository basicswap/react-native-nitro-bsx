/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "engine/xmr_engine.h"

#include "BSXContext.h"
#include "BSXModule.h"
#include "coins/chainparams.h"
#include "coins/xmr/xmr.h"
#include "contrib/sqlite3mc_amalgamation.h"
#include "crypto/util.h"
#include "schema.h"
#include "support/cleanse.h"
#include "util/log.h"
#include "util/random.h"
#include "util/str.h"
#include "util/tinyformat.h"
#include "wallet/xmr/account_wallet.h"
#include "wallet/xmr/chain.h"
#include "wallet/xmr/daemon.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <limits>
#include <set>

namespace bsx {

namespace {

const char *SCHEMA[] = {
    "CREATE TABLE IF NOT EXISTS kv (name TEXT PRIMARY KEY, value INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS watches (watch_key BLOB PRIMARY KEY, view_key BLOB NOT NULL,"
    " spend_pubkey BLOB NOT NULL, start_height INTEGER NOT NULL,"
    " resume_height INTEGER NOT NULL, outputs TEXT NOT NULL DEFAULT '',"
    " last_used INTEGER NOT NULL DEFAULT 0, funding_txid BLOB)",
    "CREATE TABLE IF NOT EXISTS wallet_kv (wallet BLOB NOT NULL, name TEXT NOT NULL,"
    " value INTEGER NOT NULL, PRIMARY KEY (wallet, name))",
    "CREATE TABLE IF NOT EXISTS wallet_outputs (wallet BLOB NOT NULL, txid BLOB NOT NULL,"
    " txout_n INTEGER NOT NULL, block_height INTEGER NOT NULL, amount INTEGER NOT NULL,"
    " subaddress_index INTEGER NOT NULL, output_key BLOB, commitment BLOB,"
    " global_index INTEGER NOT NULL, mask BLOB, derivation BLOB, tx_pubkey BLOB,"
    " unlock_time INTEGER NOT NULL, key_image BLOB, spend_txid BLOB, spend_height INTEGER NOT NULL,"
    " block_time INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (wallet, txid, txout_n))",
    "CREATE TABLE IF NOT EXISTS wallet_sends (wallet BLOB NOT NULL, txid BLOB NOT NULL,"
    " address TEXT NOT NULL, amount INTEGER NOT NULL, fee INTEGER NOT NULL,"
    " sent_at INTEGER NOT NULL, PRIMARY KEY (wallet, txid))",
    "CREATE TABLE IF NOT EXISTS lock_fundings (txid BLOB PRIMARY KEY, first_txid BLOB NOT NULL,"
    " wallet BLOB NOT NULL, address TEXT NOT NULL, tx BLOB NOT NULL, inputs TEXT NOT NULL,"
    " amount INTEGER NOT NULL, fee INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS fee_keys (spend_pubkey BLOB PRIMARY KEY, view_key BLOB NOT NULL,"
    " address TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS frozen_outputs (wallet BLOB NOT NULL, txid BLOB NOT NULL,"
    " txout_n INTEGER NOT NULL, PRIMARY KEY (wallet, txid, txout_n))",
};

// Longer than a lock watch's key, so no lock's can be one
const char FEE_WATCH_PREFIX[] = "fee";
constexpr size_t MAX_TX_MATCH_KEYS = 1000;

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

class EngineWalletStore : public xmr::WalletStore {
  public:
    EngineWalletStore(BSX_MUTEX &mtx, sqlite3 *db, std::vector<unsigned char> wallet, int coin_type)
        : WalletStore(mtx), m_db(db), m_wallet(std::move(wallet)), m_coin_type(coin_type)
    {
    }

    int getInt(const std::string &name, int64_t &value) override
    {
        Statement get(m_db, "SELECT value FROM wallet_kv WHERE wallet = ? AND name = ?");
        if (!get) {
            return 1;
        }
        bindWallet(get);
        sqlite3_bind_text(get.m_stmt, 2, name.c_str(), -1, SQLITE_TRANSIENT);
        if (SQLITE_ROW != sqlite3_step(get.m_stmt)) {
            return 1;
        }
        value = sqlite3_column_int64(get.m_stmt, 0);
        return 0;
    }
    int setInt(const std::string &name, int64_t value) override
    {
        Statement set(m_db, "INSERT INTO wallet_kv (wallet, name, value) VALUES (?, ?, ?)"
                            " ON CONFLICT (wallet, name) DO UPDATE SET value = excluded.value");
        if (!set) {
            return 1;
        }
        bindWallet(set);
        sqlite3_bind_text(set.m_stmt, 2, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(set.m_stmt, 3, value);
        return done(set);
    }
    int loadOutputs(std::vector<XmrWalletOutput> &outputs) override
    {
        outputs.clear();
        Statement rows(m_db, "SELECT txid, txout_n, block_height, amount, subaddress_index,"
                             " output_key, commitment, global_index, mask, derivation, tx_pubkey,"
                             " unlock_time, key_image, spend_txid, spend_height, block_time"
                             " FROM wallet_outputs WHERE wallet = ? ORDER BY block_height, rowid");
        if (!rows) {
            return 1;
        }
        bindWallet(rows);
        int rc;
        while (SQLITE_ROW == (rc = sqlite3_step(rows.m_stmt))) {
            XmrWalletOutput o;
            o.m_coin_type = m_coin_type;
            o.m_txid = rows.columnBlob(0);
            o.m_txout_n = sqlite3_column_int(rows.m_stmt, 1);
            o.m_height = sqlite3_column_int64(rows.m_stmt, 2);
            o.m_amount = sqlite3_column_int64(rows.m_stmt, 3);
            o.m_subaddress_index = sqlite3_column_int(rows.m_stmt, 4);
            o.m_output_key = rows.columnBlob(5);
            o.m_commitment = rows.columnBlob(6);
            o.m_global_index = sqlite3_column_int64(rows.m_stmt, 7);
            o.m_mask = rows.columnBlob(8);
            o.m_derivation = rows.columnBlob(9);
            o.m_tx_pubkey = rows.columnBlob(10);
            o.m_unlock_time = sqlite3_column_int64(rows.m_stmt, 11);
            o.m_key_image = rows.columnBlob(12);
            o.m_spend_txid = rows.columnBlob(13);
            o.m_spend_height = sqlite3_column_int64(rows.m_stmt, 14);
            o.m_block_time = sqlite3_column_int64(rows.m_stmt, 15);
            outputs.push_back(std::move(o));
        }
        return rc == SQLITE_DONE ? 0 : 1;
    }
    int saveOutput(const XmrWalletOutput &o) override
    {
        Statement save(m_db,
                       "INSERT INTO wallet_outputs (wallet, txid, txout_n, block_height, amount,"
                       " subaddress_index, output_key, commitment, global_index, mask, derivation,"
                       " tx_pubkey, unlock_time, key_image, spend_txid, spend_height, block_time)"
                       " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                       " ON CONFLICT (wallet, txid, txout_n) DO UPDATE SET"
                       " block_height = excluded.block_height, key_image = excluded.key_image,"
                       " spend_txid = excluded.spend_txid, spend_height = excluded.spend_height,"
                       " block_time = excluded.block_time");
        if (!save) {
            return 1;
        }
        bindWallet(save);
        save.blob(2, o.m_txid.data(), o.m_txid.size());
        sqlite3_bind_int(save.m_stmt, 3, o.m_txout_n);
        sqlite3_bind_int64(save.m_stmt, 4, o.m_height);
        sqlite3_bind_int64(save.m_stmt, 5, o.m_amount);
        sqlite3_bind_int(save.m_stmt, 6, o.m_subaddress_index);
        save.blob(7, o.m_output_key.data(), o.m_output_key.size());
        save.blob(8, o.m_commitment.data(), o.m_commitment.size());
        sqlite3_bind_int64(save.m_stmt, 9, o.m_global_index);
        save.blob(10, o.m_mask.data(), o.m_mask.size());
        save.blob(11, o.m_derivation.data(), o.m_derivation.size());
        save.blob(12, o.m_tx_pubkey.data(), o.m_tx_pubkey.size());
        sqlite3_bind_int64(save.m_stmt, 13, o.m_unlock_time);
        save.blob(14, o.m_key_image.data(), o.m_key_image.size());
        save.blob(15, o.m_spend_txid.data(), o.m_spend_txid.size());
        sqlite3_bind_int64(save.m_stmt, 16, o.m_spend_height);
        sqlite3_bind_int64(save.m_stmt, 17, o.m_block_time);
        return done(save);
    }
    int deleteOutput(const std::vector<unsigned char> &txid, int txout_n) override
    {
        Statement remove(
            m_db, "DELETE FROM wallet_outputs WHERE wallet = ? AND txid = ? AND txout_n = ?");
        if (!remove) {
            return 1;
        }
        bindWallet(remove);
        remove.blob(2, txid.data(), txid.size());
        sqlite3_bind_int(remove.m_stmt, 3, txout_n);
        return done(remove);
    }
    int loadSends(std::vector<WalletSend> &sends) override
    {
        sends.clear();
        Statement rows(m_db, "SELECT txid, address, amount, fee, sent_at FROM wallet_sends"
                             " WHERE wallet = ? ORDER BY rowid");
        if (!rows) {
            return 1;
        }
        bindWallet(rows);
        int rc;
        while (SQLITE_ROW == (rc = sqlite3_step(rows.m_stmt))) {
            WalletSend send;
            send.m_coin_type = m_coin_type;
            send.m_txid = rows.columnBlob(0);
            const auto *address = (const char *)sqlite3_column_text(rows.m_stmt, 1);
            send.m_address = address ? address : "";
            send.m_amount = sqlite3_column_int64(rows.m_stmt, 2);
            send.m_fee = sqlite3_column_int64(rows.m_stmt, 3);
            send.m_sent_at = sqlite3_column_int64(rows.m_stmt, 4);
            sends.push_back(std::move(send));
        }
        return rc == SQLITE_DONE ? 0 : 1;
    }
    int saveSend(const WalletSend &send) override
    {
        Statement save(m_db,
                       "INSERT INTO wallet_sends (wallet, txid, address, amount, fee, sent_at)"
                       " VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING");
        if (!save) {
            return 1;
        }
        bindWallet(save);
        save.blob(2, send.m_txid.data(), send.m_txid.size());
        sqlite3_bind_text(save.m_stmt, 3, send.m_address.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(save.m_stmt, 4, send.m_amount);
        sqlite3_bind_int64(save.m_stmt, 5, send.m_fee);
        sqlite3_bind_int64(save.m_stmt, 6, send.m_sent_at);
        return done(save);
    }

  private:
    void bindWallet(Statement &statement) { statement.blob(1, m_wallet.data(), m_wallet.size()); }
    int done(Statement &statement)
    {
        if (SQLITE_DONE != sqlite3_step(statement.m_stmt)) {
            LOGE("XmrEngine: wallet %s: %s", hex_str(m_wallet).c_str(), sqlite3_errmsg(m_db));
            return 1;
        }
        return 0;
    }

    sqlite3 *m_db;
    std::vector<unsigned char> m_wallet;
    int m_coin_type;
};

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

static int setDaemonTls(xmr::DaemonClient &daemon, const nlohmann::json &config)
{
    std::vector<unsigned char> pin;
    TlsOptions options;
    options.ca_pem = config.value("ca_pem", "");
    if (0 != decode_hex(pin, config.value("tls_fingerprint", "")) ||
        (!pin.empty() && pin.size() != 32) || (pin.empty() && options.ca_pem.empty())) {
        return 1;
    }
    options.mode = pin.empty() ? VerifyCertsMode::STRICT : VerifyCertsMode::PINNED;
    daemon.setTlsOptions(options);
    daemon.setCertVerifier(
        [pin](const std::string &, uint16_t, const std::vector<unsigned char> &fingerprint,
              bool chain_valid) { return pin.empty() ? chain_valid : fingerprint == pin; });
    return 0;
}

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
    // A url, or an object with "url" and optionally "username", "password", and for https://
    // "tls_fingerprint", the certificate's sha256, or "ca_pem"
    const nlohmann::json no_daemons = nlohmann::json::array();
    const auto found_daemons = config.find("daemons");
    for (const auto &entry : found_daemons != config.end() ? *found_daemons : no_daemons) {
        nlohmann::json from_url;
        if (!entry.is_object()) {
            from_url = {{"url", entry}};
        }
        const nlohmann::json &daemon_config = entry.is_object() ? entry : from_url;
        const auto url_it = daemon_config.find("url");
        if (url_it == daemon_config.end() || !url_it->is_string()) {
            error = "A daemon needs a url";
            return 1;
        }
        const std::string url = url_it->get<std::string>();
        auto daemon = std::make_shared<xmr::DaemonClient>();
        if (0 != daemon->initialise(url, (int)daemons.size())) {
            error = "Unable to parse daemon url " + std::to_string(daemons.size() + 1);
            return 1;
        }
        const std::string username = daemon_config.value("username", "");
        std::string password = daemon_config.value("password", "");
        const int login_rv =
            username.empty()
                ? 0
                : daemon->setLogin(username, SecureString(password.begin(), password.end()));
        memory_cleanse(password.data(), password.size());
        if (0 != login_rv) {
            error = "The daemon's username has a character it can't have";
            return 1;
        }
        if (daemon->protocol() == "ssl" && 0 != setDaemonTls(*daemon, daemon_config)) {
            error = "An https:// daemon needs its tls_fingerprint, or a ca_pem";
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
    if (0 != engine->restoreWatches(error) || 0 != engine->restoreFeeKeys(error)) {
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
        BSX_SCOPED_LOCK lk(m_mtx);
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
    m_wallets.clear();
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
    int64_t found{-1};
    {
        Statement version(m_db, "SELECT value FROM kv WHERE name = 'db_version'");
        if (!version) {
            error = sqlite3_errmsg(m_db);
            return 1;
        }
        if (SQLITE_ROW == sqlite3_step(version.m_stmt)) {
            found = sqlite3_column_int64(version.m_stmt, 0);
        }
    }
    if (found > DB_VERSION) {
        error =
            strprintf("The engine db is version %lld, newer than %d", (long long)found, DB_VERSION);
        return 1;
    }
    // Version 2 added the wallet tables, which the schema above creates, 3 lock_fundings and
    // the watches' funding_txid, 4 fee_keys and 5 frozen_outputs
    if (found > 0 && found < 3 &&
        0 != exec(m_db, "ALTER TABLE watches ADD COLUMN funding_txid BLOB", error)) {
        return 1;
    }
    // Version 2's wallet_outputs, without the block_time 3 added
    if (found == 2 && 0 != exec(m_db,
                                "ALTER TABLE wallet_outputs ADD COLUMN block_time INTEGER NOT NULL"
                                " DEFAULT 0",
                                error)) {
        return 1;
    }
    if (found != DB_VERSION &&
        0 != exec(m_db,
                  strprintf("INSERT OR REPLACE INTO kv (name, value) VALUES ('db_version', %d)",
                            DB_VERSION)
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
    BSX_SCOPED_LOCK lk(m_mtx);
    return addWatch(key, view_key, spend_pubkey, start_height, error);
}

int XmrEngine::addWatch(const std::vector<unsigned char> &key, const secure_bytes &view_key,
                        const std::vector<unsigned char> &spend_pubkey, uint64_t start_height,
                        std::string &error)
{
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
    BSX_SCOPED_LOCK lk(m_mtx);
    return dropWatch(key, error);
}

int XmrEngine::dropWatch(const std::vector<unsigned char> &key, std::string &error)
{
    const auto it = m_ids.find(key);
    if (it == m_ids.end()) {
        return 0;
    }
    std::vector<unsigned char> funding_txid;
    if (0 != storedFunding(funding_txid, key, error)) {
        return 1;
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
    unfund(key);
    if (funding_txid.empty()) {
        return 0;
    }
    std::vector<unsigned char> first_txid;
    {
        Statement get(m_db, "SELECT first_txid FROM lock_fundings WHERE txid = ?");
        if (!get) {
            error = sqlite3_errmsg(m_db);
            return 1;
        }
        get.blob(1, funding_txid.data(), funding_txid.size());
        if (SQLITE_ROW == sqlite3_step(get.m_stmt)) {
            first_txid = get.columnBlob(0);
        }
    }
    if (first_txid.empty()) {
        return 0;
    }
    // Every attempt goes once no watch has any of them
    Statement remove_funding(m_db, "DELETE FROM lock_fundings WHERE first_txid = ?1 AND NOT EXISTS"
                                   " (SELECT 1 FROM watches w JOIN lock_fundings f"
                                   " ON f.txid = w.funding_txid WHERE f.first_txid = ?1)");
    if (!remove_funding) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    remove_funding.blob(1, first_txid.data(), first_txid.size());
    if (SQLITE_DONE != sqlite3_step(remove_funding.m_stmt)) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    return 0;
}

void XmrEngine::unfund(const std::vector<unsigned char> &key)
{
    for (auto it = m_fundings.begin(); it != m_fundings.end();) {
        Funding &funding = it->second;
        funding.m_keys.erase(std::remove(funding.m_keys.begin(), funding.m_keys.end(), key),
                             funding.m_keys.end());
        if (!funding.m_keys.empty()) {
            ++it;
            continue;
        }
        const auto wallet = m_wallets.find(funding.m_wallet);
        if (wallet != m_wallets.end()) {
            wallet->second.m_wallet->dropSend(*m_chain, it->first);
        }
        it = m_fundings.erase(it);
    }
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
    BSX_SCOPED_LOCK lk(m_mtx);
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

int XmrEngine::watchPool(nlohmann::json &out, const std::vector<unsigned char> &key,
                         bool refresh_pool, std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    const int64_t *id = usedWatch(key, error);
    if (!id) {
        return 1;
    }
    nlohmann::json payments = nlohmann::json::array();
    for (const auto &o : m_chain->poolPayments(*id)) {
        payments.push_back({{"txid", hex_str(o.m_txid)},
                            {"index", o.m_index},
                            {"amount", o.m_amount},
                            {"unlock_time", o.m_unlock_time}});
    }
    if (refresh_pool) {
        m_chain->refreshPool();
        wake();
    }
    out = {{"payments", payments}, {"reads", m_chain->poolReads()}};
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
    BSX_SCOPED_LOCK lk(m_mtx);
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
    BSX_SCOPED_LOCK lk(m_mtx);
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
    BSX_SCOPED_LOCK lk(m_mtx);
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
    BSX_SCOPED_LOCK lk(m_mtx);
    const int64_t *id = usedWatch(key, error);
    if (!id) {
        return 1;
    }
    m_chain->dropSweep(*id);
    return 0;
}

int XmrEngine::openWallet(nlohmann::json &out, const secure_bytes &view_key,
                          const secure_bytes &spend_key, int64_t restore_height, std::string &error)
{
    std::vector<unsigned char> view_pubkey, spend_pubkey;
    if (view_key.size() != 32 || spend_key.size() != 32 ||
        0 != m_ci->getPubkey(view_pubkey, view_key) ||
        0 != m_ci->getPubkey(spend_pubkey, spend_key)) {
        error = "A wallet needs a 32 byte view key and a 32 byte spend key";
        return 1;
    }
    unsigned char sha[32];
    std::vector<unsigned char> wallet(20);
    if (0 != sha256(sha, spend_pubkey.data(), spend_pubkey.size()) ||
        0 != ripemd160(wallet.data(), sha, sizeof(sha))) {
        error = "Hashing the spend pubkey failed";
        return 1;
    }
    BSX_SCOPED_LOCK lk(m_mtx);
    auto it = m_wallets.find(wallet);
    if (it == m_wallets.end()) {
        const int64_t watch_id = m_next_id++;
        const int64_t search_id = m_next_id++;
        auto account = std::make_unique<xmr::AccountWallet>(
            std::make_unique<EngineWalletStore>(m_mtx, m_db, wallet, m_ci->coinType()), *m_ci,
            watch_id, search_id, view_key, spend_key, 0, [this]() { return m_next_id++; });
        account->setRestoreHeight(restore_height);
        std::set<xmr::AccountWallet::OutPoint> frozen;
        if (0 != loadFrozen(frozen, wallet, error)) {
            return 1;
        }
        account->setFrozen(std::move(frozen));
        it = m_wallets.emplace(wallet, OpenWallet{std::move(account), view_key}).first;
        if (0 != resumeWalletFundings(wallet)) {
            LOGE("XmrEngine: wallet %s's lock fundings didn't resume", hex_str(wallet).c_str());
        }
        wake();
    } else if (it->second.m_view_key != view_key) {
        error = "The wallet is open with another view key";
        return 1;
    }
    std::string address;
    if (0 != it->second.m_wallet->primaryAddress(address)) {
        error = "No primary address";
        return 1;
    }
    out = {{"wallet", hex_str(wallet)}, {"address", address}};
    return 0;
}

xmr::AccountWallet *XmrEngine::openedWallet(const std::vector<unsigned char> &wallet,
                                            std::string &error)
{
    const auto it = m_wallets.find(wallet);
    if (it == m_wallets.end()) {
        error = "No wallet " + hex_str(wallet) + " is open";
        return nullptr;
    }
    return it->second.m_wallet.get();
}

int XmrEngine::walletInfo(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                          std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    xmr::AccountWallet *account = openedWallet(wallet, error);
    if (!account) {
        return 1;
    }
    WalletBalance balance;
    account->balance(balance);
    // A pool payment is one daemon's word, and its amount anything that fits
    const auto add = [](int64_t a, int64_t b) {
        return b > std::numeric_limits<int64_t>::max() - a ? std::numeric_limits<int64_t>::max()
                                                           : a + b;
    };
    int64_t in_pool{0};
    for (const auto &o : m_chain->poolPayments(account->watchId())) {
        if (!account->isOwnSend(o.m_txid)) {
            in_pool = add(in_pool, (int64_t)o.m_amount);
        }
    }
    balance.m_unconfirmed_incoming = add(balance.m_unconfirmed_incoming, in_pool);
    out = {{"balance", add(add(balance.m_confirmed, balance.m_unconfirmed_incoming),
                           balance.m_unconfirmed_change)},
           {"unlocked_balance", balance.m_confirmed},
           {"unconfirmed_incoming", balance.m_unconfirmed_incoming},
           {"unconfirmed_change", balance.m_unconfirmed_change},
           {"in_pool", in_pool},
           {"frozen", account->frozenAmount()},
           {"scanned_height", m_chain->scannedHeight(account->watchId())},
           {"chain_height", m_chain->chainHeight()},
           {"start_height", account->startHeight()},
           {"synced", account->synced()}};
    return 0;
}

int XmrEngine::walletAddress(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                             bool new_address, std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    xmr::AccountWallet *account = openedWallet(wallet, error);
    if (!account) {
        return 1;
    }
    account->assertDbLockHeld();
    std::string address;
    if (0 !=
        (new_address ? account->receiveAddress(address, true) : account->primaryAddress(address))) {
        error = "No address";
        return 1;
    }
    if (new_address) {
        wake();
    }
    out = {{"address", address}};
    return 0;
}

int XmrEngine::walletHistory(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                             std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    xmr::AccountWallet *account = openedWallet(wallet, error);
    if (!account) {
        return 1;
    }
    nlohmann::json transactions = nlohmann::json::array();
    account->history(transactions);
    out = {{"transactions", transactions}};
    return 0;
}

int XmrEngine::walletOutputs(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                             std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    xmr::AccountWallet *account = openedWallet(wallet, error);
    if (!account) {
        return 1;
    }
    nlohmann::json outputs;
    account->unspentOutputs(outputs);
    out = {{"outputs", outputs}};
    return 0;
}

int XmrEngine::walletOwnsAddress(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                                 const std::string &address, std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    xmr::AccountWallet *account = openedWallet(wallet, error);
    if (!account) {
        return 1;
    }
    out = {{"mine", account->ownsAddress(address)}};
    return 0;
}

static std::vector<xmr::AccountWallet::OutPoint> outpointsFrom(const nlohmann::json &entries)
{
    std::vector<xmr::AccountWallet::OutPoint> outpoints;
    for (const auto &entry : entries) {
        std::vector<unsigned char> txid;
        if (0 != decode_hex(txid, entry.at(0).get<std::string>()) || txid.size() != 32) {
            throw std::runtime_error("an output's txid isn't 32 bytes of hex");
        }
        outpoints.emplace_back(std::move(txid), entry.at(1).get<int>());
    }
    return outpoints;
}

int XmrEngine::loadFrozen(std::set<xmr::AccountWallet::OutPoint> &outpoints,
                          const std::vector<unsigned char> &wallet, std::string &error)
{
    Statement rows(m_db, "SELECT txid, txout_n FROM frozen_outputs WHERE wallet = ?");
    if (!rows) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    rows.blob(1, wallet.data(), wallet.size());
    int rc;
    while (SQLITE_ROW == (rc = sqlite3_step(rows.m_stmt))) {
        outpoints.emplace(rows.columnBlob(0), sqlite3_column_int(rows.m_stmt, 1));
    }
    if (rc != SQLITE_DONE) {
        error = "Reading the frozen outputs failed";
        return 1;
    }
    return 0;
}

int XmrEngine::storeFrozen(const std::vector<unsigned char> &wallet,
                           const std::vector<xmr::AccountWallet::OutPoint> &outpoints, bool frozen,
                           std::string &error)
{
    if (0 != exec(m_db, "BEGIN IMMEDIATE", error)) {
        return 1;
    }
    bool stored{true};
    for (const auto &[txid, txout_n] : outpoints) {
        Statement change(m_db, frozen ? "INSERT INTO frozen_outputs (wallet, txid, txout_n)"
                                        " VALUES (?, ?, ?)"
                                      : "DELETE FROM frozen_outputs WHERE wallet = ? AND txid = ?"
                                        " AND txout_n = ?");
        if (!change) {
            stored = false;
            break;
        }
        change.blob(1, wallet.data(), wallet.size());
        change.blob(2, txid.data(), txid.size());
        sqlite3_bind_int(change.m_stmt, 3, txout_n);
        if (SQLITE_DONE != sqlite3_step(change.m_stmt)) {
            stored = false;
            break;
        }
    }
    std::string ignored;
    if (!stored || 0 != exec(m_db, "COMMIT", error)) {
        exec(m_db, "ROLLBACK", ignored);
        error = "Storing the frozen outputs failed";
        return 1;
    }
    return 0;
}

void XmrEngine::dropSpentFrozen(const std::vector<unsigned char> &wallet,
                                xmr::AccountWallet &account)
{
    const auto spent = account.frozenSpentBy(m_chain->scannedHeight() - FROZEN_KEEP_BLOCKS);
    if (spent.empty()) {
        return;
    }
    std::string error;
    if (0 != storeFrozen(wallet, spent, false, error)) {
        LOGE("XmrEngine: dropping spent frozen outputs failed: %s", error.c_str());
        return;
    }
    std::set<xmr::AccountWallet::OutPoint> frozen = account.frozen();
    for (const auto &outpoint : spent) {
        frozen.erase(outpoint);
    }
    account.setFrozen(std::move(frozen));
}

int XmrEngine::walletFreeze(const std::vector<unsigned char> &wallet, const nlohmann::json &request,
                            std::string &error)
{
    std::vector<xmr::AccountWallet::OutPoint> outpoints;
    bool freeze{true};
    try {
        outpoints = outpointsFrom(request.at("outputs"));
        freeze = request.at("frozen").get<bool>();
    } catch (const std::exception &e) {
        error = std::string("The request doesn't read: ") + e.what();
        return 1;
    }
    BSX_SCOPED_LOCK lk(m_mtx);
    xmr::AccountWallet *account = openedWallet(wallet, error);
    if (!account) {
        return 1;
    }
    std::set<xmr::AccountWallet::OutPoint> frozen = account->frozen();
    for (const auto &outpoint : outpoints) {
        if (!freeze) {
            frozen.erase(outpoint);
            continue;
        }
        const std::string name = hex_str(outpoint.first) + ":" + std::to_string(outpoint.second);
        if (!account->isFree(outpoint)) {
            error = "The output is spent, in a send or not the wallet's: " + name;
            return 1;
        }
        if (!frozen.insert(outpoint).second) {
            error = "The output is frozen already: " + name;
            return 1;
        }
    }
    if (0 != storeFrozen(wallet, outpoints, freeze, error)) {
        return 1;
    }
    account->setFrozen(std::move(frozen));
    return 0;
}

int XmrEngine::walletSend(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                          const nlohmann::json &request, std::string &error)
{
    std::string address;
    int64_t amount{0};
    bool subtract_fee{false}, sweep_all{false}, dry_run{false};
    uint32_t priority{0};
    try {
        address = request.at("address").get<std::string>();
        amount = request.value("amount", (int64_t)0);
        subtract_fee = request.value("subtract_fee", false);
        sweep_all = request.value("sweep_all", false);
        dry_run = request.value("dry_run", false);
        priority = request.value("priority", 0u);
    } catch (const std::exception &e) {
        error = std::string("The request doesn't read: ") + e.what();
        return 1;
    }
    BSX_SCOPED_LOCK lk(m_mtx);
    xmr::AccountWallet *account = openedWallet(wallet, error);
    if (!account) {
        return 1;
    }
    account->assertDbLockHeld();
    nlohmann::json jr;
    int64_t send{0};
    if (0 != account->send(jr, *m_chain, address, amount, subtract_fee, sweep_all, priority,
                           dry_run, &send, true)) {
        error = jr.value("error", "The send didn't start");
        return 1;
    }
    if (dry_run) {
        out = jr;
        return 0;
    }
    out = {{"send", send}, {"parts", jr["parts"]}};
    wake();
    return 0;
}

int XmrEngine::walletLockEstimate(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                                  const nlohmann::json &request, std::string &error)
{
    int64_t amount{0};
    size_t payments{1};
    uint32_t priority{0};
    try {
        amount = request.value("amount", (int64_t)0);
        payments = request.value("payments", (size_t)1);
        priority = request.value("priority", 0u);
    } catch (const std::exception &e) {
        error = std::string("The request doesn't read: ") + e.what();
        return 1;
    }
    BSX_SCOPED_LOCK lk(m_mtx);
    xmr::AccountWallet *account = openedWallet(wallet, error);
    if (!account) {
        return 1;
    }
    if (0 != account->oneTxEstimate(out, *m_chain, amount, payments, priority)) {
        error = out.value("error", "No estimate");
        return 1;
    }
    return 0;
}

int XmrEngine::walletReserveProof(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                                  const nlohmann::json &request, std::string &error)
{
    int64_t amount{0};
    std::string message;
    std::vector<xmr::AccountWallet::OutPoint> exclude;
    xmr::AccountWallet::ProofOutputs pick{xmr::AccountWallet::ProofOutputs::MAIN_FIRST};
    try {
        amount = request.at("amount").get<int64_t>();
        message = request.at("message").get<std::string>();
        const std::string picked = request.value("pick", std::string("main_first"));
        if (picked == "all") {
            pick = xmr::AccountWallet::ProofOutputs::ALL;
        } else if (picked == "main") {
            pick = xmr::AccountWallet::ProofOutputs::MAIN;
        } else if (picked != "main_first") {
            error = "pick must be all, main_first or main";
            return 1;
        }
        for (const auto &entry : request.value("exclude", nlohmann::json::array())) {
            std::vector<unsigned char> txid;
            if (0 != decode_hex(txid, entry.at(0).get<std::string>())) {
                error = "An excluded output's txid isn't hex";
                return 1;
            }
            exclude.emplace_back(std::move(txid), entry.at(1).get<int>());
        }
    } catch (const std::exception &e) {
        error = std::string("The request doesn't read: ") + e.what();
        return 1;
    }
    BSX_SCOPED_LOCK lk(m_mtx);
    xmr::AccountWallet *account = openedWallet(wallet, error);
    if (!account) {
        return 1;
    }
    if (0 != account->reserveProof(out, amount, message, exclude, pick)) {
        error = out.value("error", "No reserve proof");
        return 1;
    }
    return 0;
}

int XmrEngine::checkReserveProof(nlohmann::json &out, const nlohmann::json &request,
                                 std::string &error)
{
    std::string address, message, text;
    try {
        address = request.at("address").get<std::string>();
        message = request.at("message").get<std::string>();
        text = request.at("proof").get<std::string>();
    } catch (const std::exception &e) {
        error = std::string("The request doesn't read: ") + e.what();
        return 1;
    }
    xmr::ReserveProof proof;
    if (0 != xmr::parseReserveProof(proof, error, text)) {
        return 1;
    }
    std::vector<unsigned char> dest;
    if (0 != m_ci->getScriptForAddress(dest, address) || dest.size() < 65) {
        error = "Not a " + std::string(m_ci->coinTicker()) + " address: " + address;
        return 1;
    }
    std::array<unsigned char, 32> spend_pubkey, view_pubkey;
    std::copy(dest.begin() + 1, dest.begin() + 33, spend_pubkey.begin());
    std::copy(dest.begin() + 33, dest.begin() + 65, view_pubkey.begin());
    int64_t id{0};
    {
        BSX_SCOPED_LOCK lk(m_mtx);
        id = m_next_id++;
        m_chain->startProofCheck(id, proof, spend_pubkey, view_pubkey, message);
    }
    wake();
    out = {{"check", id}};
    return 0;
}

int XmrEngine::reserveProofCheck(nlohmann::json &out, int64_t check, std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    const xmr::Chain::ProofCheckStatus status = m_chain->proofCheck(check);
    switch (status.m_state) {
        case xmr::Chain::ProofCheckStates::CHECKING:
            out = {{"state", "checking"}};
            return 0;
        case xmr::Chain::ProofCheckStates::DONE:
            out = {{"state", "done"},
                   {"good", status.m_result.good},
                   {"total", status.m_result.total},
                   {"spent", status.m_result.spent}};
            break;
        case xmr::Chain::ProofCheckStates::FAILED:
            if (status.m_error == "Unknown reserve proof check") {
                error = status.m_error;
                return 1;
            }
            out = {{"state", "failed"}, {"error", status.m_error}};
            break;
    }
    m_chain->dropProofCheck(check);
    return 0;
}

std::vector<unsigned char> XmrEngine::feeWatchKey(const std::vector<unsigned char> &spend_pubkey)
{
    std::vector<unsigned char> key(FEE_WATCH_PREFIX, FEE_WATCH_PREFIX + 3);
    key.insert(key.end(), spend_pubkey.begin(), spend_pubkey.end());
    return key;
}

int XmrEngine::restoreFeeKeys(std::string &error)
{
    Statement rows(m_db, "SELECT address, view_key, spend_pubkey FROM fee_keys");
    if (!rows) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    while (SQLITE_ROW == sqlite3_step(rows.m_stmt)) {
        FeeKey fee_key;
        const auto *address = (const char *)sqlite3_column_text(rows.m_stmt, 0);
        fee_key.m_address = address ? address : "";
        const std::vector<unsigned char> view_key = rows.columnBlob(1);
        fee_key.m_view_key.assign(view_key.begin(), view_key.end());
        fee_key.m_spend_pubkey = rows.columnBlob(2);
        m_fee_keys.push_back(std::move(fee_key));
    }
    return 0;
}

int XmrEngine::setFeeKeys(const nlohmann::json &request, std::string &error)
{
    std::vector<FeeKey> fee_keys;
    try {
        for (const auto &entry : request.at("fee_keys")) {
            FeeKey fee_key;
            fee_key.m_address = entry.at("address").get<std::string>();
            std::vector<unsigned char> view_key;
            if (0 != decode_hex(view_key, entry.at("view_key").get<std::string>()) ||
                view_key.size() != 32) {
                error = "A fee key's view key isn't 32 bytes of hex";
                return 1;
            }
            fee_key.m_view_key.assign(view_key.begin(), view_key.end());
            std::vector<unsigned char> dest, view_pubkey;
            if (0 != m_ci->getScriptForAddress(dest, fee_key.m_address) || dest.size() < 65 ||
                dest[0] != 0) {
                error = "Not a " + std::string(m_ci->coinTicker()) +
                        " main address: " + fee_key.m_address;
                return 1;
            }
            fee_key.m_spend_pubkey.assign(dest.begin() + 1, dest.begin() + 33);
            if (0 != m_ci->getPubkey(view_pubkey, fee_key.m_view_key) ||
                !std::equal(view_pubkey.begin(), view_pubkey.end(), dest.begin() + 33,
                            dest.begin() + 65)) {
                error = "The view key isn't " + fee_key.m_address + "'s";
                return 1;
            }
            fee_keys.push_back(std::move(fee_key));
        }
    } catch (const std::exception &e) {
        error = std::string("The request doesn't read: ") + e.what();
        return 1;
    }
    BSX_SCOPED_LOCK lk(m_mtx);
    for (const auto &old : m_fee_keys) {
        const bool kept = std::any_of(fee_keys.begin(), fee_keys.end(), [&](const FeeKey &k) {
            return k.m_spend_pubkey == old.m_spend_pubkey && k.m_view_key == old.m_view_key;
        });
        if (!kept && 0 != dropWatch(feeWatchKey(old.m_spend_pubkey), error)) {
            return 1;
        }
    }
    if (0 != exec(m_db, "DELETE FROM fee_keys", error)) {
        return 1;
    }
    for (const auto &fee_key : fee_keys) {
        Statement insert(m_db,
                         "INSERT INTO fee_keys (spend_pubkey, view_key, address) VALUES (?, ?, ?)");
        if (!insert) {
            error = sqlite3_errmsg(m_db);
            return 1;
        }
        insert.blob(1, fee_key.m_spend_pubkey.data(), fee_key.m_spend_pubkey.size());
        insert.blob(2, fee_key.m_view_key.data(), fee_key.m_view_key.size());
        sqlite3_bind_text(insert.m_stmt, 3, fee_key.m_address.c_str(), -1, SQLITE_TRANSIENT);
        if (SQLITE_DONE != sqlite3_step(insert.m_stmt)) {
            error = sqlite3_errmsg(m_db);
            return 1;
        }
    }
    m_fee_keys = std::move(fee_keys);
    return 0;
}

int XmrEngine::feeScan(int64_t from_height, std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    for (const auto &fee_key : m_fee_keys) {
        const std::vector<unsigned char> key = feeWatchKey(fee_key.m_spend_pubkey);
        const auto it = m_ids.find(key);
        if (from_height < 0 ||
            (it != m_ids.end() && m_locks[it->second].m_start_height > (uint64_t)from_height)) {
            if (0 != dropWatch(key, error)) {
                return 1;
            }
        }
        if (from_height >= 0 && 0 != addWatch(key, fee_key.m_view_key, fee_key.m_spend_pubkey,
                                              (uint64_t)from_height, error)) {
            return 1;
        }
    }
    return 0;
}

int XmrEngine::feePayments(nlohmann::json &out, std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    nlohmann::json payments = nlohmann::json::array();
    std::optional<int64_t> scanned;
    const int64_t t = now();
    for (const auto &fee_key : m_fee_keys) {
        const auto it = m_ids.find(feeWatchKey(fee_key.m_spend_pubkey));
        if (it == m_ids.end()) {
            continue;
        }
        m_last_used[it->second] = t;
        const int64_t height = m_chain->scannedHeight(it->second);
        scanned = scanned ? std::min(*scanned, height) : height;
        for (const auto &o : m_chain->outputs(it->second)) {
            payments.push_back({{"address", fee_key.m_address},
                                {"txid", hex_str(o.m_txid)},
                                {"index", o.m_index},
                                {"height", o.m_height},
                                {"amount", o.m_amount}});
        }
    }
    out = {{"scanning", scanned.has_value()},
           {"scanned_height", scanned.value_or(-1)},
           {"payments", payments}};
    return 0;
}

int XmrEngine::startTxMatch(nlohmann::json &out, const nlohmann::json &request, std::string &error)
{
    std::array<unsigned char, 32> txid{};
    std::vector<xmr::Chain::TxMatchKey> keys;
    try {
        std::vector<unsigned char> data;
        if (0 != decode_hex(data, request.at("txid").get<std::string>()) || data.size() != 32) {
            error = "The txid isn't 32 bytes of hex";
            return 1;
        }
        std::copy(data.begin(), data.end(), txid.begin());
        const auto &entries = request.at("keys");
        if (!entries.is_array() || entries.size() > MAX_TX_MATCH_KEYS) {
            error = strprintf("keys must be a list of at most %zu", MAX_TX_MATCH_KEYS);
            return 1;
        }
        for (const auto &entry : entries) {
            xmr::Chain::TxMatchKey key;
            std::vector<unsigned char> view_key, spend_pubkey;
            if (0 != decode_hex(key.m_key, entry.at("key").get<std::string>()) ||
                key.m_key.empty() ||
                0 != decode_hex(view_key, entry.at("view_key").get<std::string>()) ||
                view_key.size() != 32 ||
                0 != decode_hex(spend_pubkey, entry.at("spend_pubkey").get<std::string>()) ||
                spend_pubkey.size() != 32) {
                error = "A key needs a key, a 32 byte view key and a 32 byte spend pubkey, in hex";
                return 1;
            }
            key.m_view_key.assign(view_key.begin(), view_key.end());
            std::copy(spend_pubkey.begin(), spend_pubkey.end(), key.m_spend_pubkey.begin());
            keys.push_back(std::move(key));
        }
    } catch (const std::exception &e) {
        error = std::string("The request doesn't read: ") + e.what();
        return 1;
    }
    int64_t id{0};
    {
        BSX_SCOPED_LOCK lk(m_mtx);
        id = m_next_id++;
        m_chain->startTxMatch(id, txid, std::move(keys));
    }
    wake();
    out = {{"match", id}};
    return 0;
}

int XmrEngine::txMatch(nlohmann::json &out, int64_t match, std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    const xmr::Chain::TxMatchStatus status = m_chain->txMatch(match);
    switch (status.m_state) {
        case xmr::Chain::TxMatchStates::CHECKING:
            out = {{"state", "checking"}};
            return 0;
        case xmr::Chain::TxMatchStates::DONE: {
            nlohmann::json outputs = nlohmann::json::array();
            for (const auto &o : status.m_outputs) {
                outputs.push_back(
                    {{"key", hex_str(o.m_key)}, {"index", o.m_index}, {"amount", o.m_amount}});
            }
            out = {{"state", "done"}, {"outputs", outputs}};
            break;
        }
        case xmr::Chain::TxMatchStates::FAILED:
            if (status.m_error == "Unknown tx match") {
                error = status.m_error;
                return 1;
            }
            out = {{"state", "failed"}, {"error", status.m_error}};
            break;
    }
    m_chain->dropTxMatch(match);
    return 0;
}

int XmrEngine::walletSendStatus(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                                int64_t send, std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    xmr::AccountWallet *account = openedWallet(wallet, error);
    if (!account) {
        return 1;
    }
    if (0 != account->sendParts(out, send)) {
        error = "Unknown send";
        return 1;
    }
    return 0;
}

int XmrEngine::walletDropSend(const std::vector<unsigned char> &wallet, int64_t send,
                              std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    xmr::AccountWallet *account = openedWallet(wallet, error);
    if (!account) {
        return 1;
    }
    account->dropSend(*m_chain, send);
    return 0;
}

int64_t XmrEngine::buildingFunding(const std::vector<unsigned char> &key) const
{
    for (const auto &[send, funding] : m_fundings) {
        if (!funding.m_stored &&
            std::find(funding.m_keys.begin(), funding.m_keys.end(), key) != funding.m_keys.end()) {
            return send;
        }
    }
    return 0;
}

int64_t XmrEngine::sentFunding(const std::vector<unsigned char> &txid) const
{
    for (const auto &[send, funding] : m_fundings) {
        if (funding.m_stored && funding.m_txid == txid) {
            return send;
        }
    }
    return 0;
}

int XmrEngine::storedFunding(std::vector<unsigned char> &txid,
                             const std::vector<unsigned char> &key, std::string &error)
{
    txid.clear();
    Statement get(m_db, "SELECT funding_txid FROM watches WHERE watch_key = ?");
    if (!get) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    get.blob(1, key.data(), key.size());
    if (SQLITE_ROW == sqlite3_step(get.m_stmt) &&
        sqlite3_column_type(get.m_stmt, 0) != SQLITE_NULL) {
        txid = get.columnBlob(0);
    }
    return 0;
}

int XmrEngine::loadFunding(StoredFunding &stored, const std::vector<unsigned char> &txid,
                           std::string &error)
{
    Statement get(m_db, "SELECT wallet, address, tx, inputs, amount, fee, first_txid"
                        " FROM lock_fundings WHERE txid = ?");
    if (!get) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    get.blob(1, txid.data(), txid.size());
    if (SQLITE_ROW != sqlite3_step(get.m_stmt)) {
        error = "The lock funding " + hex_str(txid) + " isn't stored";
        return 1;
    }
    stored.m_wallet = get.columnBlob(0);
    stored.m_address = (const char *)sqlite3_column_text(get.m_stmt, 1);
    stored.m_tx = get.columnBlob(2);
    stored.m_inputs.clear();
    try {
        for (const auto &input :
             nlohmann::json::parse((const char *)sqlite3_column_text(get.m_stmt, 3))) {
            std::vector<unsigned char> input_txid;
            if (0 != decode_hex(input_txid, input.at(0).get<std::string>())) {
                throw std::runtime_error("an input's txid isn't hex");
            }
            stored.m_inputs.emplace_back(std::move(input_txid), input.at(1).get<int>());
        }
    } catch (const std::exception &e) {
        error = strprintf("The lock funding %s's inputs don't read: %s", hex_str(txid), e.what());
        return 1;
    }
    stored.m_amount = sqlite3_column_int64(get.m_stmt, 4);
    stored.m_fee = sqlite3_column_int64(get.m_stmt, 5);
    stored.m_first_txid = get.columnBlob(6);
    return 0;
}

int XmrEngine::resumeFunding(const std::vector<unsigned char> &txid, std::string &error)
{
    StoredFunding stored;
    if (0 != loadFunding(stored, txid, error)) {
        return 1;
    }
    xmr::AccountWallet *account = openedWallet(stored.m_wallet, error);
    if (!account) {
        return 1;
    }
    // Still going: nothing to send again
    const int64_t going = sentFunding(txid);
    nlohmann::json state;
    if (going != 0 && 0 == account->sendState(state, going) && state["state"] != "failed") {
        return 0;
    }
    Funding funding;
    funding.m_wallet = stored.m_wallet;
    funding.m_address = stored.m_address;
    funding.m_txid = txid;
    funding.m_first_txid = stored.m_first_txid;
    funding.m_stored = true;
    funding.m_resent = true;
    Statement keys(m_db, "SELECT watch_key FROM watches WHERE funding_txid = ?");
    if (!keys) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    keys.blob(1, txid.data(), txid.size());
    while (SQLITE_ROW == sqlite3_step(keys.m_stmt)) {
        funding.m_keys.push_back(keys.columnBlob(0));
    }
    account->assertDbLockHeld();
    int64_t send{0};
    if (0 != account->resumeSend(send, stored.m_address, txid, stored.m_tx, stored.m_inputs,
                                 stored.m_amount, stored.m_fee)) {
        error = "The lock funding " + hex_str(txid) + " didn't resume";
        return 1;
    }
    m_fundings[send] = std::move(funding);
    wake();
    return 0;
}

int XmrEngine::resumeWalletFundings(const std::vector<unsigned char> &wallet)
{
    Statement rows(m_db, "SELECT DISTINCT w.funding_txid FROM watches w JOIN lock_fundings f"
                         " ON f.txid = w.funding_txid WHERE f.wallet = ?");
    if (!rows) {
        return 1;
    }
    rows.blob(1, wallet.data(), wallet.size());
    int rv{0};
    while (SQLITE_ROW == sqlite3_step(rows.m_stmt)) {
        std::string error;
        if (0 != resumeFunding(rows.columnBlob(0), error)) {
            LOGE("XmrEngine: %s", error.c_str());
            rv = 1;
        }
    }
    return rv;
}

int XmrEngine::replaceFunding(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                              const std::vector<unsigned char> &txid,
                              const std::vector<std::pair<std::string, int64_t>> &payments,
                              const std::vector<std::vector<unsigned char>> &keys,
                              const std::vector<std::pair<std::vector<unsigned char>, int>> &inputs,
                              uint32_t priority, std::string &error)
{
    StoredFunding old;
    if (0 != loadFunding(old, txid, error)) {
        return 1;
    }
    if (old.m_wallet != wallet) {
        error = "The locks were funded from another wallet";
        return 1;
    }
    std::vector<std::vector<unsigned char>> funded;
    Statement rows(m_db, "SELECT watch_key FROM watches WHERE funding_txid = ?");
    if (!rows) {
        error = sqlite3_errmsg(m_db);
        return 1;
    }
    rows.blob(1, txid.data(), txid.size());
    while (SQLITE_ROW == sqlite3_step(rows.m_stmt)) {
        funded.push_back(rows.columnBlob(0));
    }
    if (std::set(funded.begin(), funded.end()) != std::set(keys.begin(), keys.end())) {
        error = "A replacement must fund the same locks";
        return 1;
    }
    xmr::AccountWallet *account = openedWallet(wallet, error);
    if (!account) {
        return 1;
    }
    account->assertDbLockHeld();
    nlohmann::json jr;
    int64_t send{0};
    if (0 != account->sendOneTx(jr, send, *m_chain, payments, priority, old.m_inputs, inputs)) {
        error = jr.value("error", "The replacement didn't start");
        return 1;
    }
    Funding funding;
    funding.m_wallet = wallet;
    funding.m_keys = keys;
    funding.m_address = payments[0].first;
    funding.m_first_txid = old.m_first_txid;
    funding.m_replaces = txid;
    m_fundings[send] = std::move(funding);
    LOGI("XmrEngine: lock funding %s failed again, replacing it with a tx spending its inputs",
         hex_str(txid).c_str());
    out = jr;
    out["replaces"] = hex_str(txid);
    wake();
    return 0;
}

int XmrEngine::fundLocks(nlohmann::json &out, const std::vector<unsigned char> &wallet,
                         const nlohmann::json &request, std::string &error)
{
    struct Lock {
        std::vector<unsigned char> m_key, m_spend_pubkey;
        secure_bytes m_view_key;
        uint64_t m_start_height{0};
        int64_t m_amount{0};
    };
    std::vector<Lock> locks;
    std::vector<std::pair<std::string, int64_t>> outputs;
    std::vector<xmr::AccountWallet::OutPoint> inputs;
    uint32_t priority{0};
    try {
        for (const auto &entry : request.at("locks")) {
            Lock lock;
            std::vector<unsigned char> view_key;
            if (0 != decode_hex(lock.m_key, entry.at("key").get<std::string>()) ||
                0 != decode_hex(view_key, entry.at("view_key").get<std::string>()) ||
                0 != decode_hex(lock.m_spend_pubkey, entry.at("spend_pubkey").get<std::string>())) {
                error = "A lock's keys aren't hex";
                return 1;
            }
            lock.m_view_key.assign(view_key.begin(), view_key.end());
            lock.m_start_height = entry.at("start_height").get<uint64_t>();
            lock.m_amount = entry.at("amount").get<int64_t>();
            locks.push_back(std::move(lock));
        }
        for (const auto &entry : request.value("outputs", nlohmann::json::array())) {
            outputs.emplace_back(entry.at("address").get<std::string>(),
                                 entry.at("amount").get<int64_t>());
        }
        inputs = outpointsFrom(request.value("inputs", nlohmann::json::array()));
        priority = request.value("priority", 0u);
    } catch (const std::exception &e) {
        error = std::string("The request doesn't read: ") + e.what();
        return 1;
    }
    if (locks.empty()) {
        error = "No locks";
        return 1;
    }
    std::vector<std::pair<std::string, int64_t>> payments;
    std::vector<std::vector<unsigned char>> keys;
    for (const auto &lock : locks) {
        std::vector<unsigned char> script;
        std::string address;
        if (lock.m_key.empty() || lock.m_view_key.size() != 32 ||
            lock.m_spend_pubkey.size() != 32 || lock.m_amount <= 0 ||
            0 != m_ci->viewKeyScript(script, lock.m_view_key, lock.m_spend_pubkey) ||
            0 != m_ci->getAddressForScript(address, script)) {
            error = "A lock needs a key, a 32 byte view key and spend pubkey, and an amount";
            return 1;
        }
        payments.emplace_back(address, lock.m_amount);
        keys.push_back(lock.m_key);
    }
    payments.insert(payments.end(), outputs.begin(), outputs.end());
    BSX_SCOPED_LOCK lk(m_mtx);
    xmr::AccountWallet *account = openedWallet(wallet, error);
    if (!account) {
        return 1;
    }
    std::set<int64_t> building;
    std::set<std::vector<unsigned char>> stored;
    size_t funded{0};
    for (const auto &key : keys) {
        std::vector<unsigned char> txid;
        if (0 != storedFunding(txid, key, error)) {
            return 1;
        }
        const int64_t send = buildingFunding(key);
        if (send != 0) {
            building.insert(send);
        }
        if (!txid.empty()) {
            stored.insert(txid);
        }
        funded += send != 0 || !txid.empty() ? 1 : 0;
    }
    if (funded > 0) {
        if (funded != locks.size() || building.size() > 1 || stored.size() > 1) {
            error = "Some of the locks are funded already, by another tx";
            return 1;
        }
        if (!building.empty()) {
            // Every lock in the one being built, and with a stored tx only as its replacement
            const Funding &being_built = m_fundings[*building.begin()];
            const bool all_in = std::all_of(keys.begin(), keys.end(), [&](const auto &key) {
                return std::find(being_built.m_keys.begin(), being_built.m_keys.end(), key) !=
                       being_built.m_keys.end();
            });
            if (!all_in || (!stored.empty() && being_built.m_replaces != *stored.begin())) {
                error = "Some of the locks are funded already, by another tx";
                return 1;
            }
            out = {{"txid", ""}};
            return 0;
        }
        const std::vector<unsigned char> txid = *stored.begin();
        const int64_t sent = sentFunding(txid);
        nlohmann::json state;
        if (sent != 0 && m_fundings[sent].m_resent && 0 == account->sendState(state, sent) &&
            state["state"] == "failed") {
            return replaceFunding(out, wallet, txid, payments, keys, inputs, priority, error);
        }
        if (0 != resumeFunding(txid, error)) {
            return 1;
        }
        out = {{"txid", hex_str(txid)}};
        return 0;
    }
    account->assertDbLockHeld();
    nlohmann::json jr;
    int64_t send{0};
    if (0 != account->sendOneTx(jr, send, *m_chain, payments, priority, {}, inputs)) {
        error = jr.value("error", "The funding didn't start");
        return 1;
    }
    Funding funding;
    funding.m_wallet = wallet;
    funding.m_address = payments[0].first;
    funding.m_keys = keys;
    for (const auto &lock : locks) {
        if (0 != addWatch(lock.m_key, lock.m_view_key, lock.m_spend_pubkey, lock.m_start_height,
                          error)) {
            account->dropSend(*m_chain, send);
            return 1;
        }
    }
    m_fundings[send] = std::move(funding);
    out = jr;
    wake();
    return 0;
}

int XmrEngine::lockFunding(nlohmann::json &out, const std::vector<unsigned char> &key,
                           std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    const int64_t *id = usedWatch(key, error);
    if (!id) {
        return 1;
    }
    std::vector<unsigned char> txid;
    if (0 != storedFunding(txid, key, error)) {
        return 1;
    }
    if (!txid.empty()) {
        // Whichever attempt the watch found funds the lock
        Statement attempts(m_db, "SELECT txid FROM lock_fundings WHERE first_txid ="
                                 " (SELECT first_txid FROM lock_fundings WHERE txid = ?)");
        if (!attempts) {
            error = sqlite3_errmsg(m_db);
            return 1;
        }
        attempts.blob(1, txid.data(), txid.size());
        std::set<std::vector<unsigned char>> txids;
        while (SQLITE_ROW == sqlite3_step(attempts.m_stmt)) {
            txids.insert(attempts.columnBlob(0));
        }
        for (const auto &o : m_chain->outputs(*id)) {
            if (txids.count(o.m_txid)) {
                out = {{"state", "mined"}, {"txid", hex_str(o.m_txid)}, {"height", o.m_height}};
                return 0;
            }
        }
    }
    int64_t send = buildingFunding(key);
    if (send == 0 && !txid.empty()) {
        send = sentFunding(txid);
    }
    if (send == 0) {
        out = {{"state", txid.empty() ? "none" : "stored"}, {"txid", hex_str(txid)}};
        return 0;
    }
    const auto wallet = m_wallets.find(m_fundings[send].m_wallet);
    nlohmann::json state;
    if (wallet == m_wallets.end() || 0 != wallet->second.m_wallet->sendState(state, send)) {
        error = "The funding's send is unknown";
        return 1;
    }
    out = {{"state", state["state"]},
           {"txid", state["txid"]},
           {"amount", state["amount"]},
           {"fee", state["fee"]},
           {"error", state["error"]}};
    return 0;
}

int XmrEngine::storeFunding(Funding &funding, const nlohmann::json &state, std::string &error)
{
    std::vector<unsigned char> txid, tx;
    if (0 != decode_hex(txid, state.at("txid").get<std::string>()) ||
        0 != decode_hex(tx, state.at("tx").get<std::string>()) || txid.size() != 32 || tx.empty()) {
        error = "The built funding has no tx";
        return 1;
    }
    const std::vector<unsigned char> first_txid =
        funding.m_first_txid.empty() ? txid : funding.m_first_txid;
    if (0 != exec(m_db, "BEGIN", error)) {
        return 1;
    }
    const auto rollback = [&]() {
        error = sqlite3_errmsg(m_db);
        std::string ignored;
        exec(m_db, "ROLLBACK", ignored);
        return 1;
    };
    Statement insert(m_db, "INSERT INTO lock_fundings (txid, first_txid, wallet, address, tx,"
                           " inputs, amount, fee) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
    if (!insert) {
        return rollback();
    }
    const std::string inputs = state.at("inputs").dump();
    insert.blob(1, txid.data(), txid.size());
    insert.blob(2, first_txid.data(), first_txid.size());
    insert.blob(3, funding.m_wallet.data(), funding.m_wallet.size());
    sqlite3_bind_text(insert.m_stmt, 4, funding.m_address.c_str(), -1, SQLITE_TRANSIENT);
    insert.blob(5, tx.data(), tx.size());
    sqlite3_bind_text(insert.m_stmt, 6, inputs.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(insert.m_stmt, 7, state.at("amount").get<int64_t>());
    sqlite3_bind_int64(insert.m_stmt, 8, state.at("fee").get<int64_t>());
    if (SQLITE_DONE != sqlite3_step(insert.m_stmt)) {
        return rollback();
    }
    Statement mark(m_db, "UPDATE watches SET funding_txid = ? WHERE watch_key = ?");
    if (!mark) {
        return rollback();
    }
    for (const auto &key : funding.m_keys) {
        sqlite3_reset(mark.m_stmt);
        mark.blob(1, txid.data(), txid.size());
        mark.blob(2, key.data(), key.size());
        if (SQLITE_DONE != sqlite3_step(mark.m_stmt) || sqlite3_changes(m_db) != 1) {
            return rollback();
        }
    }
    if (0 != exec(m_db, "COMMIT", error)) {
        return rollback();
    }
    funding.m_txid = std::move(txid);
    funding.m_first_txid = first_txid;
    funding.m_stored = true;
    return 0;
}

void XmrEngine::stepFundings()
{
    std::vector<std::vector<unsigned char>> replaced;
    for (auto it = m_fundings.begin(); it != m_fundings.end();) {
        const int64_t send = it->first;
        Funding &funding = it->second;
        const auto wallet = m_wallets.find(funding.m_wallet);
        nlohmann::json state;
        if (funding.m_stored || wallet == m_wallets.end() ||
            0 != wallet->second.m_wallet->sendState(state, send)) {
            ++it;
            continue;
        }
        xmr::AccountWallet &account = *wallet->second.m_wallet;
        if (state["state"] == "failed") {
            LOGW("XmrEngine: a lock funding didn't build: %s",
                 state["error"].get<std::string>().c_str());
            account.dropSend(*m_chain, send);
            it = m_fundings.erase(it);
            continue;
        }
        if (state["state"] == "built") {
            std::string error;
            if (0 != storeFunding(funding, state, error)) {
                LOGE("XmrEngine: storing a lock funding failed: %s", error.c_str());
            } else {
                LOGI("XmrEngine: stored lock funding %s for %d locks, sending it",
                     hex_str(funding.m_txid).c_str(), (int)funding.m_keys.size());
                account.releaseSend(send);
                if (!funding.m_replaces.empty()) {
                    replaced.push_back(funding.m_replaces);
                }
            }
        }
        ++it;
    }
    // Its replacement holds its inputs now
    for (const auto &txid : replaced) {
        const int64_t send = sentFunding(txid);
        if (send == 0) {
            continue;
        }
        const auto wallet = m_wallets.find(m_fundings[send].m_wallet);
        if (wallet != m_wallets.end()) {
            wallet->second.m_wallet->dropSend(*m_chain, send);
        }
        m_fundings.erase(send);
    }
}

void XmrEngine::refreshTip()
{
    BSX_SCOPED_LOCK lk(m_mtx);
    m_chain->refreshTip();
    wake();
}

void XmrEngine::status(nlohmann::json &out)
{
    BSX_SCOPED_LOCK lk(m_mtx);
    nlohmann::json info;
    m_chain->getInfo(info);
    out = {{"chain_height", m_chain->chainHeight()},
           {"scanned_height", m_chain->scannedHeight()},
           {"watches", m_ids.size()},
           {"wallets", m_wallets.size()},
           {"info", info}};
}

int XmrEngine::rekey(const SecureString &password, std::string &error)
{
    BSX_SCOPED_LOCK lk(m_mtx);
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
        bool responses_queued = false;
        {
            BSX_SCOPED_LOCK lk(m_mtx);
            if (m_stop) {
                save();
                return;
            }
            const int64_t t = now();
            m_chain->update(t);
            responses_queued = m_chain->responsesQueued();
            for (auto &[wallet, open] : m_wallets) {
                open.m_wallet->assertDbLockHeld();
                if (0 != open.m_wallet->update(*m_chain, t)) {
                    LOGE("XmrEngine: wallet %s didn't update", hex_str(wallet).c_str());
                }
                dropSpentFrozen(wallet, *open.m_wallet);
                // Its callers read a send's state instead
                open.m_wallet->takeSendEvents();
            }
            stepFundings();
            if (m_idle_seconds > 0) {
                pruneIdle(t);
            }
            if (t >= m_save_at) {
                save();
                m_save_at = t + SAVE_SECONDS;
            }
        }
        std::unique_lock<std::mutex> wl(m_wake_mtx);
        if (responses_queued) {
            // The rest of the answers next, after a gap for the calls waiting on m_mtx
            m_wake_cv.wait_for(wl, std::chrono::milliseconds(100), [] { return false; });
        } else {
            m_wake_cv.wait_for(wl, std::chrono::seconds(1), [this] { return m_woken; });
        }
        m_woken = false;
    }
}

} // namespace bsx
