/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "crypto/secure_bytes.h"
#include "support/allocators/secure.h"
#include "view_key_chain.h"

#include <condition_variable>
#include <contrib/nlohmann/json.hpp>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct sqlite3;

namespace bsx {

class BSXContext;
namespace xmr {
class Chain;
class Interface;
} // namespace xmr

class XmrEngine {
  public:
    static constexpr int DB_VERSION = 1;
    static constexpr int64_t SAVE_SECONDS = 10;

    // config: network, db_path, daemons, proxy, log_file, watch_idle_seconds; no password: plain db
    static int open(std::unique_ptr<XmrEngine> &out, const nlohmann::json &config,
                    const SecureString &password, std::string &error);
    ~XmrEngine();

    // view_key is big endian, as basicswap holds it
    int addLockWatch(const std::vector<unsigned char> &key, const secure_bytes &view_key,
                     const std::vector<unsigned char> &spend_pubkey, uint64_t start_height,
                     std::string &error);
    int removeWatch(const std::vector<unsigned char> &key, std::string &error);
    int watchOutputs(nlohmann::json &out, const std::vector<unsigned char> &key,
                     std::string &error);
    // spend_key is big endian; the watch rescans from its first start, finding its spends
    int setLockSpendKey(const std::vector<unsigned char> &key, const secure_bytes &spend_key,
                        std::string &error);
    int startLockSweep(const std::vector<unsigned char> &key, const std::string &address,
                       uint32_t priority, std::string &error);
    int lockSweep(nlohmann::json &out, const std::vector<unsigned char> &key, std::string &error);
    int dropSweep(const std::vector<unsigned char> &key, std::string &error);
    void refreshTip();
    void status(nlohmann::json &out);
    // An empty password decrypts the db
    int rekey(const SecureString &password, std::string &error);

  private:
    XmrEngine() = default;
    int openDb(const std::string &db_path, const SecureString &password, std::string &error);
    int restoreWatches(std::string &error);
    int dropWatch(const std::vector<unsigned char> &key, std::string &error);
    const int64_t *usedWatch(const std::vector<unsigned char> &key, std::string &error);
    void pruneIdle(int64_t now);
    void run();
    void save();
    void wake();

    std::string m_db_path;
    sqlite3 *m_db{nullptr};
    std::unique_ptr<BSXContext> m_context;
    std::unique_ptr<xmr::Interface> m_ci;
    std::unique_ptr<xmr::Chain> m_chain;
    std::map<std::vector<unsigned char>, int64_t> m_ids;
    // Each watch as added, from its first start height, whatever the chain resumed it from
    std::map<int64_t, ViewKeyLock> m_locks;
    std::map<int64_t, int64_t> m_last_used;
    int64_t m_idle_seconds{0};
    int64_t m_next_id{1};
    int64_t m_save_at{0};

    // Guards everything above; the chain is driven only under it
    std::mutex m_mtx;
    bool m_stop{false};

    // Separate from m_mtx: daemons notify from their own threads, possibly while it's held
    std::mutex m_wake_mtx;
    std::condition_variable m_wake_cv;
    bool m_woken{false};
    std::thread m_thread;
};

} // namespace bsx
