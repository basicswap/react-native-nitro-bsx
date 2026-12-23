/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "engine/xmr_engine_c.h"
#include "engine/xmr_engine.h"
#include "smsg_pow.h"

#include <cstdlib>
#include <cstring>
#include <exception>

struct xe_engine {
    std::unique_ptr<bsx::XmrEngine> m_engine;
};

namespace {

char *copy(const std::string &s)
{
    char *out = (char *)malloc(s.size() + 1);
    if (out) {
        memcpy(out, s.c_str(), s.size() + 1);
    }
    return out;
}

int fail(char **error, const std::string &message)
{
    if (error) {
        *error = copy(message);
    }
    return 1;
}

std::vector<unsigned char> bytes(const unsigned char *data, size_t len)
{
    return std::vector<unsigned char>(data, data + len);
}

} // namespace

extern "C" {

int xe_open(xe_engine **out, const char *config_json, const char *password, size_t password_len,
            char **error)
{
    try {
        const nlohmann::json config = nlohmann::json::parse(config_json, nullptr, false);
        if (config.is_discarded()) {
            return fail(error, "The config is not json");
        }
        const bsx::SecureString pw(password ? password : "", password ? password_len : 0);
        auto handle = std::make_unique<xe_engine>();
        std::string message;
        if (0 != bsx::XmrEngine::open(handle->m_engine, config, pw, message)) {
            return fail(error, message);
        }
        *out = handle.release();
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

void xe_close(xe_engine *engine) { delete engine; }

int xe_add_lock_watch(xe_engine *engine, const unsigned char *key, size_t key_len,
                      const unsigned char *view_key, const unsigned char *spend_pubkey,
                      uint64_t start_height, char **error)
{
    try {
        const bsx::secure_bytes view(view_key, view_key + 32);
        std::string message;
        if (0 != engine->m_engine->addLockWatch(bytes(key, key_len), view, bytes(spend_pubkey, 32),
                                                start_height, message)) {
            return fail(error, message);
        }
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_remove_watch(xe_engine *engine, const unsigned char *key, size_t key_len, char **error)
{
    try {
        std::string message;
        if (0 != engine->m_engine->removeWatch(bytes(key, key_len), message)) {
            return fail(error, message);
        }
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_watch_outputs(xe_engine *engine, const unsigned char *key, size_t key_len, char **json,
                     char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->watchOutputs(out, bytes(key, key_len), message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_watch_pool(xe_engine *engine, const unsigned char *key, size_t key_len, int refresh_pool,
                  char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 !=
            engine->m_engine->watchPool(out, bytes(key, key_len), refresh_pool != 0, message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_set_lock_spend_key(xe_engine *engine, const unsigned char *key, size_t key_len,
                          const unsigned char *spend_key, char **error)
{
    try {
        const bsx::secure_bytes spend(spend_key, spend_key + 32);
        std::string message;
        if (0 != engine->m_engine->setLockSpendKey(bytes(key, key_len), spend, message)) {
            return fail(error, message);
        }
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_open_wallet(xe_engine *engine, const unsigned char *view_key, const unsigned char *spend_key,
                   int64_t restore_height, char **json, char **error)
{
    try {
        const bsx::secure_bytes view(view_key, view_key + 32);
        const bsx::secure_bytes spend(spend_key, spend_key + 32);
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->openWallet(out, view, spend, restore_height, message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_wallet_info(xe_engine *engine, const unsigned char *wallet, size_t wallet_len, char **json,
                   char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->walletInfo(out, bytes(wallet, wallet_len), message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_wallet_address(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                      int new_address, char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->walletAddress(out, bytes(wallet, wallet_len), new_address != 0,
                                                 message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_wallet_history(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                      char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->walletHistory(out, bytes(wallet, wallet_len), message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_wallet_outputs(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                      char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->walletOutputs(out, bytes(wallet, wallet_len), message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_start_lock_sweep(xe_engine *engine, const unsigned char *key, size_t key_len,
                        const char *address, uint32_t priority, char **error)
{
    try {
        std::string message;
        if (0 != engine->m_engine->startLockSweep(bytes(key, key_len), address ? address : "",
                                                  priority, message)) {
            return fail(error, message);
        }
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_lock_sweep(xe_engine *engine, const unsigned char *key, size_t key_len, char **json,
                  char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->lockSweep(out, bytes(key, key_len), message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_drop_sweep(xe_engine *engine, const unsigned char *key, size_t key_len, char **error)
{
    try {
        std::string message;
        if (0 != engine->m_engine->dropSweep(bytes(key, key_len), message)) {
            return fail(error, message);
        }
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_wallet_freeze(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                     const char *request_json, char **error)
{
    try {
        std::string message;
        if (0 != engine->m_engine->walletFreeze(bytes(wallet, wallet_len),
                                                nlohmann::json::parse(request_json), message)) {
            return fail(error, message);
        }
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_fund_locks(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                  const char *request_json, char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->fundLocks(out, bytes(wallet, wallet_len),
                                             nlohmann::json::parse(request_json), message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_wallet_owns_address(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                           const char *address, char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 !=
            engine->m_engine->walletOwnsAddress(out, bytes(wallet, wallet_len), address, message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_wallet_send(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                   const char *request_json, char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->walletSend(out, bytes(wallet, wallet_len),
                                              nlohmann::json::parse(request_json), message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_wallet_lock_estimate(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                            const char *request_json, char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->walletLockEstimate(out, bytes(wallet, wallet_len),
                                                      nlohmann::json::parse(request_json),
                                                      message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_wallet_reserve_proof(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                            const char *request_json, char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->walletReserveProof(out, bytes(wallet, wallet_len),
                                                      nlohmann::json::parse(request_json),
                                                      message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_check_reserve_proof(xe_engine *engine, const char *request_json, char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->checkReserveProof(out, nlohmann::json::parse(request_json),
                                                     message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_reserve_proof_check(xe_engine *engine, int64_t check, char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->reserveProofCheck(out, check, message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_set_fee_keys(xe_engine *engine, const char *request_json, char **error)
{
    try {
        std::string message;
        if (0 != engine->m_engine->setFeeKeys(nlohmann::json::parse(request_json), message)) {
            return fail(error, message);
        }
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_fee_scan(xe_engine *engine, int64_t from_height, char **error)
{
    try {
        std::string message;
        if (0 != engine->m_engine->feeScan(from_height, message)) {
            return fail(error, message);
        }
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_fee_payments(xe_engine *engine, char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->feePayments(out, message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_start_tx_match(xe_engine *engine, const char *request_json, char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 !=
            engine->m_engine->startTxMatch(out, nlohmann::json::parse(request_json), message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_tx_match(xe_engine *engine, int64_t match, char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->txMatch(out, match, message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_wallet_send_status(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                          int64_t send, char **json, char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 !=
            engine->m_engine->walletSendStatus(out, bytes(wallet, wallet_len), send, message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_wallet_drop_send(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                        int64_t send, char **error)
{
    try {
        std::string message;
        if (0 != engine->m_engine->walletDropSend(bytes(wallet, wallet_len), send, message)) {
            return fail(error, message);
        }
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_lock_funding(xe_engine *engine, const unsigned char *key, size_t key_len, char **json,
                    char **error)
{
    try {
        nlohmann::json out;
        std::string message;
        if (0 != engine->m_engine->lockFunding(out, bytes(key, key_len), message)) {
            return fail(error, message);
        }
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_refresh_tip(xe_engine *engine, char **error)
{
    try {
        engine->m_engine->refreshTip();
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_status(xe_engine *engine, char **json)
{
    try {
        nlohmann::json out;
        engine->m_engine->status(out);
        *json = copy(out.dump());
        return 0;
    } catch (const std::exception &) {
        return 1;
    }
}

int xe_rekey(xe_engine *engine, const char *password, size_t password_len, char **error)
{
    try {
        const bsx::SecureString pw(password ? password : "", password ? password_len : 0);
        std::string message;
        if (0 != engine->m_engine->rekey(pw, message)) {
            return fail(error, message);
        }
        return 0;
    } catch (const std::exception &e) {
        return fail(error, e.what());
    }
}

int xe_smsg_set_pow(unsigned char *msg, size_t msg_len, uint32_t compact_target, const int *abort)
{
    try {
        return bsx::smsg::setPow(msg, msg_len, compact_target, abort);
    } catch (const std::exception &) {
        return 1;
    }
}

void xe_free(char *str) { free(str); }

} // extern "C"
