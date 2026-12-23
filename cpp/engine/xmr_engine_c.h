/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XE_API __attribute__((visibility("default")))

typedef struct xe_engine xe_engine;

// Each returns 0 on success; *error, or *json, is a string the caller frees with xe_free
XE_API int xe_open(xe_engine **out, const char *config_json, const char *password,
                   size_t password_len, char **error);
XE_API void xe_close(xe_engine *engine);
XE_API int xe_add_lock_watch(xe_engine *engine, const unsigned char *key, size_t key_len,
                             const unsigned char *view_key, const unsigned char *spend_pubkey,
                             uint64_t start_height, char **error);
XE_API int xe_remove_watch(xe_engine *engine, const unsigned char *key, size_t key_len,
                           char **error);
XE_API int xe_watch_outputs(xe_engine *engine, const unsigned char *key, size_t key_len,
                            char **json, char **error);
XE_API int xe_watch_pool(xe_engine *engine, const unsigned char *key, size_t key_len,
                         int refresh_pool, char **json, char **error);
XE_API int xe_set_lock_spend_key(xe_engine *engine, const unsigned char *key, size_t key_len,
                                 const unsigned char *spend_key, char **error);
XE_API int xe_start_lock_sweep(xe_engine *engine, const unsigned char *key, size_t key_len,
                               const char *address, uint32_t priority, char **error);
XE_API int xe_lock_sweep(xe_engine *engine, const unsigned char *key, size_t key_len, char **json,
                         char **error);
XE_API int xe_drop_sweep(xe_engine *engine, const unsigned char *key, size_t key_len, char **error);
// Keys are big endian; *json holds "wallet", the key the wallet calls take, and "address"
XE_API int xe_open_wallet(xe_engine *engine, const unsigned char *view_key,
                          const unsigned char *spend_key, int64_t restore_height, char **json,
                          char **error);
XE_API int xe_wallet_info(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                          char **json, char **error);
XE_API int xe_wallet_address(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                             int new_address, char **json, char **error);
XE_API int xe_wallet_history(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                             char **json, char **error);
XE_API int xe_wallet_outputs(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                             char **json, char **error);
// request_json: {"outputs": [[txid (hex), index]], "frozen": true to freeze, false to thaw}
XE_API int xe_wallet_freeze(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                            const char *request_json, char **error);
// request_json: {"locks": [{"key", "view_key", "spend_pubkey" (hex), "start_height", "amount"}],
// "outputs": [{"address", "amount"}], "inputs": [[txid (hex), index]], "priority"}; amounts in
// atomic units
// *json: a new funding's planned "fee", "change" and "amount"; for locks funded before, "txid" (empty
// while it's built) and, if a replacement started, "replaces". xe_lock_funding follows its progress.
XE_API int xe_fund_locks(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                         const char *request_json, char **json, char **error);
XE_API int xe_wallet_owns_address(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                                  const char *address, char **json, char **error);
// request_json: {"address", "amount", "subtract_fee", "sweep_all", "priority", "dry_run"}; *json
// holds "send", for xe_wallet_send_status's "parts" until xe_wallet_drop_send, or a dry run's plan
XE_API int xe_wallet_send(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                          const char *request_json, char **json, char **error);
XE_API int xe_wallet_lock_estimate(xe_engine *engine, const unsigned char *wallet,
                                   size_t wallet_len, const char *request_json, char **json,
                                   char **error);
XE_API int xe_wallet_reserve_proof(xe_engine *engine, const unsigned char *wallet,
                                   size_t wallet_len, const char *request_json, char **json,
                                   char **error);
XE_API int xe_check_reserve_proof(xe_engine *engine, const char *request_json, char **json,
                                  char **error);
XE_API int xe_reserve_proof_check(xe_engine *engine, int64_t check, char **json, char **error);
// request_json: {"fee_keys": [{"address", "view_key" (hex)}]}, main addresses, the set installed
XE_API int xe_set_fee_keys(xe_engine *engine, const char *request_json, char **error);
// Payments to the fee keys are scanned for in every block from from_height, until a negative one
XE_API int xe_fee_scan(xe_engine *engine, int64_t from_height, char **error);
// *json: "scanning", "scanned_height", and "payments": [{"address", "txid", "index", "height",
// "amount"}]
XE_API int xe_fee_payments(xe_engine *engine, char **json, char **error);
// request_json: {"txid", "keys": [{"key", "view_key", "spend_pubkey"}]} (hex); *json: "match"
XE_API int xe_start_tx_match(xe_engine *engine, const char *request_json, char **json,
                             char **error);
// *json: "state" checking, done with "outputs": [{"key", "index", "amount"}], or failed with "error"
XE_API int xe_tx_match(xe_engine *engine, int64_t match, char **json, char **error);
XE_API int xe_wallet_send_status(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                                 int64_t send, char **json, char **error);
XE_API int xe_wallet_drop_send(xe_engine *engine, const unsigned char *wallet, size_t wallet_len,
                               int64_t send, char **error);
XE_API int xe_lock_funding(xe_engine *engine, const unsigned char *key, size_t key_len, char **json,
                           char **error);
XE_API int xe_refresh_tip(xe_engine *engine, char **error);
XE_API int xe_status(xe_engine *engine, char **json);
XE_API int xe_rekey(xe_engine *engine, const char *password, size_t password_len, char **error);
// Sets msg[0:8] as smsg::setPow on its default threads: 0 set, 1 bad input, 2 aborted, 3 none
XE_API int xe_smsg_set_pow(unsigned char *msg, size_t msg_len, uint32_t compact_target,
                           const int *abort);
XE_API void xe_free(char *str);

#ifdef __cplusplus
}
#endif
