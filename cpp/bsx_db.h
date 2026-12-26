/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "bsx/event.h"
#include "bsx/swap.h"
#include "bsx/types.h"
#include "coins/primitives.h"
#include "messages_npb.h"
#include "node_scan.h"
#include "schema.h"
#include "util/log.h"
#include "util/mutex.h"
#include "util/time.h"

#include <functional>
#include <map>
#include <vector>

struct sqlite3;
struct sqlite3_stmt;

namespace bsx {

// The restore's birthday, a unix time, kept once per db
static constexpr const char *RESTORE_BIRTHDAY_KEY = "restore_birthday";

class TimeKeeper;

enum class ComparisonTypes {
    EQUAL = 1,
    GT = 2,
    LT = 3,
    GTE = 4,
    LTE = 5,
    // length(column) = value, for a blob that is only set on some rows.
    LENGTH_EQUAL = 6,
    NOT_EQUAL = 7,
    IN = 8,
    NOT_IN = 9,
};

enum class SortTypes {
    ASC = 1,
    DESC = 2,
};

class FilterData {
  public:
    FilterData() {};
    FilterData(const char *col_name, int v)
        : m_column_name(col_name), m_data_type(db::CT_INT), m_int_data(v) {};
    FilterData(const char *col_name, int64_t v)
        : m_column_name(col_name), m_data_type(db::CT_INT64), m_int_data(v) {};
    FilterData(const char *col_name, ComparisonTypes ct, int64_t v)
        : m_column_name(col_name), m_compare_type(ct), m_data_type(db::CT_INT64), m_int_data(v) {};
    FilterData(const char *col_name, const std::vector<unsigned char> &v)
        : m_column_name(col_name), m_data_type(db::CT_BYTES), m_bytes_data(v) {};
    FilterData(const char *col_name, ComparisonTypes ct, std::vector<int64_t> v)
        : m_column_name(col_name), m_compare_type(ct), m_data_type(db::CT_INT64),
          m_int_list(std::move(v)) {};

    std::string m_column_name;
    ComparisonTypes m_compare_type{ComparisonTypes::EQUAL};
    int m_data_type{db::CT_BYTES};
    int64_t m_int_data;
    std::vector<unsigned char> m_bytes_data;
    std::vector<int64_t> m_int_list;
};

class SortData {
  public:
    SortData() {};
    SortData(const char *col_name) : m_column_name(col_name) {};
    SortData(const char *col_name, SortTypes st) : m_column_name(col_name), m_sort_dir(st) {};

    std::string m_column_name;
    SortTypes m_sort_dir{SortTypes::ASC};
};

class QueryOptions {
  public:
    std::vector<FilterData> m_filters;
    std::vector<SortData> m_sorts;
    int64_t m_offset{0};
    int64_t m_limit{0};
};

class FieldData {
  public:
    FieldData() {};
    FieldData(const char *col_name, int v)
        : m_column_name(col_name), m_data_type(db::CT_INT), m_int_data(v) {};
    FieldData(const char *col_name, int64_t v)
        : m_column_name(col_name), m_data_type(db::CT_INT64), m_int_data(v) {};
    FieldData(const char *col_name, const std::vector<unsigned char> &v)
        : m_column_name(col_name), m_data_type(db::CT_BYTES), m_bytes_data(v) {};
    FieldData(const char *col_name, unsigned char *data, size_t data_length)
        : m_column_name(col_name), m_data_type(db::CT_BYTES)
    {
        m_bytes_data.resize(data_length);
        if (data_length) {
            memcpy(m_bytes_data.data(), data, data_length);
        }
    };

    std::string m_column_name;
    int m_data_type{db::CT_BYTES};
    int64_t m_int_data;
    std::vector<unsigned char> m_bytes_data;
};

class Action {
  public:
    int64_t m_action_id{0};
    int m_active_ind{1};
    int64_t m_created_at{0};
    int64_t m_trigger_at{0};
    int m_num_tries{0};
    int m_linked_type{0};
    std::vector<unsigned char> m_linked_id;
    int m_action_type{0};
    std::vector<unsigned char> m_action_data;

    int m_try_result{0}; // Not a DB field
};

class BlockIndexData {
  public:
    int m_block_height{-1};
    std::vector<unsigned char> m_header_data;
    std::vector<unsigned char> m_chain_work;
    int64_t m_block_time{0};
};

class DBCursor {
  public:
    sqlite3_stmt *m_stmt{nullptr};
};

class CaCertInfo {
  public:
    int64_t m_id{0};
    std::string m_label;
    std::string m_host;
    int m_port{0};
};

class SavedAddress {
  public:
    std::string m_address;
    std::string m_label;
    std::string m_source;
    int64_t m_last_used_at{0};
};

class PinnedCertInfo {
  public:
    std::string m_host;
    int m_port{0};
    std::vector<unsigned char> m_fingerprint;
    int64_t m_first_seen{0};
    bool m_can_change{false};
};

// Big-endian, so that blob comparison in sql orders paths numerically.
std::vector<unsigned char> serializeKeyPath(const std::vector<uint32_t> &path);
int deserializeKeyPath(std::vector<uint32_t> &path, const unsigned char *data, size_t len);

class BSXDB : public TimeBase {
  public:
    virtual ~BSXDB() {};

    static const char *sqliteVersion();

    virtual void notifyEvent(const Event &event) {};
    int openDB();
    int closeDB();
    bool isDBOpen() { return m_db; };

    int bindDataVector(sqlite3_stmt *stmt, size_t column_index,
                       const std::vector<unsigned char> &data);
    int bindDataVector(sqlite3_stmt *stmt, const char *column_name,
                       const std::vector<unsigned char> &data);
    int bindInt(sqlite3_stmt *stmt, const char *column_name, int data);
    int bindInt64(sqlite3_stmt *stmt, const char *column_name, int64_t data);
    int bindText(sqlite3_stmt *stmt, const char *column_name, const std::string &data);

    int setBool(sqlite3_stmt *stmt, const char *column_name, bool &data);
    int setDataVector(sqlite3_stmt *stmt, size_t column_index, std::vector<unsigned char> &data);
    int setDataVector(sqlite3_stmt *stmt, const char *column_name,
                      std::vector<unsigned char> &data);
    int setString(sqlite3_stmt *stmt, size_t column_index, std::string &data);
    int setString(sqlite3_stmt *stmt, const char *column_name, std::string &data);
    int setInt(sqlite3_stmt *stmt, const char *column_name, int &data);
    int setInt64(sqlite3_stmt *stmt, const char *column_name, int64_t &data);

    int updateTableData(const char *table_name, const std::vector<FieldData> &field_data,
                        const std::vector<FilterData> &filters);

    int saveSwapRequest(int64_t &rowid, const db::SwapRequestData &data,
                        npb::SwapRequest &swap_request, const std::vector<SwapInput> &swap_inputs);
    int loadSwapRequest(db::SwapRequestData &data,
                        const std::vector<unsigned char> &swap_request_id,
                        const std::vector<std::string> *fields = nullptr);
    int loadSwapRequestOutputs(std::vector<bsx::SwapInput> &swap_inputs,
                               const std::vector<unsigned char> &swap_request_id);
    int loadSwapRequestSwaps(std::vector<std::vector<unsigned char>> &swap_ids,
                             const std::vector<unsigned char> &swap_request_id);
    int removeSwapRequestOutputs(const std::vector<unsigned char> &swap_request_id);
    int updateSwapRequestState(const std::vector<unsigned char> &swap_request_id, int new_state);
    int getExpiredIds(std::vector<RequestId> &request_ids,
                      std::vector<std::vector<unsigned char>> &swap_ids, int64_t now);
    // Open: unexpired and no offer accepted.
    int getOpenRequestIds(std::vector<RequestId> &request_ids, int64_t now);
    int getDeadRequestIds(std::vector<RequestId> &request_ids, int64_t now);
    // unaccepted also counts the swaps not yet in progress: sent, received, accept on its way
    int requestHasActiveSwaps(bool &active, const RequestId &request_id, bool unaccepted = false);
    // Unreleased locks on requests that can still produce a swap.
    int hasOpenRequestLocks(bool &has_locks, int64_t now);
    // ACCEPTED swaps stuck waiting for lock tx a: timed out `timeout` after
    // entering the state, stretched to `long_timeout` when the tx has been
    // seen or when this side signed it (initiating). An initiating swap that
    // has yet to send its signed lock tx a times out `send_timeout` after its
    // lock sigs were sent, or after entering the state.
    int getSwapIdsForAcceptTimeout(std::vector<std::vector<unsigned char>> &swap_ids, int64_t now,
                                   int64_t timeout, int64_t long_timeout, int64_t send_timeout);
    // Pass a swap_request_id to load a single request, else lists all of them.
    int getSwapRequestList(std::vector<SwapRequestInfo> &requests,
                           const std::vector<unsigned char> *swap_request_id = nullptr);

    int saveSwapInfo(int64_t &rowid, const SwapInfo &swap_info);
    int loadSwapInfo(SwapInfo &swap_info, const std::vector<unsigned char> &swap_id,
                     const std::vector<std::string> *fields = nullptr);
    int updateSwapInfo(const SwapInfo &swap_info, const std::vector<std::string> *fields = nullptr);
    int updateSwapState(const std::vector<unsigned char> &swap_id, int new_state);
    int getActiveSwapIds(std::vector<std::vector<unsigned char>> &swap_ids);
    int getSwapList(std::vector<SwapInfo> &swaps);
    int getSwapIdsForReleaseResend(std::vector<std::vector<unsigned char>> &swap_ids,
                                   int64_t cutoff_time);
    int getSwapIdsForSignResend(std::vector<std::vector<unsigned char>> &swap_ids, int64_t now,
                                int64_t cutoff_time, int max_sends);
    int getSwapIdsForEndedResend(std::vector<std::vector<unsigned char>> &swap_ids,
                                 int64_t cutoff_time, int max_sends);
    // The subject, type and event data of the message sent as smsg_id; 2 when none was
    int getSentMessage(std::vector<unsigned char> &subject_id, int &msg_type, int &data,
                       const std::vector<unsigned char> &smsg_id);

    int saveSwapTx(int64_t &rowid, const SwapTx &swap_tx);
    int loadSwapTx(SwapTx &swap_tx, const std::vector<FilterData> &filters,
                   const std::vector<std::string> *fields = nullptr, bool newest = false);
    int listSwapTxs(std::vector<SwapTx> &swap_txs, const std::vector<FilterData> &filters);
    int updateSwapTx(const SwapTx &swap_tx, const std::vector<std::string> *fields = nullptr);

    int getStateInfo(StateData &state_info, int state_ind,
                     const std::vector<std::string> *fields = nullptr);

    int saveKey(const std::vector<unsigned char> &key, const std::vector<unsigned char> &key_hash);
    int loadKey(std::vector<unsigned char> &key, const std::vector<unsigned char> &key_hash);

    // 2 when the host has no pin yet, which is trust on first use rather than a
    // failure.
    int loadPinnedCert(std::vector<unsigned char> &fingerprint, bool &can_change,
                       const std::string &host, uint16_t port) REQUIRES(m_mtx_db);
    int savePinnedCert(const std::string &host, uint16_t port,
                       const std::vector<unsigned char> &fingerprint, int64_t first_seen,
                       bool can_change) REQUIRES(m_mtx_db);

    int saveCaCert(const std::string &label, const std::string &host, uint16_t port,
                   const std::string &pem, int64_t added_at) REQUIRES(m_mtx_db);
    // Anchors for one server: the rows naming it, or the rows naming no server
    // when it has none of its own.
    int loadCaCerts(std::string &pem_out, const std::string &host, uint16_t port)
        REQUIRES(m_mtx_db);
    // By id: several anchors can share a host, and every general one shares the
    // empty host, so a delete keyed on that would take the lot.
    int deleteCaCert(int64_t id) REQUIRES(m_mtx_db);
    int listPinnedCerts(std::vector<PinnedCertInfo> &certs) REQUIRES(m_mtx_db);
    // Most recently used first
    int loadSavedAddresses(std::vector<SavedAddress> &addresses, int coin_type) REQUIRES(m_mtx_db);
    // A label relabels a saved address in place; without one it moves first and keeps its label
    int saveAddress(int coin_type, const std::string &address, const std::string *label)
        REQUIRES(m_mtx_db);
    int deleteSavedAddress(int coin_type, const std::string &address) REQUIRES(m_mtx_db);
    // The list replaces the previous one; a key it drops stays as seen
    int seedListedProviders(const std::vector<KnownProvider> &listed) REQUIRES(m_mtx_db);
    int noteProvider(const std::vector<unsigned char> &key, const std::string &label, int64_t now)
        REQUIRES(m_mtx_db);
    // Returns 2 for a key never seen nor listed
    int loadKnownProvider(KnownProvider &provider, const std::vector<unsigned char> &key)
        REQUIRES(m_mtx_db);
    int loadNodeScan(NodeScan &scan, int coin_type) REQUIRES(m_mtx_db);
    // When the key's scripts could first be paid: the restore birthday, else the seed's, else 0
    int loadKeyBirthday(int64_t &time) REQUIRES(m_mtx_db);
    // Replaces what the coin's scan held
    int saveNodeScan(int coin_type, const NodeScan &scan) REQUIRES(m_mtx_db);
    // By a listed key, or one seen before first_seen_at
    int labelHeldByAnotherKey(bool &held, const std::string &label,
                              const std::vector<unsigned char> &key, int64_t first_seen_at)
        REQUIRES(m_mtx_db);
    int deletePinnedCert(const std::string &host, uint16_t port) REQUIRES(m_mtx_db);
    int listCaCerts(std::vector<CaCertInfo> &certs) REQUIRES(m_mtx_db);

    int loadChainCaches(std::map<int, std::vector<unsigned char>> &caches) REQUIRES(m_mtx_db);
    // An empty cache removes the coin's row.
    int saveChainCache(int coin_type, const std::vector<unsigned char> &data) REQUIRES(m_mtx_db);

    int getDbVersion(int &version) REQUIRES(m_mtx_db);

    int saveDeposit(const DepositInfo &deposit) REQUIRES(m_mtx_db);
    int updateDeposit(const DepositInfo &deposit) REQUIRES(m_mtx_db);
    int loadDeposits(std::vector<DepositInfo> &deposits,
                     const std::vector<FilterData> &filters = {}) REQUIRES(m_mtx_db);
    int saveWalletLock(const WalletLock &lock) REQUIRES(m_mtx_db);
    int loadWalletLocks(std::vector<WalletLock> &locks, const RequestId *request_id,
                        bool unreleased_only) REQUIRES(m_mtx_db);
    int setWalletLockReleased(int coin, const std::vector<unsigned char> &txid, int vout,
                              const RequestId &request_id) REQUIRES(m_mtx_db);

    int saveOffer(const OfferData &offer) REQUIRES(m_mtx_db);
    int loadOffer(OfferData &offer, const std::vector<unsigned char> &offer_id) REQUIRES(m_mtx_db);
    int loadOffers(std::vector<OfferData> &offers, const RequestId &request_id,
                   bool chosen_only = false) REQUIRES(m_mtx_db);
    int setOfferChosen(const std::vector<unsigned char> &offer_id, bool chosen) REQUIRES(m_mtx_db);
    int saveOfferAccept(const OfferData &offer) REQUIRES(m_mtx_db);
    int setOfferRevoked(const std::vector<unsigned char> &offer_id) REQUIRES(m_mtx_db);
    int setOfferRejected(const std::vector<unsigned char> &offer_id) REQUIRES(m_mtx_db);
    // Chosen offers whose accept has gone unanswered.
    int getOfferIdsForAcceptResend(std::vector<std::vector<unsigned char>> &offer_ids, int64_t now,
                                   int64_t cutoff_time, int max_sends) REQUIRES(m_mtx_db);

    // purpose is the BIP43 purpose of the account the path is below
    int saveWalletKey(int coin_type, const std::vector<unsigned char> &key_id,
                      const std::vector<uint32_t> &path, const std::vector<unsigned char> &pubkey,
                      int purpose);
    int loadWalletKey(std::vector<uint32_t> &path, int &purpose, int coin_type,
                      const std::vector<unsigned char> &key_id);
    int getNextWalletKeyIndex(int &key_index, int coin_type, int change, int purpose);

    // Saving an output already stored updates its block and state, never its spend
    int saveWalletOutput(const WalletOutput &output) REQUIRES(m_mtx_db);
    // A view-key wallet's: inserted, or its height, key image and spend updated
    int saveXmrWalletOutput(const XmrWalletOutput &output) REQUIRES(m_mtx_db);
    int loadXmrWalletOutputs(std::vector<XmrWalletOutput> &outputs, int coin_type)
        REQUIRES(m_mtx_db);
    int deleteXmrWalletOutput(int coin_type, const std::vector<unsigned char> &txid, int txout_n)
        REQUIRES(m_mtx_db);
    int setWalletOutputSpent(int coin_type, const std::vector<unsigned char> &txid, int txout_n,
                             const std::vector<unsigned char> &spend_txid) REQUIRES(m_mtx_db);
    int loadUnspentWalletOutputs(std::vector<WalletOutput> &outputs, int coin_type)
        REQUIRES(m_mtx_db);
    int getWalletBalance(WalletBalance &balance, int coin_type) REQUIRES(m_mtx_db);
    int loadWalletOutputs(std::vector<WalletOutput> &outputs, int coin_type) REQUIRES(m_mtx_db);
    // Spent ones included
    int loadWalletOutputsForKey(std::vector<WalletOutput> &outputs, int coin_type,
                                const std::vector<unsigned char> &key_id) REQUIRES(m_mtx_db);
    // Stored as an output's tx or as a spend
    int isWalletTxKnown(bool &known, int coin_type, const std::vector<unsigned char> &txid)
        REQUIRES(m_mtx_db);
    // An empty block_hash and a negative height store none
    int setWalletTxBlock(int coin_type, const std::vector<unsigned char> &txid,
                         const std::vector<unsigned char> &block_hash, int block_height, int state)
        REQUIRES(m_mtx_db);
    // Deletes the tx's outputs and unspends the outputs it spent
    int dropWalletTx(int coin_type, const std::vector<unsigned char> &txid) REQUIRES(m_mtx_db);
    // Confirmed or on the change chain, unspent and not held
    int loadSpendableWalletOutputs(std::vector<WalletOutput> &outputs, int coin_type)
        REQUIRES(m_mtx_db);
    // Returns 2 when one of the outputs is already held, holding none of them
    int saveWalletHolds(const std::vector<WalletHold> &holds) REQUIRES(m_mtx_db);
    // An empty held_for releases every hold on the coin
    int releaseWalletHolds(int &released, int coin_type, const std::vector<unsigned char> &held_for)
        REQUIRES(m_mtx_db);
    int releaseWalletHold(int coin_type, const std::vector<unsigned char> &txid, int txout_n)
        REQUIRES(m_mtx_db);
    int loadWalletHolds(std::vector<WalletHold> &holds, int coin_type) REQUIRES(m_mtx_db);
    int rekeyWalletHolds(int coin_type, const std::vector<unsigned char> &held_for,
                         const std::vector<unsigned char> &new_held_for) REQUIRES(m_mtx_db);
    int saveWalletSend(const WalletSend &send) REQUIRES(m_mtx_db);
    int loadWalletSends(std::vector<WalletSend> &sends, int coin_type) REQUIRES(m_mtx_db);

    int getKVInt(const std::string &key, int64_t &value);
    int setKVInt(const std::string &key, int64_t value);
    int deleteKVInt(const std::string &key);
    int deleteKVString(const std::string &key);
    int getKVString(const std::string &key, std::string &value);
    int setKVString(const std::string &key, const std::string &value);

    int savepoint(const std::string &name);
    int releaseSavepoint(const std::string &name);
    int rollbackToSavepoint(const std::string &name);

    int saveMainExtkey(const std::vector<unsigned char> &encrypted_extkey,
                       const std::vector<unsigned char> &encrypted_mnemonic = {},
                       const std::string &birthday = "");
    int loadMainExtkey(std::vector<unsigned char> &encrypted_extkey);
    int loadMainMnemonic(std::vector<unsigned char> &encrypted_mnemonic, std::string &birthday);
    int updateMainExtkey(const std::vector<unsigned char> &encrypted_extkey,
                         const std::vector<unsigned char> &encrypted_mnemonic);

    int saveSwapKey(const std::vector<unsigned char> &key,
                    const std::vector<unsigned char> &swap_id, int key_type);
    int loadSwapKey(std::vector<unsigned char> &key, const std::vector<unsigned char> &swap_id,
                    int key_type);

    int removeRows(const char *table_name, const std::vector<FilterData> &filters);

    int saveAction(int64_t &rowid, const Action &action);
    int getActions(std::vector<Action> &actions, const std::vector<FilterData> &filters);
    int removeActions(const std::vector<FilterData> &filters);
    int updateAction(const Action &action, const std::vector<std::string> *fields = nullptr);

    int logEvent(const std::vector<unsigned char> &swap_id, Event &new_event);
    int logEvent(const std::vector<unsigned char> &swap_id, int concept_type,
                 const std::vector<unsigned char> &linked_id, int event_type, int event_sub_type,
                 int event_data = 0);

    int logEvent(const std::vector<unsigned char> &swap_id, int event_type,
                 std::string &event_description, int event_sub_type = 0);
    int logEvent(const std::vector<unsigned char> &swap_id, int event_type, int event_sub_type = 0);

    int getEvents(std::vector<Event> &events, const std::vector<FilterData> &filters);
    int countEvents(int64_t &num_events, const std::vector<FilterData> &filters);

    int insertBlockIndex(int coin_type, const BlockIndexData &bi_data);
    int getAnchorHeader(BlockIndexData &bi_data, int coin_type, int max_height);
    int expireBlockIndices(int &num_removed, int coin_type, int below_height, int64_t expired_at);
    int deleteBlockIndicesAbove(int coin_type, int above_height);
    int prepareBlockIndexQuery(DBCursor &cursor, int coin_type,
                               const QueryOptions &query_opts = {});
    int stepBlockIndexQuery(DBCursor &cursor, BlockIndexData &bi_data);
    int closeCursor(DBCursor &cursor);

    int setDebugFlag(int linked_ind, const std::vector<unsigned char> &linked_id, int flag);
    bool haveDebugFlag(const std::vector<unsigned char> &swap_id, int flag);

    std::string m_db_path;
    secure_bytes m_db_key;
    sqlite3 *m_db{nullptr};
    BSX_MUTEX m_mtx_db;

  private:
    int expandFilterColumns(std::string &filter_columns, const std::vector<FilterData> &filters);
    int expandSortColumns(std::string &sort_columns, const std::vector<SortData> &sorts);
    int bindFilterData(sqlite3_stmt *stmt, const std::vector<FilterData> &filters);
    int bindRowData(sqlite3_stmt *stmt, const std::vector<FieldData> &filters);
    int bindSwapInfoData(sqlite3_stmt *stmt, const SwapInfo &swap_info);
    int stepWalletOutputs(const char *sql, const std::function<void(sqlite3_stmt *)> &bind,
                          int *changes = nullptr) REQUIRES(m_mtx_db);
    int queryWalletOutputs(std::vector<WalletOutput> &outputs, const char *filter,
                           const std::function<void(sqlite3_stmt *)> &bind) REQUIRES(m_mtx_db);
};

class Savepoint {
  public:
    Savepoint(BSXDB &db, const char *name);
    ~Savepoint();
    bool isOpen() const { return m_open; }
    int release();
    void rollback();

  private:
    BSXDB &m_db;
    const char *m_name;
    bool m_open{false};
};

} // namespace bsx
