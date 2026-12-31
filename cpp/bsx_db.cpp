/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "bsx_db.h"
#include "bsx/types.h"
#include "coins/registry.h"
#include "contrib/sqlite3.h"
#include "schema.h"
#include "util/log.h"
#include "util/str.h"
#include "util/tinyformat.h"
#include <algorithm>
#include <cinttypes>
#include <cstring>
#include <string>

#include "util/thread.h"

namespace bsx {

const char *BSXDB::sqliteVersion() { return sqlite3_libversion(); }

int BSXDB::openDB()
{
    assert(!isDBOpen());
    sqlite3 *db{nullptr};
    if (0 != db::open_db(&db, m_db_path, m_db_key)) {
        return 1;
    }
    m_db = db;
    return 0;
}

int BSXDB::closeDB()
{
    int rc = sqlite3_close(m_db);
    if (rc != SQLITE_OK) {
        LOGE("closeDB: sqlite3_close failed (%d): %s, thread: %s", rc, sqlite3_errmsg(m_db),
             thread_id_str().c_str());
        return 1;
    }
    m_db = nullptr;
    return 0;
}

int BSXDB::bindDataVector(sqlite3_stmt *stmt, size_t column_index,
                          const std::vector<unsigned char> &data)
{
    return sqlite3_bind_blob(stmt, column_index, data.data(), data.size(), SQLITE_STATIC);
}

int BSXDB::bindDataVector(sqlite3_stmt *stmt, const char *column_name,
                          const std::vector<unsigned char> &data)
{
    int column_index = sqlite3_bind_parameter_index(stmt, column_name);
    if (column_index < 1) {
        return 1;
    }
    return bindDataVector(stmt, column_index, data);
}

int BSXDB::bindInt(sqlite3_stmt *stmt, const char *column_name, int data)
{
    int column_index = sqlite3_bind_parameter_index(stmt, column_name);
    if (column_index < 1) {
        return 1;
    }
    return sqlite3_bind_int(stmt, column_index, data);
}

int BSXDB::bindInt64(sqlite3_stmt *stmt, const char *column_name, int64_t data)
{
    int column_index = sqlite3_bind_parameter_index(stmt, column_name);
    if (column_index < 1) {
        return 1;
    }
    return sqlite3_bind_int64(stmt, column_index, data);
}

int BSXDB::bindText(sqlite3_stmt *stmt, const char *column_name, const std::string &data)
{
    int column_index = sqlite3_bind_parameter_index(stmt, column_name);
    if (column_index < 1) {
        return 1;
    }
    return sqlite3_bind_text(stmt, column_index, data.c_str(), -1, SQLITE_STATIC);
}

int BSXDB::setBool(sqlite3_stmt *stmt, const char *column_name, bool &data)
{
    size_t num_cols = sqlite3_column_count(stmt);
    for (size_t i = 0; i < num_cols; i++) {
        const char *current_name = sqlite3_column_name(stmt, i);
        if (current_name && strcmp(current_name, column_name) == 0) {
            data = sqlite3_column_int(stmt, i);
            return 0;
        }
    }
    return 1;
}

int BSXDB::setDataVector(sqlite3_stmt *stmt, size_t column_index, std::vector<unsigned char> &data)
{
    const void *data_p = sqlite3_column_blob(stmt, column_index);
    size_t data_size = sqlite3_column_bytes(stmt, column_index);
    data.resize(data_size);
    if (data_size > 0) {
        memcpy(data.data(), data_p, data_size);
    }
    return 0;
}

int BSXDB::setDataVector(sqlite3_stmt *stmt, const char *column_name,
                         std::vector<unsigned char> &data)
{
    size_t num_cols = sqlite3_column_count(stmt);
    for (size_t i = 0; i < num_cols; i++) {
        const char *current_name = sqlite3_column_name(stmt, i);
        if (current_name && strcmp(current_name, column_name) == 0) {
            return setDataVector(stmt, i, data);
        }
    }
    return 1;
}

int BSXDB::setString(sqlite3_stmt *stmt, size_t column_index, std::string &data)
{
    const char *str = (const char *)sqlite3_column_text(stmt, column_index);
    data.clear();
    if (str) {
        data = str;
    }
    return 0;
}

int BSXDB::setString(sqlite3_stmt *stmt, const char *column_name, std::string &data)
{
    size_t num_cols = sqlite3_column_count(stmt);
    for (size_t i = 0; i < num_cols; i++) {
        const char *current_name = sqlite3_column_name(stmt, i);
        if (current_name && strcmp(current_name, column_name) == 0) {
            return setString(stmt, i, data);
        }
    }
    return 1;
}

int BSXDB::setInt(sqlite3_stmt *stmt, const char *column_name, int &data)
{
    size_t num_cols = sqlite3_column_count(stmt);
    for (size_t i = 0; i < num_cols; i++) {
        const char *current_name = sqlite3_column_name(stmt, i);
        if (current_name && strcmp(current_name, column_name) == 0) {
            data = sqlite3_column_int(stmt, i);
            return 0;
        }
    }
    return 1;
}

int BSXDB::setInt64(sqlite3_stmt *stmt, const char *column_name, int64_t &data)
{
    size_t num_cols = sqlite3_column_count(stmt);
    for (size_t i = 0; i < num_cols; i++) {
        const char *current_name = sqlite3_column_name(stmt, i);
        if (current_name && strcmp(current_name, column_name) == 0) {
            data = sqlite3_column_int64(stmt, i);
            return 0;
        }
    }
    return 1;
}

int BSXDB::updateTableData(const char *table_name, const std::vector<FieldData> &field_data,
                           const std::vector<FilterData> &filters)
{

    sqlite3_stmt *stmt;

    std::string sql_query = strprintf("UPDATE %s SET ", table_name);

    for (size_t i = 0; i < field_data.size(); i++) {
        const auto &field = field_data[i];
        sql_query += std::string(i ? "," : "") + field.m_column_name + " = :" + field.m_column_name;
    }

    std::string filter_columns;
    if (0 != expandFilterColumns(filter_columns, filters)) {
        LOGE("Failed to expand filter columns");
        return 1;
    }
    sql_query += strprintf(" WHERE 1 = 1 %s", filter_columns);

    int rc = sqlite3_prepare_v2(m_db, sql_query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindFilterData(stmt, filters)) {
        LOGE("Failed to bind filter data");
        sqlite3_finalize(stmt);
        return 1;
    }

    if (0 != bindRowData(stmt, field_data)) {
        LOGE("Failed to bind row data");
        sqlite3_finalize(stmt);
        return 1;
    }

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    return 0;
}

int BSXDB::saveSwapRequest(int64_t &rowid, const db::SwapRequestData &data,
                           npb::SwapRequest &swap_request,
                           const std::vector<bsx::SwapInput> &swap_inputs)
{
    sqlite3_stmt *stmt, *stmt_link;

    const char *sql_insert =
        "INSERT INTO swaprequests (protocol_version, created_at, expire_at, day_key_count, "
        " swap_request_id, state, "
        " coin_from, coin_to, amount_from, min_amount_to, script_to, change_script, spend_all,"
        " fee_rate_from, referrer, min_reputation, min_lock_time)"
        " VALUES (@protocol_version, @created_at, @expire_at, @day_key_count, @swap_request_id, "
        "@state, @coin_from, "
        "@coin_to, @amount_from, @min_amount_to, @script_to, @change_script, @spend_all, "
        "@fee_rate_from, @referrer, @min_reputation, @min_lock_time);";
    int rc = sqlite3_prepare_v2(m_db, sql_insert, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    sqlite3_bind_int(stmt, sqlite3_bind_parameter_index(stmt, "@protocol_version"),
                     data.m_protocol_version);
    sqlite3_bind_int64(stmt, sqlite3_bind_parameter_index(stmt, "@created_at"), data.m_created_at);
    sqlite3_bind_int64(stmt, sqlite3_bind_parameter_index(stmt, "@expire_at"),
                       swap_request.expire_at);
    sqlite3_bind_int(stmt, sqlite3_bind_parameter_index(stmt, "@day_key_count"),
                     data.m_day_key_count);
    sqlite3_bind_blob(stmt, sqlite3_bind_parameter_index(stmt, "@swap_request_id"),
                      data.m_request_id, 28, SQLITE_STATIC);
    sqlite3_bind_int(stmt, sqlite3_bind_parameter_index(stmt, "@state"), data.m_state);
    sqlite3_bind_int(stmt, sqlite3_bind_parameter_index(stmt, "@coin_from"),
                     swap_request.coin_type_from);
    sqlite3_bind_int(stmt, sqlite3_bind_parameter_index(stmt, "@coin_to"),
                     swap_request.coin_type_to);
    sqlite3_bind_int64(stmt, sqlite3_bind_parameter_index(stmt, "@amount_from"),
                       swap_request.amount_from);
    sqlite3_bind_int64(stmt, sqlite3_bind_parameter_index(stmt, "@min_amount_to"),
                       swap_request.min_amount_to);
    sqlite3_bind_blob(stmt, sqlite3_bind_parameter_index(stmt, "@script_to"),
                      data.m_script_to.data(), data.m_script_to.size(), SQLITE_STATIC);
    sqlite3_bind_blob(stmt, sqlite3_bind_parameter_index(stmt, "@change_script"),
                      data.m_change_script.data(), data.m_change_script.size(), SQLITE_STATIC);
    sqlite3_bind_int(stmt, sqlite3_bind_parameter_index(stmt, "@spend_all"),
                     swap_request.spend_all != 0);
    sqlite3_bind_int64(stmt, sqlite3_bind_parameter_index(stmt, "@fee_rate_from"),
                       swap_request.fee_rate_from);
    sqlite3_bind_text(stmt, sqlite3_bind_parameter_index(stmt, "@referrer"),
                      swap_request.referrer.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, sqlite3_bind_parameter_index(stmt, "@min_reputation"),
                     data.m_min_reputation);
    sqlite3_bind_int(stmt, sqlite3_bind_parameter_index(stmt, "@min_lock_time"),
                     data.m_min_lock_time);
    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);

    if (rv != 0) {
        return rv;
    }

    rowid = sqlite3_last_insert_rowid(m_db);
    const char *sql_output = "INSERT INTO outputs (coin_type, txid, n, value, script)"
                             " VALUES (@coin_type, @txid, @n, @value, @script);";
    rc = sqlite3_prepare_v2(m_db, sql_output, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare output statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    const char *sql_link = "INSERT INTO outputlinks (output_id, link_type, "
                           "linked_type, linked_id)"
                           " VALUES ((SELECT last_insert_rowid()), @link_type, "
                           "@linked_type, @linked_id);";
    rc = sqlite3_prepare_v2(m_db, sql_link, -1, &stmt_link, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare link statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    for (const auto &si : swap_inputs) {
        sqlite3_bind_int(stmt, sqlite3_bind_parameter_index(stmt, "@coin_type"),
                         swap_request.coin_type_from);

        sqlite3_bind_blob(stmt, sqlite3_bind_parameter_index(stmt, "@txid"), si.m_outpoint->txid(),
                          32, SQLITE_STATIC);
        sqlite3_bind_int(stmt, sqlite3_bind_parameter_index(stmt, "@n"), si.m_outpoint->vout());
        sqlite3_bind_int64(stmt, sqlite3_bind_parameter_index(stmt, "@value"),
                           si.m_output->value());

        const auto vscript = si.m_output->script();
        sqlite3_bind_blob(stmt, sqlite3_bind_parameter_index(stmt, "@script"), vscript->data(),
                          vscript->size(), SQLITE_STATIC);
        if (sqlite3_step(stmt) != SQLITE_DONE) {
            LOGE("Failed to execute statement: %s", sqlite3_errmsg(m_db));
            rv = 1;
            break;
        }

        sqlite3_bind_int(stmt_link, sqlite3_bind_parameter_index(stmt_link, "@link_type"), 0);
        sqlite3_bind_int(stmt_link, sqlite3_bind_parameter_index(stmt_link, "@linked_type"),
                         Concepts::SWAP_REQUEST);
        sqlite3_bind_int64(stmt_link, sqlite3_bind_parameter_index(stmt_link, "@linked_id"), rowid);

        if (sqlite3_step(stmt_link) != SQLITE_DONE) {
            LOGE("Failed to execute statement: %s", sqlite3_errmsg(m_db));
            rv = 1;
            break;
        }

        sqlite3_reset(stmt);
        sqlite3_reset(stmt_link);
    }

    sqlite3_finalize(stmt);
    sqlite3_finalize(stmt_link);
    return rv;
}

int BSXDB::loadSwapRequest(db::SwapRequestData &data,
                           const std::vector<unsigned char> &swap_request_id,
                           const std::vector<std::string> *fields)
{
    sqlite3_stmt *stmt;
    std::string retrieve_columns;
    if (fields) {
        for (const auto &col_name : *fields) {
            retrieve_columns += std::string(retrieve_columns.size() ? "," : "") + col_name;
        }
    } else {
        const db::Table *swap_info_schema = db::get_table_schema("swaprequests");
        if (!swap_info_schema) {
            LOGE("Failed to get table definition: %s", "swaprequests");
            return 2;
        }
        for (const auto &col : swap_info_schema->m_columns) {
            bool skip = false;
            for (const auto &ignore_column : {"id", "swap_request_id"}) {
                if (strcmp(col.m_name.c_str(), ignore_column) == 0) {
                    skip = true;
                    break;
                }
            }
            if (skip) {
                continue;
            }
            retrieve_columns += std::string(retrieve_columns.size() ? "," : "") + col.m_name;
        }
    }

    std::string sql = strprintf("SELECT %s FROM "
                                " swaprequests WHERE swap_request_id = ?;",
                                retrieve_columns);

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_blob(stmt, 1, swap_request_id.data(), swap_request_id.size(), SQLITE_STATIC);

    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        setInt(stmt, "protocol_version", data.m_protocol_version);
        setInt64(stmt, "created_at", data.m_created_at);
        setInt64(stmt, "expire_at", data.m_expire_at);
        setInt(stmt, "day_key_count", data.m_day_key_count);
        setInt(stmt, "state", data.m_state);
        setDataVector(stmt, "script_to", data.m_script_to);
        setDataVector(stmt, "change_script", data.m_change_script);

        rv = 0;
    } else if (rc == SQLITE_ERROR) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    } else if (rc == SQLITE_DONE) {
        LOGW("No row found.");
        rv = 2;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::removeSwapRequestOutputs(const std::vector<unsigned char> &swap_request_id)
{
    // The outputs go before the links that find them, and both before the
    // swaprequests row they join on.
    const char *statements[] = {
        "DELETE FROM outputs WHERE id IN ("
        " SELECT outputlinks.output_id FROM outputlinks"
        " JOIN swaprequests ON swaprequests.id = outputlinks.linked_id"
        " WHERE outputlinks.linked_type = ? AND swaprequests.swap_request_id = ?);",
        "DELETE FROM outputlinks WHERE id IN ("
        " SELECT outputlinks.id FROM outputlinks"
        " JOIN swaprequests ON swaprequests.id = outputlinks.linked_id"
        " WHERE outputlinks.linked_type = ? AND swaprequests.swap_request_id = ?);",
    };

    for (const char *sql : statements) {
        sqlite3_stmt *stmt;
        int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
        if (rc != SQLITE_OK) {
            LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
            return 1;
        }
        sqlite3_bind_int(stmt, 1, Concepts::SWAP_REQUEST);
        sqlite3_bind_blob(stmt, 2, swap_request_id.data(), swap_request_id.size(), SQLITE_STATIC);
        rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        if (rc != SQLITE_DONE) {
            LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
            return 1;
        }
    }
    return 0;
}

int BSXDB::loadSwapRequestOutputs(std::vector<bsx::SwapInput> &swap_inputs,
                                  const std::vector<unsigned char> &swap_request_id)
{
    sqlite3_stmt *stmt;
    const char *sql_outputs =
        "SELECT coin_type, txid, n, value, script FROM outputs "
        " JOIN outputlinks ON outputs.id = outputlinks.output_id "
        " JOIN swaprequests ON swaprequests.id = outputlinks.linked_id "
        " WHERE outputlinks.linked_type = ? AND swaprequests.swap_request_id = ?;";
    int rc = sqlite3_prepare_v2(m_db, sql_outputs, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    sqlite3_bind_int(stmt, 1, Concepts::SWAP_REQUEST);
    sqlite3_bind_blob(stmt, 2, swap_request_id.data(), swap_request_id.size(), SQLITE_STATIC);

    int rv = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        int coin_type = sqlite3_column_int(stmt, 0);
        auto outpoint = makeOutpoint(coin_type);
        auto output = makeOutput(coin_type);
        if (outpoint && output) {
            const void *txid_data = sqlite3_column_blob(stmt, 1);
            size_t txid_size = sqlite3_column_bytes(stmt, 1);
            if (txid_size != 32) {
                LOGE("Invalid txid size: %zu", txid_size);
                rv = 1;
                break;
            }
            memcpy(outpoint->txid_data(), txid_data, txid_size);
            outpoint->setVout(sqlite3_column_int(stmt, 2));
            output->setValue(sqlite3_column_int64(stmt, 3));
            const void *script_data = sqlite3_column_blob(stmt, 4);
            size_t script_size = sqlite3_column_bytes(stmt, 4);
            std::vector<unsigned char> *script = output->script();
            script->resize(script_size);
            if (script_size) {
                memcpy(script->data(), script_data, script_size);
            }
            SwapInput swap_input;
            swap_input.m_outpoint = outpoint;
            swap_input.m_output = output;
            swap_inputs.push_back(swap_input);
        } else {
            LOGE("No primitives for output coin type: %d", coin_type);
            rv = 1;
            break;
        }
    }
    if (rc != SQLITE_DONE) {
        rv = 1;
        LOGE("Selecting from \"%s\": %s", "outputs", sqlite3_errmsg(m_db));
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadSwapRequestSwaps(std::vector<std::vector<unsigned char>> &swap_ids,
                                const std::vector<unsigned char> &swap_request_id)
{
    sqlite3_stmt *stmt;
    const char *sql_outputs = "SELECT swap_id FROM swapinfo "
                              " WHERE swapinfo.request_id = ?;";
    int rc = sqlite3_prepare_v2(m_db, sql_outputs, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    sqlite3_bind_blob(stmt, 1, swap_request_id.data(), swap_request_id.size(), SQLITE_STATIC);

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const void *swap_id_data = sqlite3_column_blob(stmt, 0);
        size_t swap_id_size = sqlite3_column_bytes(stmt, 0);
        size_t i = swap_ids.size();
        swap_ids.resize(swap_ids.size() + 1);
        swap_ids[i].resize(swap_id_size);
        if (swap_id_size) {
            memcpy(swap_ids[i].data(), swap_id_data, swap_id_size);
        }
    }
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "swapinfo", sqlite3_errmsg(m_db));
    }

    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : 1;
}

int BSXDB::updateSwapRequestState(const std::vector<unsigned char> &swap_request_id, int new_state)
{
    sqlite3_stmt *stmt;

    std::string sql_query =
        "UPDATE swaprequests SET state = @state WHERE swap_request_id = @swap_request_id";
    int rc = sqlite3_prepare_v2(m_db, sql_query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt(stmt, "@state", new_state) ||
        0 != bindDataVector(stmt, "@swap_request_id", swap_request_id)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::getExpiredIds(std::vector<RequestId> &request_ids,
                         std::vector<std::vector<unsigned char>> &swap_ids, int64_t now)
{
    request_ids.clear();
    swap_ids.clear();
    sqlite3_stmt *stmt;

    // A recovery replays a request and its swap long after their expiries
    const char *sql_requests =
        "SELECT swap_request_id FROM swaprequests r"
        " WHERE expire_at > 0 AND expire_at <= @now"
        " AND (state IN (@state_sent, @state_offer_received)"
        "  OR (state = @state_accept_sent AND NOT EXISTS (SELECT 1"
        "   FROM swapinfo s WHERE s.request_id = r.swap_request_id"
        "   AND s.state NOT IN (@swap_received, @swap_rejected, @swap_expired))))"
        " AND NOT EXISTS (SELECT 1 FROM actions a WHERE a.linked_id = r.swap_request_id"
        "  AND a.action_type = @recover_swap);";
    int rc = sqlite3_prepare_v2(m_db, sql_requests, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt64(stmt, "@now", now) ||
        0 != bindInt(stmt, "@state_sent", SwapRequestStates::SENT) ||
        0 != bindInt(stmt, "@state_offer_received", SwapRequestStates::OFFER_RECEIVED) ||
        0 != bindInt(stmt, "@state_accept_sent", SwapRequestStates::ACCEPT_SENT) ||
        0 != bindInt(stmt, "@swap_received", SwapStates::RECEIVED) ||
        0 != bindInt(stmt, "@swap_rejected", SwapStates::REJECTED) ||
        0 != bindInt(stmt, "@swap_expired", SwapStates::EXPIRED) ||
        0 != bindInt(stmt, "@recover_swap", ActionTypes::RECOVER_SWAP)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        RequestId request_id;
        setDataVector(stmt, size_t{0}, request_id);
        request_ids.push_back(std::move(request_id));
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "swaprequests", sqlite3_errmsg(m_db));
        return 1;
    }

    // Only unaccepted offers: a swap at RECEIVING_ACC or beyond is acting on an
    // acceptance and runs to an ending of its own, as in basicswap.
    // An unsigned swap cannot outlive its request, whose coins are freed at its expiry.
    const char *sql_swaps = "SELECT swap_id FROM swapinfo"
                            " WHERE state IN (@state_receiving, @state_received)"
                            " AND ((expire_at > 0 AND expire_at <= @now)"
                            "  OR EXISTS (SELECT 1 FROM swaprequests r"
                            "   WHERE r.swap_request_id = swapinfo.request_id"
                            "   AND r.expire_at > 0 AND r.expire_at <= @now))"
                            " AND NOT EXISTS (SELECT 1 FROM actions a"
                            "  WHERE a.linked_id = swapinfo.request_id"
                            "  AND a.action_type = @recover_swap);";
    rc = sqlite3_prepare_v2(m_db, sql_swaps, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt64(stmt, "@now", now) ||
        0 != bindInt(stmt, "@state_receiving", SwapStates::RECEIVING) ||
        0 != bindInt(stmt, "@state_received", SwapStates::RECEIVED) ||
        0 != bindInt(stmt, "@recover_swap", ActionTypes::RECOVER_SWAP)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        std::vector<unsigned char> swap_id;
        setDataVector(stmt, size_t{0}, swap_id);
        swap_ids.push_back(std::move(swap_id));
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "swapinfo", sqlite3_errmsg(m_db));
        return 1;
    }
    return 0;
}

int BSXDB::getOpenRequestIds(std::vector<RequestId> &request_ids, int64_t now)
{
    request_ids.clear();
    sqlite3_stmt *stmt;

    const char *sql = "SELECT swap_request_id FROM swaprequests"
                      " WHERE expire_at > @now"
                      " AND state IN (@state_sent, @state_offer_received);";
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt64(stmt, "@now", now) ||
        0 != bindInt(stmt, "@state_sent", SwapRequestStates::SENT) ||
        0 != bindInt(stmt, "@state_offer_received", SwapRequestStates::OFFER_RECEIVED)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        RequestId request_id;
        setDataVector(stmt, size_t{0}, request_id);
        request_ids.push_back(std::move(request_id));
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "swaprequests", sqlite3_errmsg(m_db));
        return 1;
    }
    return 0;
}

int BSXDB::getDeadRequestIds(std::vector<RequestId> &request_ids, int64_t now)
{
    request_ids.clear();
    sqlite3_stmt *stmt;

    const char *sql = "SELECT swap_request_id FROM swaprequests r"
                      " WHERE r.expire_at > @now AND r.state = @state_offer_received"
                      " AND NOT EXISTS (SELECT 1 FROM offers o"
                      "  WHERE o.request_id = r.swap_request_id"
                      "  AND o.state = @offer_received AND o.expire_at > @now)"
                      " AND NOT EXISTS (SELECT 1 FROM swapinfo s"
                      "  WHERE s.request_id = r.swap_request_id"
                      "  AND s.state NOT IN (@swap_rejected, @swap_expired));";
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt64(stmt, "@now", now) ||
        0 != bindInt(stmt, "@state_offer_received", SwapRequestStates::OFFER_RECEIVED) ||
        0 != bindInt(stmt, "@offer_received", OfferStates::RECEIVED) ||
        0 != bindInt(stmt, "@swap_rejected", SwapStates::REJECTED) ||
        0 != bindInt(stmt, "@swap_expired", SwapStates::EXPIRED)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        RequestId request_id;
        setDataVector(stmt, size_t{0}, request_id);
        request_ids.push_back(std::move(request_id));
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "swaprequests", sqlite3_errmsg(m_db));
        return 1;
    }
    return 0;
}

int BSXDB::requestHasActiveSwaps(bool &active, const RequestId &request_id, bool unaccepted)
{
    active = false;
    sqlite3_stmt *stmt;

    const char *sql =
        "SELECT COUNT(*) FROM swapinfo WHERE request_id = @request_id"
        " AND (state IN (SELECT state_ind FROM swapstates WHERE in_progress != 0)"
        " OR (@unaccepted AND state IN (@sent, @receiving, @received, @receiving_acc)));";
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindDataVector(stmt, "@request_id", request_id) ||
        0 != bindInt(stmt, "@unaccepted", unaccepted ? 1 : 0) ||
        0 != bindInt(stmt, "@sent", SwapStates::SENT) ||
        0 != bindInt(stmt, "@receiving", SwapStates::RECEIVING) ||
        0 != bindInt(stmt, "@received", SwapStates::RECEIVED) ||
        0 != bindInt(stmt, "@receiving_acc", SwapStates::RECEIVING_ACC)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }
    int rv = 0;
    if ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        active = sqlite3_column_int(stmt, 0) > 0;
    } else {
        LOGE("Selecting from \"%s\": %s", "swapinfo", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::hasOpenRequestLocks(bool &has_locks, int64_t now)
{
    has_locks = false;
    sqlite3_stmt *stmt;

    const char *sql = "SELECT COUNT(*) FROM walletlocks l"
                      " JOIN swaprequests r ON r.swap_request_id = l.request_id"
                      " WHERE l.released = 0 AND r.expire_at > @now"
                      " AND (r.state IN (@state_sent, @state_offer_received)"
                      "  OR (r.state = @state_accept_sent AND NOT EXISTS (SELECT 1"
                      "   FROM swapinfo s WHERE s.request_id = r.swap_request_id"
                      "   AND s.state NOT IN (@swap_received, @swap_rejected, @swap_expired))));";
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt64(stmt, "@now", now) ||
        0 != bindInt(stmt, "@state_sent", SwapRequestStates::SENT) ||
        0 != bindInt(stmt, "@state_offer_received", SwapRequestStates::OFFER_RECEIVED) ||
        0 != bindInt(stmt, "@state_accept_sent", SwapRequestStates::ACCEPT_SENT) ||
        0 != bindInt(stmt, "@swap_received", SwapStates::RECEIVED) ||
        0 != bindInt(stmt, "@swap_rejected", SwapStates::REJECTED) ||
        0 != bindInt(stmt, "@swap_expired", SwapStates::EXPIRED)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }
    int rv = 0;
    if ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        has_locks = sqlite3_column_int(stmt, 0) > 0;
    } else {
        LOGE("Selecting from \"%s\": %s", "walletlocks", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::getSwapIdsForAcceptTimeout(std::vector<std::vector<unsigned char>> &swap_ids,
                                      int64_t now, int64_t timeout, int64_t long_timeout,
                                      int64_t send_timeout)
{
    sqlite3_stmt *stmt;
    // Anchored on the state-change event, not expire_at, so the counterparty's
    // chosen expiry cannot extend it. An initiating swap whose lock tx a has
    // been broadcast never times out here: seen or not, it can still confirm, and
    // only the refund path may end the swap.
    // A swap awaiting lock sigs has nothing on chain, so its expire_at ends it.
    // A led swap holding its own lock tx a unsent ends as its counterparty stops waiting for it,
    // from when its lock sigs were sent; a replayed swap's row holds no lock tx a to send.
    const char *sql_query =
        "SELECT s.swap_id FROM swapinfo s"
        " WHERE (s.state = @awaiting AND s.expire_at <= @now)"
        " OR (s.state = @accepted AND s.initiating != 0"
        " AND EXISTS(SELECT 1 FROM swaptxns t WHERE t.swap_id = s.swap_id AND t.tx_type = @a_lock"
        "  AND t.state < @publishing AND LENGTH(t.tx_data) > 0)"
        " AND COALESCE(NULLIF(s.lock_sigs_at, 0), (SELECT MAX(e.created_at) FROM eventlog e"
        "  WHERE e.swap_id = s.swap_id AND e.event_type = @state_changed"
        "  AND e.event_sub_type = @accepted), s.created_at) <= @now - @send_timeout)"
        " OR (s.state = @accepted"
        " AND NOT (s.initiating != 0 AND EXISTS(SELECT 1 FROM swaptxns t"
        "  WHERE t.swap_id = s.swap_id AND t.tx_type = @a_lock AND t.state >= @publishing))"
        " AND COALESCE((SELECT MAX(e.created_at) FROM eventlog e"
        "  WHERE e.swap_id = s.swap_id AND e.event_type = @state_changed"
        "  AND e.event_sub_type = @accepted), s.created_at)"
        "  <= @now - (CASE"
        "   WHEN EXISTS(SELECT 1 FROM swaptxns t WHERE t.swap_id = s.swap_id"
        "    AND t.tx_type = @a_lock AND t.state >= @in_mempool) THEN @long_timeout"
        "   WHEN s.initiating != 0 THEN @long_timeout"
        "   ELSE @timeout END));";

    int rc = sqlite3_prepare_v2(m_db, sql_query, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt(stmt, "@accepted", SwapStates::ACCEPTED) ||
        0 != bindInt(stmt, "@awaiting", SwapStates::AWAITING_LOCK_SIGS) ||
        0 != bindInt(stmt, "@a_lock", TxTypes::A_LOCK) ||
        0 != bindInt(stmt, "@in_mempool", TxStates::IN_MEMPOOL) ||
        0 != bindInt(stmt, "@publishing", TxStates::PUBLISHING) ||
        0 != bindInt(stmt, "@state_changed", EventLogTypes::STATE_CHANGED) ||
        0 != bindInt64(stmt, "@now", now) || 0 != bindInt64(stmt, "@timeout", timeout) ||
        0 != bindInt64(stmt, "@long_timeout", long_timeout) ||
        0 != bindInt64(stmt, "@send_timeout", send_timeout)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const void *swap_id_data = sqlite3_column_blob(stmt, 0);
        size_t swap_id_size = sqlite3_column_bytes(stmt, 0);
        size_t i = swap_ids.size();
        swap_ids.resize(swap_ids.size() + 1);
        swap_ids[i].resize(swap_id_size);
        if (swap_id_size) {
            memcpy(swap_ids[i].data(), swap_id_data, swap_id_size);
        }
    }
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "swapinfo", sqlite3_errmsg(m_db));
    }
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : 1;
}

int BSXDB::getSwapRequestList(std::vector<SwapRequestInfo> &requests,
                              const std::vector<unsigned char> *swap_request_id)
{
    sqlite3_stmt *stmt;
    std::string sql_query =
        "SELECT protocol_version, swap_request_id, created_at, expire_at, state, coin_from,"
        " coin_to, amount_from, min_amount_to, spend_all, fee_rate_from, referrer,"
        " min_reputation, min_lock_time"
        " FROM swaprequests";
    if (swap_request_id) {
        sql_query += " WHERE swap_request_id = ?";
    } else {
        sql_query += " ORDER BY created_at DESC";
    }

    int rc = sqlite3_prepare_v2(m_db, sql_query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (swap_request_id) {
        sqlite3_bind_blob(stmt, 1, swap_request_id->data(), swap_request_id->size(), SQLITE_STATIC);
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        SwapRequestInfo request_info;
        setInt(stmt, "protocol_version", request_info.m_protocol_version);
        setDataVector(stmt, "swap_request_id", request_info.m_request_id);
        setInt64(stmt, "created_at", request_info.m_created_at);
        setInt64(stmt, "expire_at", request_info.m_expire_at);
        setInt(stmt, "state", request_info.m_state);
        setInt(stmt, "coin_from", request_info.m_coin_from);
        setInt(stmt, "coin_to", request_info.m_coin_to);
        setInt64(stmt, "amount_from", request_info.m_amount_from);
        setInt64(stmt, "min_amount_to", request_info.m_min_amount_to);
        int spend_all = 0;
        setInt(stmt, "spend_all", spend_all);
        request_info.m_spend_all = spend_all != 0;
        setInt64(stmt, "fee_rate_from", request_info.m_fee_rate_from);
        setString(stmt, "referrer", request_info.m_referrer);
        setInt(stmt, "min_reputation", request_info.m_min_reputation);
        setInt(stmt, "min_lock_time", request_info.m_min_lock_time);
        requests.push_back(std::move(request_info));
    }
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "swaprequests", sqlite3_errmsg(m_db));
    }

    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : 1;
}

int BSXDB::saveSwapInfo(int64_t &rowid, const SwapInfo &swap_info)
{
    sqlite3_stmt *stmt;

    std::string insert_columns, insert_values;
    const db::Table *swap_info_schema = db::get_table_schema("swapinfo");
    if (!swap_info_schema) {
        LOGE("Failed to get table definition: %s", "swapinfo");
        return 2;
    }
    for (const auto &col : swap_info_schema->m_columns) {
        if (col.m_name == "id") {
            continue;
        }
        insert_columns += std::string(insert_columns.size() ? "," : "") + col.m_name;
        insert_values += std::string(insert_values.size() ? "," : "") + "@" + col.m_name;
    }

    std::string sql_insert = strprintf("INSERT INTO swapinfo (%s)"
                                       " VALUES (%s) ",
                                       insert_columns, insert_values);
    sql_insert += " ON CONFLICT(swap_id) DO UPDATE SET ";
    size_t upserted_columns{0};
    for (const auto &col : swap_info_schema->m_columns) {
        if (col.m_name == "id" || col.m_name == "swap_id") {
            continue;
        }
        if (upserted_columns) {
            sql_insert += ",";
        }
        sql_insert += col.m_name + "=excluded." + col.m_name;
        upserted_columns++;
    }

    int rc = sqlite3_prepare_v2(m_db, sql_insert.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    bindSwapInfoData(stmt, swap_info);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadSwapInfo(SwapInfo &swap_info, const std::vector<unsigned char> &swap_id,
                        const std::vector<std::string> *fields)
{
    sqlite3_stmt *stmt;

    std::string retrieve_columns;
    if (fields) {
        for (const auto &col_name : *fields) {
            retrieve_columns += std::string(retrieve_columns.size() ? "," : "") + col_name;
        }
    } else {
        const db::Table *swap_info_schema = db::get_table_schema("swapinfo");
        if (!swap_info_schema) {
            LOGE("Failed to get table definition: %s", "swapinfo");
            return 2;
        }
        for (const auto &col : swap_info_schema->m_columns) {
            bool skip = false;
            for (const auto &ignore_column : {"id", "swap_id"}) {
                if (strcmp(col.m_name.c_str(), ignore_column) == 0) {
                    skip = true;
                    break;
                }
            }
            if (skip) {
                continue;
            }
            retrieve_columns += std::string(retrieve_columns.size() ? "," : "") + col.m_name;
        }
    }
    std::string sql = strprintf("SELECT %s FROM swapinfo"
                                " WHERE swap_id = ?",
                                retrieve_columns);

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_blob(stmt, 1, swap_id.data(), swap_id.size(), SQLITE_STATIC);
    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        swap_info.m_swap_id = swap_id;
        setInt(stmt, "protocol_version", swap_info.m_protocol_version);
        setInt64(stmt, "created_at", swap_info.m_created_at);
        setInt(stmt, "day_key_count", swap_info.m_day_key_count);
        setInt64(stmt, "expire_at", swap_info.m_expire_at);
        setDataVector(stmt, "request_id", swap_info.m_request_id);
        setDataVector(stmt, "offer_id", swap_info.m_offer_id);
        setInt(stmt, "state", swap_info.m_state);
        setInt(stmt, "coin_from", swap_info.m_coin_from);
        setInt(stmt, "coin_to", swap_info.m_coin_to);
        setBool(stmt, "initiating", swap_info.m_initiating);
        setBool(stmt, "participating", swap_info.m_participating);
        setInt64(stmt, "amount_from", swap_info.m_amount_from);
        setInt64(stmt, "amount_to", swap_info.m_amount_to);
        setInt64(stmt, "fee_rate_from", swap_info.m_fee_rate_from);
        setInt64(stmt, "fee_rate_to", swap_info.m_fee_rate_to);
        setInt(stmt, "lock_type", swap_info.m_lock_type);
        setInt(stmt, "lock_time_1", swap_info.m_lock_time_1);
        setInt(stmt, "lock_time_2", swap_info.m_lock_time_2);
        setDataVector(stmt, "Kal", swap_info.m_Kal);
        setDataVector(stmt, "Kaf", swap_info.m_Kaf);
        setDataVector(stmt, "Kbl", swap_info.m_Kbl);
        setDataVector(stmt, "Kbf", swap_info.m_Kbf);
        setDataVector(stmt, "Kbl_a", swap_info.m_Kbl_a);
        setDataVector(stmt, "Kbf_a", swap_info.m_Kbf_a);
        setDataVector(stmt, "lock_tx_a", swap_info.m_lock_tx_a);
        setDataVector(stmt, "lock_tx_a_script", swap_info.m_lock_tx_a_script);
        setInt(stmt, "lock_a_txo_n", swap_info.m_lock_a_txo_n);
        setDataVector(stmt, "lock_spend_tx_a", swap_info.m_lock_spend_tx_a);
        setDataVector(stmt, "lock_refund_tx_a", swap_info.m_lock_refund_tx_a);
        setDataVector(stmt, "lock_refund_spend_tx_a", swap_info.m_lock_refund_spend_tx_a);
        setDataVector(stmt, "change_script", swap_info.m_change_script);
        setDataVector(stmt, "script_to", swap_info.m_script_to);
        setDataVector(stmt, "lock_tx_spend_a_vout", swap_info.m_lock_tx_spend_a_vout);
        setDataVector(stmt, "lock_tx_spend_a_sig_f", swap_info.m_lock_tx_spend_a_sig_f);
        setDataVector(stmt, "lock_tx_spend_a_otves_l", swap_info.m_lock_tx_spend_a_otves_l);
        setDataVector(stmt, "lock_tx_refund_a_sig_l", swap_info.m_lock_tx_refund_a_sig_l);
        setDataVector(stmt, "lock_tx_refund_a_sig_f", swap_info.m_lock_tx_refund_a_sig_f);
        setDataVector(stmt, "lock_tx_refund_spend_a_otves_f",
                      swap_info.m_lock_tx_refund_spend_a_otves_f);
        setInt(stmt, "chain_from_height", swap_info.m_chain_from_height);
        setInt(stmt, "chain_to_height", swap_info.m_chain_to_height);
        setDataVector(stmt, "fee_outputs", swap_info.m_fee_outputs);
        setDataVector(stmt, "kal_sig", swap_info.m_kal_sig);
        setDataVector(stmt, "lock_spend_a_fee_outputs", swap_info.m_lock_spend_a_fee_outputs);
        setDataVector(stmt, "lock_spend_b_fee_outputs", swap_info.m_lock_spend_b_fee_outputs);
        setInt64(stmt, "lock_b_scan_height", swap_info.m_lock_b_scan_height);
        setInt64(stmt, "lock_sigs_at", swap_info.m_lock_sigs_at);
        setBool(stmt, "change_as_given", swap_info.m_change_as_given);
        setDataVector(stmt, "bsx_bid_id", swap_info.m_bsx_bid_id);
        setDataVector(stmt, "kbsl_dleag", swap_info.m_kbsl_dleag);
        rv = 0;
    } else if (rc == SQLITE_ERROR) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    } else if (rc == SQLITE_DONE) {
        LOGW("No row found.");
        rv = 2;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::updateSwapInfo(const SwapInfo &swap_info, const std::vector<std::string> *fields)
{
    sqlite3_stmt *stmt;

    std::string sql_query = "UPDATE swapinfo SET ";
    size_t updated_columns{0};
    if (fields) {
        for (const auto &col_name : *fields) {
            if (updated_columns) {
                sql_query += ",";
            }
            sql_query += col_name + "=@" + col_name;
            updated_columns++;
        }
    } else {
        const db::Table *swap_info_schema = db::get_table_schema("swapinfo");
        if (!swap_info_schema) {
            LOGE("Failed to get table definition: %s", "swapinfo");
            return 2;
        }
        for (const auto &col : swap_info_schema->m_columns) {
            if (col.m_name == "id" || col.m_name == "swap_id") {
                continue;
            }
            if (updated_columns) {
                sql_query += ",";
            }
            sql_query += col.m_name + "=@" + col.m_name;
            updated_columns++;
        }
    }

    sql_query += " WHERE swap_id = @swap_id";

    int rc = sqlite3_prepare_v2(m_db, sql_query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    bindSwapInfoData(stmt, swap_info);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::updateSwapState(const std::vector<unsigned char> &swap_id, int new_state)
{
    sqlite3_stmt *stmt;

    std::string sql_query = "UPDATE swapinfo SET state = @state WHERE swap_id = @swap_id";
    int rc = sqlite3_prepare_v2(m_db, sql_query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt(stmt, "@state", new_state) || 0 != bindDataVector(stmt, "@swap_id", swap_id)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::getActiveSwapIds(std::vector<std::vector<unsigned char>> &swap_ids)
{
    sqlite3_stmt *stmt;
    std::string sql_query = "SELECT swap_id FROM swapinfo WHERE swapinfo.state IN ";
    sql_query += " (SELECT state_ind FROM swapstates WHERE in_progress != 0)";

    int rc = sqlite3_prepare_v2(m_db, sql_query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const void *swap_id_data = sqlite3_column_blob(stmt, 0);
        size_t swap_id_size = sqlite3_column_bytes(stmt, 0);
        size_t i = swap_ids.size();
        swap_ids.resize(swap_ids.size() + 1);
        swap_ids[i].resize(swap_id_size);
        if (swap_id_size) {
            memcpy(swap_ids[i].data(), swap_id_data, swap_id_size);
        }
    }
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "swapinfo", sqlite3_errmsg(m_db));
    }

    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : 1;
}

int BSXDB::getSwapList(std::vector<SwapInfo> &swaps)
{
    sqlite3_stmt *stmt;
    std::string sql_query =
        "SELECT swap_id, created_at, state, coin_from, coin_to, amount_from, amount_to,"
        " initiating, participating, request_id, offer_id, lock_spend_a_fee_outputs,"
        " lock_spend_b_fee_outputs"
        " FROM swapinfo ORDER BY created_at DESC";

    int rc = sqlite3_prepare_v2(m_db, sql_query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        SwapInfo swap_info;
        const void *swap_id_data = sqlite3_column_blob(stmt, 0);
        size_t swap_id_size = sqlite3_column_bytes(stmt, 0);
        swap_info.m_swap_id.resize(swap_id_size);
        if (swap_id_size) {
            memcpy(swap_info.m_swap_id.data(), swap_id_data, swap_id_size);
        }
        swap_info.m_created_at = sqlite3_column_int64(stmt, 1);
        swap_info.m_state = sqlite3_column_int(stmt, 2);
        swap_info.m_coin_from = sqlite3_column_int(stmt, 3);
        swap_info.m_coin_to = sqlite3_column_int(stmt, 4);
        swap_info.m_amount_from = sqlite3_column_int64(stmt, 5);
        swap_info.m_amount_to = sqlite3_column_int64(stmt, 6);
        swap_info.m_initiating = sqlite3_column_int(stmt, 7) != 0;
        swap_info.m_participating = sqlite3_column_int(stmt, 8) != 0;
        const void *request_id_data = sqlite3_column_blob(stmt, 9);
        size_t request_id_size = sqlite3_column_bytes(stmt, 9);
        swap_info.m_request_id.resize(request_id_size);
        if (request_id_size) {
            memcpy(swap_info.m_request_id.data(), request_id_data, request_id_size);
        }
        const void *offer_id_data = sqlite3_column_blob(stmt, 10);
        size_t offer_id_size = sqlite3_column_bytes(stmt, 10);
        swap_info.m_offer_id.resize(offer_id_size);
        if (offer_id_size) {
            memcpy(swap_info.m_offer_id.data(), offer_id_data, offer_id_size);
        }
        const void *spend_fees_data = sqlite3_column_blob(stmt, 11);
        size_t spend_fees_size = sqlite3_column_bytes(stmt, 11);
        swap_info.m_lock_spend_a_fee_outputs.resize(spend_fees_size);
        if (spend_fees_size) {
            memcpy(swap_info.m_lock_spend_a_fee_outputs.data(), spend_fees_data, spend_fees_size);
        }
        const void *spend_b_fees_data = sqlite3_column_blob(stmt, 12);
        size_t spend_b_fees_size = sqlite3_column_bytes(stmt, 12);
        swap_info.m_lock_spend_b_fee_outputs.resize(spend_b_fees_size);
        if (spend_b_fees_size) {
            memcpy(swap_info.m_lock_spend_b_fee_outputs.data(), spend_b_fees_data,
                   spend_b_fees_size);
        }
        swaps.push_back(std::move(swap_info));
    }
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "swapinfo", sqlite3_errmsg(m_db));
    }

    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : 1;
}

int BSXDB::getSwapIdsForSignResend(std::vector<std::vector<unsigned char>> &swap_ids, int64_t now,
                                   int64_t cutoff_time, int max_sends)
{
    sqlite3_stmt *stmt;
    // Accepted, unexpired swaps where the last sent SwapSign message event is
    // older than cutoff_time, and fewer than max_sends have gone out.
    // Two proofs of delivery end it: the server's ack, and - when participating,
    // where the counterparty publishes lock tx a and only does so on receiving
    // the accept - that transaction reaching the network.
    std::string sql_query = "SELECT swap_id FROM swapinfo"
                            " WHERE state IN (@state, @awaiting) AND expire_at > @now"
                            " AND COALESCE((SELECT MAX(created_at) FROM eventlog"
                            "  WHERE eventlog.swap_id = swapinfo.swap_id"
                            "  AND event_type = @event_type"
                            "  AND event_sub_type = @event_sub_type), 0) <= @cutoff_time"
                            " AND (SELECT COUNT(*) FROM eventlog"
                            "  WHERE eventlog.swap_id = swapinfo.swap_id"
                            "  AND event_type = @event_type"
                            "  AND event_sub_type = @event_sub_type) < @max_sends"
                            " AND NOT EXISTS (SELECT 1 FROM eventlog"
                            "  WHERE eventlog.swap_id = swapinfo.swap_id"
                            "  AND event_type = @ack_type"
                            "  AND event_sub_type = @event_sub_type)"
                            " AND NOT (swapinfo.participating = 1"
                            "  AND EXISTS (SELECT 1 FROM swaptxns"
                            "   WHERE swaptxns.swap_id = swapinfo.swap_id"
                            "   AND tx_type = @a_lock AND state >= @seen_state))";

    int rc = sqlite3_prepare_v2(m_db, sql_query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    bindInt(stmt, "@state", SwapStates::ACCEPTED);
    bindInt(stmt, "@awaiting", SwapStates::AWAITING_LOCK_SIGS);
    bindInt64(stmt, "@now", now);
    bindInt(stmt, "@event_type", EventLogTypes::SENT_MESSAGE);
    bindInt(stmt, "@event_sub_type", npb::MessageTypes::GLUE_SWAP_SIGN);
    bindInt64(stmt, "@cutoff_time", cutoff_time);
    bindInt(stmt, "@max_sends", max_sends);
    bindInt(stmt, "@ack_type", EventLogTypes::ACK_RECEIVED);
    bindInt(stmt, "@a_lock", TxTypes::A_LOCK);
    bindInt(stmt, "@seen_state", TxStates::IN_MEMPOOL);

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const void *swap_id_data = sqlite3_column_blob(stmt, 0);
        size_t swap_id_size = sqlite3_column_bytes(stmt, 0);
        size_t i = swap_ids.size();
        swap_ids.resize(swap_ids.size() + 1);
        swap_ids[i].resize(swap_id_size);
        if (swap_id_size) {
            memcpy(swap_ids[i].data(), swap_id_data, swap_id_size);
        }
    }
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "swapinfo", sqlite3_errmsg(m_db));
        sqlite3_finalize(stmt);
        return 1;
    }
    sqlite3_finalize(stmt);
    return 0;
}

int BSXDB::getSwapIdsForEndedResend(std::vector<std::vector<unsigned char>> &swap_ids,
                                    int64_t cutoff_time, int max_sends)
{
    sqlite3_stmt *stmt;
    std::string ended_states;
    for (const int64_t state : SwapStates::reportedStates()) {
        ended_states += (ended_states.empty() ? "" : ",") + std::to_string(state);
    }
    // No COALESCE on the last send: a swap never sent one stays unsent
    std::string sql_query = "SELECT swap_id FROM swapinfo WHERE state IN (" + ended_states + ")";
    sql_query += " AND (SELECT MAX(created_at) FROM eventlog"
                 "  WHERE eventlog.swap_id = swapinfo.swap_id"
                 "  AND event_type = @event_type"
                 "  AND event_sub_type = @event_sub_type"
                 "  AND event_data = swapinfo.state) <= @cutoff_time"
                 " AND (SELECT COUNT(*) FROM eventlog"
                 "  WHERE eventlog.swap_id = swapinfo.swap_id"
                 "  AND event_type = @event_type"
                 "  AND event_sub_type = @event_sub_type"
                 "  AND event_data = swapinfo.state) < @max_sends"
                 " AND NOT EXISTS (SELECT 1 FROM eventlog"
                 "  WHERE eventlog.swap_id = swapinfo.swap_id"
                 "  AND event_type = @ack_type"
                 "  AND event_sub_type = @event_sub_type"
                 "  AND event_data = swapinfo.state)";

    int rc = sqlite3_prepare_v2(m_db, sql_query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    bindInt(stmt, "@event_type", EventLogTypes::SENT_MESSAGE);
    bindInt(stmt, "@event_sub_type", npb::MessageTypes::GLUE_SWAP_ENDED);
    bindInt64(stmt, "@cutoff_time", cutoff_time);
    bindInt(stmt, "@max_sends", max_sends);
    bindInt(stmt, "@ack_type", EventLogTypes::ACK_RECEIVED);

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const void *swap_id_data = sqlite3_column_blob(stmt, 0);
        size_t swap_id_size = sqlite3_column_bytes(stmt, 0);
        size_t i = swap_ids.size();
        swap_ids.resize(swap_ids.size() + 1);
        swap_ids[i].resize(swap_id_size);
        if (swap_id_size) {
            memcpy(swap_ids[i].data(), swap_id_data, swap_id_size);
        }
    }
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "swapinfo", sqlite3_errmsg(m_db));
        sqlite3_finalize(stmt);
        return 1;
    }
    sqlite3_finalize(stmt);
    return 0;
}

int BSXDB::getSentMessage(std::vector<unsigned char> &subject_id, int &msg_type, int &data,
                          const std::vector<unsigned char> &smsg_id)
{
    sqlite3_stmt *stmt;
    const char *sql_query = "SELECT swap_id, event_sub_type, event_data FROM eventlog"
                            " WHERE linked_type = @linked_type AND linked_id = @linked_id"
                            " AND event_type = @event_type ORDER BY event_id DESC LIMIT 1";
    int rc = sqlite3_prepare_v2(m_db, sql_query, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt(stmt, "@linked_type", Concepts::MESSAGE) ||
        0 != bindDataVector(stmt, "@linked_id", smsg_id) ||
        0 != bindInt(stmt, "@event_type", EventLogTypes::SENT_MESSAGE)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return 2;
    }
    if (rc != SQLITE_ROW) {
        LOGE("Selecting from \"%s\": %s", "eventlog", sqlite3_errmsg(m_db));
        sqlite3_finalize(stmt);
        return 1;
    }
    const void *subject_data = sqlite3_column_blob(stmt, 0);
    const int subject_size = sqlite3_column_bytes(stmt, 0);
    subject_id.assign((const unsigned char *)subject_data,
                      (const unsigned char *)subject_data + subject_size);
    msg_type = sqlite3_column_int(stmt, 1);
    data = sqlite3_column_int(stmt, 2);
    sqlite3_finalize(stmt);
    return 0;
}

int BSXDB::getOfferIdsForAcceptResend(std::vector<std::vector<unsigned char>> &offer_ids,
                                      int64_t now, int64_t cutoff_time, int max_sends)
{
    sqlite3_stmt *stmt;
    // Chosen, unexpired offers whose last sent accept is older than
    // cutoff_time and which have had fewer than max_sends goes.  Three things
    // end it: the server's ack, the request no longer waiting on the accept,
    // and a swap arriving under that request - the accept can only have gone
    // out for the swap to come back.
    std::string sql_query =
        "SELECT offer_id FROM offers"
        " WHERE chosen = 1 AND expire_at > @now"
        " AND COALESCE((SELECT MAX(created_at) FROM eventlog"
        "  WHERE eventlog.swap_id = offers.offer_id"
        "  AND event_type = @event_type"
        "  AND event_sub_type IN (@private_accept, @bridge_accept)), 0)"
        "  <= @cutoff_time"
        " AND (SELECT COUNT(*) FROM eventlog"
        "  WHERE eventlog.swap_id = offers.offer_id"
        "  AND event_type = @event_type"
        "  AND event_sub_type IN (@private_accept, @bridge_accept)) < @max_sends"
        " AND NOT EXISTS (SELECT 1 FROM eventlog"
        "  WHERE eventlog.swap_id = offers.offer_id"
        "  AND event_type = @ack_type"
        "  AND event_sub_type IN (@private_accept, @bridge_accept))"
        " AND EXISTS (SELECT 1 FROM swaprequests"
        "  WHERE swaprequests.swap_request_id = offers.request_id"
        "  AND swaprequests.state = @state_accept_sent"
        "  AND swaprequests.expire_at > @now)"
        " AND NOT EXISTS (SELECT 1 FROM swapinfo"
        "  WHERE swapinfo.request_id = offers.request_id)";

    int rc = sqlite3_prepare_v2(m_db, sql_query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    bindInt64(stmt, "@now", now);
    bindInt(stmt, "@event_type", EventLogTypes::SENT_MESSAGE);
    bindInt(stmt, "@private_accept", npb::MessageTypes::GLUE_PRIVATE_ACCEPT);
    bindInt(stmt, "@bridge_accept", npb::MessageTypes::GLUE_BRIDGE_ACCEPT);
    bindInt64(stmt, "@cutoff_time", cutoff_time);
    bindInt(stmt, "@max_sends", max_sends);
    bindInt(stmt, "@ack_type", EventLogTypes::ACK_RECEIVED);
    bindInt(stmt, "@state_accept_sent", SwapRequestStates::ACCEPT_SENT);

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const unsigned char *p = (const unsigned char *)sqlite3_column_blob(stmt, 0);
        int len = sqlite3_column_bytes(stmt, 0);
        offer_ids.emplace_back(p, p + (p ? len : 0));
    }
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "offers", sqlite3_errmsg(m_db));
        sqlite3_finalize(stmt);
        return 1;
    }
    sqlite3_finalize(stmt);
    return 0;
}

int BSXDB::getSwapIdsForReleaseResend(std::vector<std::vector<unsigned char>> &swap_ids,
                                      int64_t cutoff_time)
{
    sqlite3_stmt *stmt;
    // Initiating swaps waiting on the lock tx a spend where the last sent
    // SwapRelease message event is missing or older than cutoff_time
    std::string sql_query = "SELECT swap_id FROM swapinfo"
                            " WHERE state = @state AND initiating != 0"
                            " AND COALESCE((SELECT MAX(created_at) FROM eventlog"
                            "  WHERE eventlog.swap_id = swapinfo.swap_id"
                            "  AND event_type = @event_type"
                            "  AND event_sub_type = @event_sub_type), 0) <= @cutoff_time";

    int rc = sqlite3_prepare_v2(m_db, sql_query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    bindInt(stmt, "@state", SwapStates::SCRIPT_COIN_LOCK_RELEASED);
    bindInt(stmt, "@event_type", EventLogTypes::SENT_MESSAGE);
    bindInt(stmt, "@event_sub_type", npb::MessageTypes::GLUE_SWAP_RELEASE);
    bindInt64(stmt, "@cutoff_time", cutoff_time);

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const void *swap_id_data = sqlite3_column_blob(stmt, 0);
        size_t swap_id_size = sqlite3_column_bytes(stmt, 0);
        size_t i = swap_ids.size();
        swap_ids.resize(swap_ids.size() + 1);
        swap_ids[i].resize(swap_id_size);
        if (swap_id_size) {
            memcpy(swap_ids[i].data(), swap_id_data, swap_id_size);
        }
    }
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "swapinfo", sqlite3_errmsg(m_db));
    }

    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : 1;
}

int BSXDB::saveSwapTx(int64_t &rowid, const SwapTx &swap_tx)
{
    sqlite3_stmt *stmt;

    std::string insert_columns, insert_values;
    const db::Table *swap_tx_schema = db::get_table_schema("swaptxns");
    if (!swap_tx_schema) {
        LOGE("Failed to get table definition: %s", "swaptxns");
        return 2;
    }
    for (const auto &col : swap_tx_schema->m_columns) {
        if (col.m_name == "id") {
            continue;
        }
        insert_columns += std::string(insert_columns.size() ? "," : "") + col.m_name;
        insert_values += std::string(insert_values.size() ? "," : "") + "@" + col.m_name;
    }

    std::string sql_insert = strprintf("INSERT INTO swaptxns (%s)"
                                       " VALUES (%s) ",
                                       insert_columns, insert_values);
    sql_insert += " ON CONFLICT(txid) DO UPDATE SET ";
    size_t upserted_columns{0};
    for (const auto &col : swap_tx_schema->m_columns) {
        if (col.m_name == "id" || col.m_name == "txid") {
            continue;
        }
        if (upserted_columns) {
            sql_insert += ",";
        }
        sql_insert += col.m_name + "=excluded." + col.m_name;
        upserted_columns++;
    }

    int rc = sqlite3_prepare_v2(m_db, sql_insert.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    bindDataVector(stmt, "@swap_id", swap_tx.m_swap_id);
    bindInt(stmt, "@coin_type", swap_tx.m_coin_type);
    bindInt(stmt, "@tx_type", swap_tx.m_tx_type);
    bindInt(stmt, "@state", swap_tx.m_state);
    bindDataVector(stmt, "@txid", swap_tx.m_txid);
    bindInt(stmt, "@txout_n", swap_tx.m_txout_n);
    bindInt64(stmt, "@txout_value", swap_tx.m_txout_value);
    bindDataVector(stmt, "@txout_script", swap_tx.m_txout_script);
    bindDataVector(stmt, "@tx_data", swap_tx.m_tx_data);
    bindDataVector(stmt, "@block_hash", swap_tx.m_block_hash);
    bindInt(stmt, "@block_height", swap_tx.m_block_height);
    bindInt64(stmt, "@block_time", swap_tx.m_block_time);
    bindDataVector(stmt, "@merkle_hash", swap_tx.m_merkle_hash);
    bindDataVector(stmt, "@spend_txid", swap_tx.m_spend_txid);
    bindInt(stmt, "@spend_n", swap_tx.m_spend_n);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);

    return rv;
}

int BSXDB::loadSwapTx(SwapTx &swap_tx, const std::vector<FilterData> &filters,
                      const std::vector<std::string> *fields, bool newest)
{
    sqlite3_stmt *stmt;
    std::string retrieve_columns, filter_columns;
    if (fields) {
        for (const auto &col_name : *fields) {
            retrieve_columns += std::string(retrieve_columns.size() ? "," : "") + col_name;
        }
    } else {
        const db::Table *swap_tx_schema = db::get_table_schema("swaptxns");
        if (!swap_tx_schema) {
            LOGE("Failed to get table definition: %s", "swaptxns");
            return 2;
        }
        for (const auto &col : swap_tx_schema->m_columns) {
            retrieve_columns += std::string(retrieve_columns.size() ? "," : "") + col.m_name;
        }
    }

    if (0 != expandFilterColumns(filter_columns, filters)) {
        LOGE("Failed to expand filter columns");
        return 1;
    }

    std::string sql =
        strprintf("SELECT %s FROM swaptxns"
                  " WHERE 1 = 1 %s%s",
                  retrieve_columns, filter_columns, newest ? " ORDER BY id DESC" : "");

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindFilterData(stmt, filters)) {
        LOGE("Failed to bind filter data");
        sqlite3_finalize(stmt);
        return 1;
    }
    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        setDataVector(stmt, "swap_id", swap_tx.m_swap_id);
        setInt(stmt, "coin_type", swap_tx.m_coin_type);
        setInt(stmt, "tx_type", swap_tx.m_tx_type);
        setInt(stmt, "state", swap_tx.m_state);
        setDataVector(stmt, "txid", swap_tx.m_txid);
        setInt(stmt, "txout_n", swap_tx.m_txout_n);
        setInt64(stmt, "txout_value", swap_tx.m_txout_value);
        setDataVector(stmt, "txout_script", swap_tx.m_txout_script);
        setDataVector(stmt, "tx_data", swap_tx.m_tx_data);
        setDataVector(stmt, "block_hash", swap_tx.m_block_hash);
        setInt(stmt, "block_height", swap_tx.m_block_height);
        setInt64(stmt, "block_time", swap_tx.m_block_time);
        setDataVector(stmt, "merkle_hash", swap_tx.m_merkle_hash);
        setDataVector(stmt, "spend_txid", swap_tx.m_spend_txid);
        setInt(stmt, "spend_n", swap_tx.m_spend_n);
        rv = 0;
    } else if (rc == SQLITE_ERROR) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    } else if (rc == SQLITE_DONE) {
        LOGW("No row found.");
        rv = 2;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::listSwapTxs(std::vector<SwapTx> &swap_txs, const std::vector<FilterData> &filters)
{
    sqlite3_stmt *stmt;

    std::string filter_columns;
    if (0 != expandFilterColumns(filter_columns, filters)) {
        LOGE("Failed to expand filter columns");
        return 1;
    }

    std::string sql = strprintf("SELECT coin_type, tx_type, txid, block_height, state FROM swaptxns"
                                " WHERE 1 = 1 %s ORDER BY tx_type ASC",
                                filter_columns);

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindFilterData(stmt, filters)) {
        LOGE("Failed to bind filter data");
        sqlite3_finalize(stmt);
        return 1;
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        SwapTx swap_tx;
        swap_tx.m_coin_type = sqlite3_column_int(stmt, 0);
        swap_tx.m_tx_type = sqlite3_column_int(stmt, 1);
        setDataVector(stmt, 2, swap_tx.m_txid);
        swap_tx.m_block_height =
            sqlite3_column_type(stmt, 3) == SQLITE_NULL ? -1 : sqlite3_column_int(stmt, 3);
        swap_tx.m_state = sqlite3_column_int(stmt, 4);
        swap_txs.push_back(std::move(swap_tx));
    }
    const int rv = rc == SQLITE_DONE ? 0 : 1;
    if (rv != 0) {
        LOGE("Selecting from \"%s\": %s", "swaptxns", sqlite3_errmsg(m_db));
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::updateSwapTx(const SwapTx &swap_tx, const std::vector<std::string> *fields)
{
    sqlite3_stmt *stmt;

    if (swap_tx.m_txid.size() < 1) {
        LOGE("updateSwapTx swap_tx txid must be set");
        return 1;
    }

    std::string sql_query = "UPDATE swaptxns SET ";
    size_t updated_columns{0};
    if (fields) {
        for (const auto &col_name : *fields) {
            if (updated_columns) {
                sql_query += ",";
            }
            sql_query += col_name + "=@" + col_name;
            updated_columns++;
        }
    } else {
        const db::Table *swap_info_schema = db::get_table_schema("swaptxns");
        if (!swap_info_schema) {
            LOGE("Failed to get table definition: %s", "swaptxns");
            return 2;
        }
        for (const auto &col : swap_info_schema->m_columns) {
            if (col.m_name == "id" || col.m_name == "txid") {
                continue;
            }
            if (updated_columns) {
                sql_query += ",";
            }
            sql_query += col.m_name + "=@" + col.m_name;
            updated_columns++;
        }
    }

    sql_query += " WHERE txid = @txid";

    int rc = sqlite3_prepare_v2(m_db, sql_query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    bindDataVector(stmt, "@swap_id", swap_tx.m_swap_id);
    bindInt(stmt, "@coin_type", swap_tx.m_coin_type);
    bindInt(stmt, "@tx_type", swap_tx.m_tx_type);
    bindInt(stmt, "@state", swap_tx.m_state);
    bindDataVector(stmt, "@txid", swap_tx.m_txid);
    bindInt(stmt, "@txout_n", swap_tx.m_txout_n);
    bindInt64(stmt, "@txout_value", swap_tx.m_txout_value);
    bindDataVector(stmt, "@txout_script", swap_tx.m_txout_script);
    bindDataVector(stmt, "@tx_data", swap_tx.m_tx_data);
    bindDataVector(stmt, "@block_hash", swap_tx.m_block_hash);
    bindInt(stmt, "@block_height", swap_tx.m_block_height);
    bindInt64(stmt, "@block_time", swap_tx.m_block_time);
    bindDataVector(stmt, "@merkle_hash", swap_tx.m_merkle_hash);
    bindDataVector(stmt, "@spend_txid", swap_tx.m_spend_txid);
    bindInt(stmt, "@spend_n", swap_tx.m_spend_n);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::getStateInfo(StateData &state_info, int state_ind,
                        const std::vector<std::string> *fields)
{
    sqlite3_stmt *stmt;

    std::string retrieve_columns;
    if (fields) {
        for (const auto &col_name : *fields) {
            retrieve_columns += std::string(retrieve_columns.size() ? "," : "") + col_name;
        }
    } else {
        const db::Table *swap_info_schema = db::get_table_schema("swapstates");
        if (!swap_info_schema) {
            LOGE("Failed to get table definition: %s", "swapstates");
            return 2;
        }
        for (const auto &col : swap_info_schema->m_columns) {
            bool skip = false;
            for (const auto &ignore_column : {"id", "state_ind"}) {
                if (strcmp(col.m_name.c_str(), ignore_column) == 0) {
                    skip = true;
                    break;
                }
            }
            if (skip) {
                continue;
            }
            retrieve_columns += std::string(retrieve_columns.size() ? "," : "") + col.m_name;
        }
    }
    std::string sql = strprintf("SELECT %s FROM swapstates"
                                " WHERE state_ind = ?",
                                retrieve_columns);

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_int(stmt, 1, state_ind);

    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        state_info.m_state_ind = state_ind;

        setString(stmt, "label", state_info.m_label);
        setString(stmt, "note", state_info.m_note);
        setBool(stmt, "in_progress", state_info.m_in_progress);
        setBool(stmt, "in_error", state_info.m_in_error);
        setBool(stmt, "swap_failed", state_info.m_swap_failed);
        setBool(stmt, "swap_ended", state_info.m_swap_ended);
        setBool(stmt, "can_accept", state_info.m_can_accept);
        setBool(stmt, "can_expire", state_info.m_can_expire);
        setBool(stmt, "can_timeout", state_info.m_can_timeout);

        rv = 0;
    } else if (rc == SQLITE_ERROR) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    } else if (rc == SQLITE_DONE) {
        LOGW("No row found.");
        rv = 2;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::saveKey(const std::vector<unsigned char> &key,
                   const std::vector<unsigned char> &key_hash)
{
    sqlite3_stmt *stmt;

    const char *sql = "INSERT INTO debug_keys (key_hash, key)"
                      " VALUES (@key_hash, @key);";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindDataVector(stmt, "@key_hash", key_hash) ||
        0 != bindDataVector(stmt, "@key", key)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadKey(std::vector<unsigned char> &key, const std::vector<unsigned char> &key_hash)
{
    sqlite3_stmt *stmt;

    const char *sql = "SELECT key FROM debug_keys"
                      " WHERE key_hash = ?";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_blob(stmt, 1, key_hash.data(), key_hash.size(), SQLITE_STATIC);
    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        const void *key_data = sqlite3_column_blob(stmt, 0);
        size_t key_size = sqlite3_column_bytes(stmt, 0);
        if (key_size != 32) {
            LOGE("Invalid key size: %zu", key_size);
            rv = 1;
        } else {
            key.resize(key_size);
            memcpy(key.data(), key_data, key_size);
            rv = 0;
        }
    } else if (rc == SQLITE_ERROR) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    } else if (rc == SQLITE_DONE) {
        LOGW("No row found.");
        rv = 2;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadPinnedCert(std::vector<unsigned char> &fingerprint, bool &can_change,
                          const std::string &host, uint16_t port)
{
    sqlite3_stmt *stmt;
    const char *sql = "SELECT fingerprint, can_change FROM pinned_certs"
                      " WHERE host = @host AND port = @port";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindText(stmt, "@host", host) || 0 != bindInt(stmt, "@port", port)) {
        sqlite3_finalize(stmt);
        return 1;
    }

    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        setDataVector(stmt, "fingerprint", fingerprint);
        setBool(stmt, "can_change", can_change);
        rv = 0;
    } else if (rc == SQLITE_ERROR) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    } else if (rc == SQLITE_DONE) {
        rv = 2;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::savePinnedCert(const std::string &host, uint16_t port,
                          const std::vector<unsigned char> &fingerprint, int64_t first_seen,
                          bool can_change)
{
    sqlite3_stmt *stmt;
    const char *sql = "INSERT INTO pinned_certs (host, port, fingerprint, first_seen, can_change)"
                      " VALUES (@host, @port, @fingerprint, @first_seen, @can_change)"
                      " ON CONFLICT(host, port) DO UPDATE SET fingerprint = excluded.fingerprint,"
                      " first_seen = excluded.first_seen, can_change = excluded.can_change";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindText(stmt, "@host", host) || 0 != bindInt(stmt, "@port", port) ||
        0 != bindDataVector(stmt, "@fingerprint", fingerprint) ||
        0 != bindInt64(stmt, "@first_seen", first_seen) ||
        0 != bindInt(stmt, "@can_change", can_change ? 1 : 0)) {
        sqlite3_finalize(stmt);
        return 1;
    }

    int rv = 0;
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::saveCaCert(const std::string &label, const std::string &host, uint16_t port,
                      const std::string &pem, int64_t added_at)
{
    sqlite3_stmt *stmt;
    const char *sql = "INSERT INTO ca_certs (label, host, port, pem, added_at)"
                      " VALUES (@label, @host, @port, @pem, @added_at)";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindText(stmt, "@label", label) || 0 != bindText(stmt, "@host", host) ||
        0 != bindInt(stmt, "@port", port) || 0 != bindText(stmt, "@pem", pem) ||
        0 != bindInt64(stmt, "@added_at", added_at)) {
        sqlite3_finalize(stmt);
        return 1;
    }

    int rv = 0;
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadCaCerts(std::string &pem_out, const std::string &host, uint16_t port)
{
    // Rows naming this server replace the general ones rather than adding to
    // them: supplying a certificate for a server is meant to narrow what may
    // vouch for it, and a union would leave every other anchor in place.
    const char *sql_scoped = "SELECT pem FROM ca_certs WHERE host = @host AND port = @port";
    const char *sql_global = "SELECT pem FROM ca_certs WHERE host = ''";

    for (const char *sql : {sql_scoped, sql_global}) {
        sqlite3_stmt *stmt;
        int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
        if (rc != SQLITE_OK) {
            LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
            return 1;
        }
        if (sql == sql_scoped &&
            (0 != bindText(stmt, "@host", host) || 0 != bindInt(stmt, "@port", port))) {
            sqlite3_finalize(stmt);
            return 1;
        }

        std::string found;
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            std::string pem;
            setString(stmt, "pem", pem);
            found += pem;
            if (!found.empty() && found.back() != '\n') {
                found += '\n';
            }
        }
        const bool failed = (rc != SQLITE_DONE);
        if (failed) {
            LOGE("Error from select: %s", sqlite3_errmsg(m_db));
        }
        sqlite3_finalize(stmt);
        if (failed) {
            return 1;
        }
        if (!found.empty()) {
            pem_out = found;
            return 0;
        }
    }
    return 2;
}

int BSXDB::deleteCaCert(int64_t id)
{
    sqlite3_stmt *stmt;
    const char *sql = "DELETE FROM ca_certs WHERE id = @id";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt64(stmt, "@id", id)) {
        sqlite3_finalize(stmt);
        return 1;
    }

    int rv = 0;
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    if (0 == rv && 0 == sqlite3_changes(m_db)) {
        return 2;
    }
    return rv;
}

int BSXDB::listCaCerts(std::vector<CaCertInfo> &certs)
{
    sqlite3_stmt *stmt;
    // Without the pem: a listing is for choosing which to remove, and the
    // certificates are kilobytes each.
    const char *sql = "SELECT id, label, host, port FROM ca_certs ORDER BY id";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        CaCertInfo info;
        setInt64(stmt, "id", info.m_id);
        setString(stmt, "label", info.m_label);
        setString(stmt, "host", info.m_host);
        setInt(stmt, "port", info.m_port);
        certs.push_back(info);
    }
    const bool failed = (rc != SQLITE_DONE);
    if (failed) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    }
    sqlite3_finalize(stmt);
    return failed ? 1 : 0;
}

int BSXDB::listPinnedCerts(std::vector<PinnedCertInfo> &certs)
{
    sqlite3_stmt *stmt;
    const char *sql = "SELECT host, port, fingerprint, first_seen, can_change FROM pinned_certs"
                      " ORDER BY host, port";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        PinnedCertInfo info;
        setString(stmt, "host", info.m_host);
        setInt(stmt, "port", info.m_port);
        setDataVector(stmt, "fingerprint", info.m_fingerprint);
        setInt64(stmt, "first_seen", info.m_first_seen);
        setBool(stmt, "can_change", info.m_can_change);
        certs.push_back(info);
    }
    const bool failed = (rc != SQLITE_DONE);
    if (failed) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    }
    sqlite3_finalize(stmt);
    return failed ? 1 : 0;
}

static constexpr int SAVED_ADDRESSES_PER_COIN = 20;

int BSXDB::loadSavedAddresses(std::vector<SavedAddress> &addresses, int coin_type)
{
    sqlite3_stmt *stmt;
    const char *sql = "SELECT address, label, source, last_used_at FROM saved_addresses"
                      " WHERE coin_type = @coin_type ORDER BY last_used_at DESC, id DESC";
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt(stmt, "@coin_type", coin_type)) {
        sqlite3_finalize(stmt);
        return 1;
    }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        SavedAddress saved;
        setString(stmt, "address", saved.m_address);
        setString(stmt, "label", saved.m_label);
        setString(stmt, "source", saved.m_source);
        setInt64(stmt, "last_used_at", saved.m_last_used_at);
        addresses.push_back(saved);
    }
    const bool failed = (rc != SQLITE_DONE);
    if (failed) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    }
    sqlite3_finalize(stmt);
    return failed ? 1 : 0;
}

int BSXDB::saveAddress(int coin_type, const std::string &address, const std::string *label)
{
    if (address.empty()) {
        return 1;
    }
    std::vector<SavedAddress> saved;
    if (0 != loadSavedAddresses(saved, coin_type)) {
        return 1;
    }
    auto previous = std::find_if(saved.begin(), saved.end(), [&](const SavedAddress &entry) {
        return entry.m_address == address;
    });
    const bool relabel = previous != saved.end() && label;
    const std::string kept_label = label                     ? *label
                                   : previous != saved.end() ? previous->m_label
                                                             : "";
    // Deleted and inserted again rather than updated, so a new id orders it first within a second
    const char *statements[] = {
        relabel ? "UPDATE saved_addresses SET label = @label"
                  " WHERE coin_type = @coin_type AND address = @address"
                : "DELETE FROM saved_addresses WHERE coin_type = @coin_type AND address = @address",
        relabel ? nullptr
                : "INSERT INTO saved_addresses (coin_type, address, label, source, last_used_at)"
                  " VALUES (@coin_type, @address, @label, 'external', @last_used_at)",
        relabel ? nullptr
                : "DELETE FROM saved_addresses WHERE coin_type = @coin_type AND id NOT IN"
                  " (SELECT id FROM saved_addresses WHERE coin_type = @coin_type"
                  " ORDER BY last_used_at DESC, id DESC LIMIT @keep)",
    };
    Savepoint step(*this, "save_address");
    if (!step.isOpen()) {
        return 1;
    }
    for (const char *sql : statements) {
        if (!sql) {
            continue;
        }
        sqlite3_stmt *stmt;
        if (SQLITE_OK != sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0)) {
            LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
            return 1;
        }
        const bool bound = 0 == bindInt(stmt, "@coin_type", coin_type) &&
                           (!sqlite3_bind_parameter_index(stmt, "@address") ||
                            0 == bindText(stmt, "@address", address)) &&
                           (!sqlite3_bind_parameter_index(stmt, "@label") ||
                            0 == bindText(stmt, "@label", kept_label)) &&
                           (!sqlite3_bind_parameter_index(stmt, "@last_used_at") ||
                            0 == bindInt64(stmt, "@last_used_at", getTime())) &&
                           (!sqlite3_bind_parameter_index(stmt, "@keep") ||
                            0 == bindInt(stmt, "@keep", SAVED_ADDRESSES_PER_COIN));
        const bool done = bound && sqlite3_step(stmt) == SQLITE_DONE;
        if (!done) {
            LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        }
        sqlite3_finalize(stmt);
        if (!done) {
            return 1;
        }
    }
    return step.release();
}

int BSXDB::seedListedProviders(const std::vector<KnownProvider> &listed)
{
    Savepoint step(*this, "seed_listed_providers");
    if (!step.isOpen()) {
        return 1;
    }
    if (SQLITE_OK != sqlite3_exec(m_db, "UPDATE known_providers SET listed = 0", 0, 0, 0)) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    const char *sql = "INSERT INTO known_providers (provider_key, label, listed, first_seen_at,"
                      " last_seen_at) VALUES (@key, @label, 1, 0, 0) ON CONFLICT(provider_key)"
                      " DO UPDATE SET label = excluded.label, listed = 1";
    for (const auto &provider : listed) {
        sqlite3_stmt *stmt;
        if (SQLITE_OK != sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0)) {
            LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
            return 1;
        }
        const bool done = 0 == bindDataVector(stmt, "@key", provider.m_key) &&
                          0 == bindText(stmt, "@label", provider.m_label) &&
                          sqlite3_step(stmt) == SQLITE_DONE;
        if (!done) {
            LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        }
        sqlite3_finalize(stmt);
        if (!done) {
            return 1;
        }
    }
    return step.release();
}

int BSXDB::noteProvider(const std::vector<unsigned char> &key, const std::string &label,
                        int64_t now)
{
    sqlite3_stmt *stmt;
    const char *sql =
        "INSERT INTO known_providers (provider_key, label, listed, first_seen_at, last_seen_at)"
        " VALUES (@key, @label, 0, @now, @now) ON CONFLICT(provider_key) DO UPDATE SET"
        " last_seen_at = excluded.last_seen_at,"
        // An unlisted key's first_seen_at counts from its current label
        " first_seen_at = CASE WHEN first_seen_at = 0 OR (listed = 0 AND label != excluded.label)"
        " THEN excluded.first_seen_at ELSE first_seen_at END,"
        // A listed key keeps the list's label, which the seed puts back at every start
        " label = CASE WHEN listed = 0 THEN excluded.label ELSE label END";
    if (SQLITE_OK != sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0)) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    const bool done = 0 == bindDataVector(stmt, "@key", key) &&
                      0 == bindText(stmt, "@label", label) && 0 == bindInt64(stmt, "@now", now) &&
                      sqlite3_step(stmt) == SQLITE_DONE;
    if (!done) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
    }
    sqlite3_finalize(stmt);
    return done ? 0 : 1;
}

int BSXDB::loadNodeScan(NodeScan &scan, int coin_type)
{
    scan = NodeScan();
    const auto each = [&](const char *sql, const std::function<void(sqlite3_stmt *)> &row) {
        sqlite3_stmt *stmt;
        if (SQLITE_OK != sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0)) {
            LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
            return 1;
        }
        if (0 != bindInt(stmt, "@coin_type", coin_type)) {
            sqlite3_finalize(stmt);
            return 1;
        }
        int rc;
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            row(stmt);
        }
        sqlite3_finalize(stmt);
        if (rc != SQLITE_DONE) {
            LOGE("Selecting the node scan: %s", sqlite3_errmsg(m_db));
            return 1;
        }
        return 0;
    };
    const auto hexOf = [&](sqlite3_stmt *stmt, size_t column) {
        std::vector<unsigned char> bytes;
        setDataVector(stmt, column, bytes);
        return hex_str(bytes);
    };
    if (0 != each("SELECT block_height, block_hash FROM node_scan_blocks"
                  " WHERE coin_type = @coin_type",
                  [&](sqlite3_stmt *stmt) {
                      scan.m_block_hashes[sqlite3_column_int(stmt, 0)] = hexOf(stmt, 1);
                  }) ||
        0 != each("SELECT script, since, from_height FROM node_scan_watches"
                  " WHERE coin_type = @coin_type",
                  [&](sqlite3_stmt *stmt) {
                      std::vector<unsigned char> script;
                      setDataVector(stmt, size_t{0}, script);
                      scan.m_watches[script] = NodeScan::Watch{sqlite3_column_int64(stmt, 1),
                                                               sqlite3_column_int(stmt, 2)};
                  }) ||
        0 != each("SELECT txid, txout_n, script, value, block_height, spent_by, spent_height"
                  " FROM node_scan_outputs WHERE coin_type = @coin_type",
                  [&](sqlite3_stmt *stmt) {
                      NodeScan::Output output;
                      output.m_txid = hexOf(stmt, 0);
                      output.m_n = sqlite3_column_int(stmt, 1);
                      setDataVector(stmt, size_t{2}, output.m_script);
                      output.m_value = sqlite3_column_int64(stmt, 3);
                      output.m_height = sqlite3_column_int(stmt, 4);
                      output.m_spent_by = hexOf(stmt, 5);
                      output.m_spent_height = sqlite3_column_int(stmt, 6);
                      scan.m_outputs.push_back(std::move(output));
                  })) {
        scan = NodeScan();
        return 1;
    }
    return 0;
}

int BSXDB::loadKeyBirthday(int64_t &time)
{
    time = 0;
    const int rv = getKVInt(RESTORE_BIRTHDAY_KEY, time);
    if (rv == 0) {
        return 0;
    }
    if (rv != 2) {
        return 1;
    }
    std::vector<unsigned char> mnemonic;
    std::string birthday;
    if (0 == loadMainMnemonic(mnemonic, birthday) && !birthday.empty() &&
        0 == iso_date_to_unix(time, birthday)) {
        return 0;
    }
    time = 0;
    return 0;
}

int BSXDB::saveNodeScan(int coin_type, const NodeScan &scan)
{
    Savepoint step(*this, "node_scan");
    if (!step.isOpen()) {
        return 1;
    }
    const auto run = [&](const char *sql, const std::function<bool(sqlite3_stmt *)> &bind) {
        sqlite3_stmt *stmt;
        if (SQLITE_OK != sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0)) {
            LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
            return false;
        }
        const bool done = 0 == bindInt(stmt, "@coin_type", coin_type) && bind(stmt) &&
                          sqlite3_step(stmt) == SQLITE_DONE;
        if (!done) {
            LOGE("Writing the node scan: %s", sqlite3_errmsg(m_db));
        }
        sqlite3_finalize(stmt);
        return done;
    };
    const auto bytesOf = [](const std::string &hex) {
        std::vector<unsigned char> bytes;
        decode_hex(bytes, hex);
        return bytes;
    };
    const auto none = [](sqlite3_stmt *) { return true; };
    if (!run("DELETE FROM node_scan_blocks WHERE coin_type = @coin_type", none) ||
        !run("DELETE FROM node_scan_watches WHERE coin_type = @coin_type", none) ||
        !run("DELETE FROM node_scan_outputs WHERE coin_type = @coin_type", none)) {
        return 1;
    }
    // Bound without a copy, so each lives until its insert has run
    for (const auto &[height, hash] : scan.m_block_hashes) {
        const std::vector<unsigned char> hash_bytes = bytesOf(hash);
        if (!run("INSERT INTO node_scan_blocks (coin_type, block_height, block_hash)"
                 " VALUES (@coin_type, @height, @hash)",
                 [&](sqlite3_stmt *stmt) {
                     return 0 == bindInt(stmt, "@height", height) &&
                            0 == bindDataVector(stmt, "@hash", hash_bytes);
                 })) {
            return 1;
        }
    }
    for (const auto &[script, watch] : scan.m_watches) {
        if (!run("INSERT INTO node_scan_watches (coin_type, script, since, from_height)"
                 " VALUES (@coin_type, @script, @since, @from)",
                 [&](sqlite3_stmt *stmt) {
                     return 0 == bindDataVector(stmt, "@script", script) &&
                            0 == bindInt64(stmt, "@since", watch.m_since) &&
                            0 == bindInt(stmt, "@from", watch.m_from);
                 })) {
            return 1;
        }
    }
    for (const auto &output : scan.m_outputs) {
        const std::vector<unsigned char> txid = bytesOf(output.m_txid),
                                         spent_by = bytesOf(output.m_spent_by);
        if (!run("INSERT INTO node_scan_outputs (coin_type, txid, txout_n, script, value,"
                 " block_height, spent_by, spent_height) VALUES (@coin_type, @txid, @n, @script,"
                 " @value, @height, @spent_by, @spent_height)",
                 [&](sqlite3_stmt *stmt) {
                     return 0 == bindDataVector(stmt, "@txid", txid) &&
                            0 == bindInt(stmt, "@n", output.m_n) &&
                            0 == bindDataVector(stmt, "@script", output.m_script) &&
                            0 == bindInt64(stmt, "@value", output.m_value) &&
                            0 == bindInt(stmt, "@height", output.m_height) &&
                            0 == bindDataVector(stmt, "@spent_by", spent_by) &&
                            0 == bindInt(stmt, "@spent_height", output.m_spent_height);
                 })) {
            return 1;
        }
    }
    return step.release();
}

int BSXDB::loadKnownProvider(KnownProvider &provider, const std::vector<unsigned char> &key)
{
    sqlite3_stmt *stmt;
    const char *sql = "SELECT label, listed, first_seen_at, last_seen_at FROM known_providers"
                      " WHERE provider_key = @key";
    if (SQLITE_OK != sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0)) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindDataVector(stmt, "@key", key)) {
        sqlite3_finalize(stmt);
        return 1;
    }
    int rv = 2;
    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        provider.m_key = key;
        const unsigned char *label = sqlite3_column_text(stmt, 0);
        provider.m_label = label ? (const char *)label : "";
        provider.m_listed = sqlite3_column_int(stmt, 1) != 0;
        provider.m_first_seen_at = sqlite3_column_int64(stmt, 2);
        provider.m_last_seen_at = sqlite3_column_int64(stmt, 3);
        rv = 0;
    } else if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "known_providers", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::labelHeldByAnotherKey(bool &held, const std::string &label,
                                 const std::vector<unsigned char> &key, int64_t first_seen_at)
{
    held = false;
    if (label.empty()) {
        return 0;
    }
    sqlite3_stmt *stmt;
    const char *sql = "SELECT COUNT(*) FROM known_providers WHERE label = @label"
                      " AND provider_key != @key AND (listed = 1 OR (first_seen_at > 0 AND"
                      " first_seen_at < @first_seen))";
    if (SQLITE_OK != sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0)) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    int rv = 1;
    if (0 == bindText(stmt, "@label", label) && 0 == bindDataVector(stmt, "@key", key) &&
        0 == bindInt64(stmt, "@first_seen", first_seen_at) && sqlite3_step(stmt) == SQLITE_ROW) {
        held = sqlite3_column_int(stmt, 0) > 0;
        rv = 0;
    } else {
        LOGE("Selecting from \"%s\": %s", "known_providers", sqlite3_errmsg(m_db));
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::deleteSavedAddress(int coin_type, const std::string &address)
{
    sqlite3_stmt *stmt;
    const char *sql =
        "DELETE FROM saved_addresses WHERE coin_type = @coin_type AND address = @address";
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt(stmt, "@coin_type", coin_type) || 0 != bindText(stmt, "@address", address)) {
        sqlite3_finalize(stmt);
        return 1;
    }
    int rv = 0;
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return 0 == rv && 0 == sqlite3_changes(m_db) ? 2 : rv;
}

int BSXDB::deletePinnedCert(const std::string &host, uint16_t port)
{
    sqlite3_stmt *stmt;
    const char *sql = "DELETE FROM pinned_certs WHERE host = @host AND port = @port";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindText(stmt, "@host", host) || 0 != bindInt(stmt, "@port", port)) {
        sqlite3_finalize(stmt);
        return 1;
    }

    int rv = 0;
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    if (0 == rv && 0 == sqlite3_changes(m_db)) {
        return 2;
    }
    return rv;
}

std::vector<unsigned char> serializeKeyPath(const std::vector<uint32_t> &path)
{
    std::vector<unsigned char> data(path.size() * 4);
    for (size_t i = 0; i < path.size(); ++i) {
        data[i * 4] = path[i] >> 24;
        data[i * 4 + 1] = path[i] >> 16;
        data[i * 4 + 2] = path[i] >> 8;
        data[i * 4 + 3] = path[i];
    }
    return data;
}

int deserializeKeyPath(std::vector<uint32_t> &path, const unsigned char *data, size_t len)
{
    if (len < 4 || len % 4 != 0) {
        return 1;
    }
    path.resize(len / 4);
    for (size_t i = 0; i < path.size(); ++i) {
        path[i] = (uint32_t(data[i * 4]) << 24) | (uint32_t(data[i * 4 + 1]) << 16) |
                  (uint32_t(data[i * 4 + 2]) << 8) | uint32_t(data[i * 4 + 3]);
    }
    return 0;
}

int BSXDB::saveWalletKey(int coin_type, const std::vector<unsigned char> &key_id,
                         const std::vector<uint32_t> &path,
                         const std::vector<unsigned char> &pubkey, int purpose)
{
    sqlite3_stmt *stmt;

    const char *sql = "INSERT INTO wallet_keys (coin_type, key_id, path, pubkey, purpose)"
                      " VALUES (?, ?, ?, ?, ?);";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    std::vector<unsigned char> path_data = serializeKeyPath(path);
    sqlite3_bind_int(stmt, 1, coin_type);
    sqlite3_bind_blob(stmt, 2, key_id.data(), key_id.size(), SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 3, path_data.data(), path_data.size(), SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 4, pubkey.data(), pubkey.size(), SQLITE_STATIC);
    sqlite3_bind_int(stmt, 5, purpose);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadWalletKey(std::vector<uint32_t> &path, int &purpose, int coin_type,
                         const std::vector<unsigned char> &key_id)
{
    sqlite3_stmt *stmt;

    const char *sql = "SELECT path, purpose FROM wallet_keys"
                      " WHERE coin_type = ? AND key_id = ?";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_int(stmt, 1, coin_type);
    sqlite3_bind_blob(stmt, 2, key_id.data(), key_id.size(), SQLITE_STATIC);

    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        const unsigned char *data = (const unsigned char *)sqlite3_column_blob(stmt, 0);
        rv = deserializeKeyPath(path, data, sqlite3_column_bytes(stmt, 0));
        purpose = sqlite3_column_int(stmt, 1);
    } else if (rc == SQLITE_ERROR) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    } else if (rc == SQLITE_DONE) {
        rv = 2;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::getNextWalletKeyIndex(int &key_index, int coin_type, int change, int purpose)
{
    sqlite3_stmt *stmt;

    // An index is never reused, so this counts from the highest issued rather
    // than from the row count: a deleted row must not hand the key out again.
    // MAX over the blob is MAX over the index because the paths compared are
    // fixed-width big-endian and share the change prefix.
    const char *sql = "SELECT MAX(path) FROM wallet_keys WHERE coin_type = ? AND purpose = ?"
                      " AND length(path) = 8 AND substr(path, 1, 4) = ?";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    std::vector<unsigned char> prefix = serializeKeyPath({(uint32_t)change});
    sqlite3_bind_int(stmt, 1, coin_type);
    sqlite3_bind_int(stmt, 2, purpose);
    sqlite3_bind_blob(stmt, 3, prefix.data(), prefix.size(), SQLITE_STATIC);

    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        if (sqlite3_column_type(stmt, 0) == SQLITE_NULL) {
            key_index = 0;
            rv = 0;
        } else {
            std::vector<uint32_t> path;
            const unsigned char *data = (const unsigned char *)sqlite3_column_blob(stmt, 0);
            if (0 == deserializeKeyPath(path, data, sqlite3_column_bytes(stmt, 0)) &&
                path.size() == 2 && path[1] < 0x7fffffff) {
                key_index = path[1] + 1;
                rv = 0;
            }
        }
    } else if (rc == SQLITE_ERROR) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    }
    sqlite3_finalize(stmt);
    return rv;
}

static void bindBytesOrNull(sqlite3_stmt *stmt, int index, const std::vector<unsigned char> &data)
{
    if (data.empty()) {
        sqlite3_bind_null(stmt, index);
    } else {
        sqlite3_bind_blob(stmt, index, data.data(), data.size(), SQLITE_STATIC);
    }
}

static void bindBytes(sqlite3_stmt *stmt, int index, const std::vector<unsigned char> &data)
{
    sqlite3_bind_blob(stmt, index, data.data(), data.size(), SQLITE_STATIC);
}

int BSXDB::stepWalletOutputs(const char *sql, const std::function<void(sqlite3_stmt *)> &bind,
                             int *changes)
{
    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    bind(stmt);
    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    } else if (changes) {
        *changes = sqlite3_changes(m_db);
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::queryWalletOutputs(std::vector<WalletOutput> &outputs, const char *filter,
                              const std::function<void(sqlite3_stmt *)> &bind)
{
    outputs.clear();
    const std::string sql =
        std::string("SELECT coin_type, txid, txout_n, txout_value, txout_script, key_id, chain,"
                    " block_hash, block_height, spend_txid, state FROM wallet_outputs WHERE ") +
        filter + " ORDER BY id;";
    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    bind(stmt);
    int rv = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        WalletOutput &output = outputs.emplace_back();
        output.m_coin_type = sqlite3_column_int(stmt, 0);
        setDataVector(stmt, 1, output.m_txid);
        output.m_txout_n = sqlite3_column_int(stmt, 2);
        output.m_txout_value = sqlite3_column_int64(stmt, 3);
        setDataVector(stmt, 4, output.m_txout_script);
        setDataVector(stmt, 5, output.m_key_id);
        output.m_chain = sqlite3_column_int(stmt, 6);
        setDataVector(stmt, 7, output.m_block_hash);
        output.m_block_height =
            sqlite3_column_type(stmt, 8) == SQLITE_NULL ? -1 : sqlite3_column_int(stmt, 8);
        setDataVector(stmt, 9, output.m_spend_txid);
        output.m_state = sqlite3_column_int(stmt, 10);
    }
    if (rc != SQLITE_DONE) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::saveWalletOutput(const WalletOutput &output)
{
    return stepWalletOutputs(
        "INSERT INTO wallet_outputs (coin_type, txid, txout_n, txout_value, txout_script, key_id,"
        " chain, block_hash, block_height, spend_txid, state)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT (coin_type, txid, txout_n) DO UPDATE SET"
        " block_hash = excluded.block_hash, block_height = excluded.block_height,"
        " state = excluded.state;",
        [&](sqlite3_stmt *stmt) {
            sqlite3_bind_int(stmt, 1, output.m_coin_type);
            bindBytes(stmt, 2, output.m_txid);
            sqlite3_bind_int(stmt, 3, output.m_txout_n);
            sqlite3_bind_int64(stmt, 4, output.m_txout_value);
            bindBytes(stmt, 5, output.m_txout_script);
            bindBytes(stmt, 6, output.m_key_id);
            sqlite3_bind_int(stmt, 7, output.m_chain);
            bindBytesOrNull(stmt, 8, output.m_block_hash);
            if (output.m_block_height < 0) {
                sqlite3_bind_null(stmt, 9);
            } else {
                sqlite3_bind_int(stmt, 9, output.m_block_height);
            }
            bindBytesOrNull(stmt, 10, output.m_spend_txid);
            sqlite3_bind_int(stmt, 11, output.m_state);
        });
}

int BSXDB::saveXmrWalletOutput(const XmrWalletOutput &output)
{
    return stepWalletOutputs(
        "INSERT INTO xmr_wallet_outputs (coin_type, txid, txout_n, block_height, amount, subaddress_index,"
        " output_key, commitment, global_index, mask, derivation, tx_pubkey, unlock_time,"
        " key_image, spend_txid, spend_height, block_time)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT (coin_type, txid, txout_n) DO UPDATE SET"
        " block_height = excluded.block_height, key_image = excluded.key_image,"
        " spend_txid = excluded.spend_txid, spend_height = excluded.spend_height,"
        " block_time = excluded.block_time;",
        [&](sqlite3_stmt *stmt) {
            sqlite3_bind_int(stmt, 1, output.m_coin_type);
            bindBytes(stmt, 2, output.m_txid);
            sqlite3_bind_int(stmt, 3, output.m_txout_n);
            sqlite3_bind_int64(stmt, 4, output.m_height);
            sqlite3_bind_int64(stmt, 5, output.m_amount);
            sqlite3_bind_int(stmt, 6, output.m_subaddress_index);
            bindBytes(stmt, 7, output.m_output_key);
            bindBytes(stmt, 8, output.m_commitment);
            sqlite3_bind_int64(stmt, 9, output.m_global_index);
            bindBytes(stmt, 10, output.m_mask);
            bindBytes(stmt, 11, output.m_derivation);
            bindBytes(stmt, 12, output.m_tx_pubkey);
            sqlite3_bind_int64(stmt, 13, output.m_unlock_time);
            bindBytesOrNull(stmt, 14, output.m_key_image);
            bindBytesOrNull(stmt, 15, output.m_spend_txid);
            sqlite3_bind_int64(stmt, 16, output.m_spend_height);
            sqlite3_bind_int64(stmt, 17, output.m_block_time);
        });
}

int BSXDB::loadXmrWalletOutputs(std::vector<XmrWalletOutput> &outputs, int coin_type)
{
    outputs.clear();
    const char *sql =
        "SELECT txid, txout_n, block_height, amount, subaddress_index, output_key, commitment,"
        " global_index, mask, derivation, tx_pubkey, unlock_time, key_image, spend_txid,"
        " spend_height, block_time FROM xmr_wallet_outputs WHERE coin_type = ?"
        " ORDER BY block_height, id;";
    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_int(stmt, 1, coin_type);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        XmrWalletOutput &output = outputs.emplace_back();
        output.m_coin_type = coin_type;
        setDataVector(stmt, size_t{0}, output.m_txid);
        output.m_txout_n = sqlite3_column_int(stmt, 1);
        output.m_height = sqlite3_column_int64(stmt, 2);
        output.m_amount = sqlite3_column_int64(stmt, 3);
        output.m_subaddress_index = sqlite3_column_int(stmt, 4);
        setDataVector(stmt, 5, output.m_output_key);
        setDataVector(stmt, 6, output.m_commitment);
        output.m_global_index = sqlite3_column_int64(stmt, 7);
        setDataVector(stmt, 8, output.m_mask);
        setDataVector(stmt, 9, output.m_derivation);
        setDataVector(stmt, 10, output.m_tx_pubkey);
        output.m_unlock_time = sqlite3_column_int64(stmt, 11);
        setDataVector(stmt, 12, output.m_key_image);
        setDataVector(stmt, 13, output.m_spend_txid);
        output.m_spend_height = sqlite3_column_int64(stmt, 14);
        output.m_block_time = sqlite3_column_int64(stmt, 15);
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("loadXmrWalletOutputs: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    return 0;
}

int BSXDB::deleteXmrWalletOutput(int coin_type, const std::vector<unsigned char> &txid, int txout_n)
{
    return stepWalletOutputs(
        "DELETE FROM xmr_wallet_outputs WHERE coin_type = ? AND txid = ? AND txout_n = ?;",
        [&](sqlite3_stmt *stmt) {
            sqlite3_bind_int(stmt, 1, coin_type);
            bindBytes(stmt, 2, txid);
            sqlite3_bind_int(stmt, 3, txout_n);
        });
}

int BSXDB::setWalletOutputSpent(int coin_type, const std::vector<unsigned char> &txid, int txout_n,
                                const std::vector<unsigned char> &spend_txid)
{
    int changes{0};
    if (0 != stepWalletOutputs(
                 "UPDATE wallet_outputs SET spend_txid = ?"
                 " WHERE coin_type = ? AND txid = ? AND txout_n = ?;",
                 [&](sqlite3_stmt *stmt) {
                     bindBytes(stmt, 1, spend_txid);
                     sqlite3_bind_int(stmt, 2, coin_type);
                     bindBytes(stmt, 3, txid);
                     sqlite3_bind_int(stmt, 4, txout_n);
                 },
                 &changes)) {
        return 1;
    }
    return changes == 0 ? 2 : 0;
}

int BSXDB::setWalletTxBlock(int coin_type, const std::vector<unsigned char> &txid,
                            const std::vector<unsigned char> &block_hash, int block_height,
                            int state)
{
    return stepWalletOutputs("UPDATE wallet_outputs SET block_hash = ?, block_height = ?, state = ?"
                             " WHERE coin_type = ? AND txid = ?;",
                             [&](sqlite3_stmt *stmt) {
                                 bindBytesOrNull(stmt, 1, block_hash);
                                 if (block_height < 0) {
                                     sqlite3_bind_null(stmt, 2);
                                 } else {
                                     sqlite3_bind_int(stmt, 2, block_height);
                                 }
                                 sqlite3_bind_int(stmt, 3, state);
                                 sqlite3_bind_int(stmt, 4, coin_type);
                                 bindBytes(stmt, 5, txid);
                             });
}

int BSXDB::dropWalletTx(int coin_type, const std::vector<unsigned char> &txid)
{
    const auto bind = [&](sqlite3_stmt *stmt) {
        sqlite3_bind_int(stmt, 1, coin_type);
        bindBytes(stmt, 2, txid);
    };
    if (0 !=
        stepWalletOutputs("DELETE FROM wallet_outputs WHERE coin_type = ? AND txid = ?;", bind)) {
        return 1;
    }
    return stepWalletOutputs("UPDATE wallet_outputs SET spend_txid = NULL"
                             " WHERE coin_type = ? AND spend_txid = ?;",
                             bind);
}

int BSXDB::isWalletTxKnown(bool &known, int coin_type, const std::vector<unsigned char> &txid)
{
    known = false;
    sqlite3_stmt *stmt;
    const char *sql = "SELECT EXISTS (SELECT 1 FROM wallet_outputs"
                      " WHERE coin_type = ? AND (txid = ? OR spend_txid = ?));";
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_int(stmt, 1, coin_type);
    bindBytes(stmt, 2, txid);
    bindBytes(stmt, 3, txid);
    int rv = 1;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        known = sqlite3_column_int(stmt, 0) != 0;
        rv = 0;
    } else {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    }
    sqlite3_finalize(stmt);
    return rv;
}

// Change from the wallet's own tx: anyone can pay a change address, but only the wallet can
// spend its outputs
#define OWN_CHANGE                                                                                 \
    "(chain = 1 AND EXISTS (SELECT 1 FROM wallet_outputs s"                                        \
    " WHERE s.coin_type = wallet_outputs.coin_type AND s.spend_txid = wallet_outputs.txid))"

int BSXDB::loadSpendableWalletOutputs(std::vector<WalletOutput> &outputs, int coin_type)
{
    return queryWalletOutputs(outputs,
                              "coin_type = ? AND spend_txid IS NULL AND (state = ? OR " OWN_CHANGE
                              ")"
                              " AND NOT EXISTS (SELECT 1 FROM wallet_holds h"
                              " WHERE h.coin_type = wallet_outputs.coin_type"
                              " AND h.txid = wallet_outputs.txid"
                              " AND h.txout_n = wallet_outputs.txout_n)",
                              [&](sqlite3_stmt *stmt) {
                                  sqlite3_bind_int(stmt, 1, coin_type);
                                  sqlite3_bind_int(stmt, 2, WalletOutputStates::CONFIRMED);
                              });
}

int BSXDB::saveWalletHolds(const std::vector<WalletHold> &holds)
{
    Savepoint step(*this, "wallet_holds");
    if (!step.isOpen()) {
        return 1;
    }
    for (const auto &hold : holds) {
        int changes{0};
        if (0 != stepWalletOutputs(
                     "INSERT INTO wallet_holds (coin_type, txid, txout_n, held_for,"
                     " held_at, held_for_type) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING;",
                     [&](sqlite3_stmt *stmt) {
                         sqlite3_bind_int(stmt, 1, hold.m_coin_type);
                         bindBytes(stmt, 2, hold.m_txid);
                         sqlite3_bind_int(stmt, 3, hold.m_txout_n);
                         bindBytes(stmt, 4, hold.m_held_for);
                         sqlite3_bind_int64(stmt, 5, hold.m_held_at);
                         sqlite3_bind_int(stmt, 6, hold.m_held_for_type);
                     },
                     &changes)) {
            return 1;
        }
        if (changes == 0) {
            return 2;
        }
    }
    return step.release();
}

int BSXDB::releaseWalletHolds(int &released, int coin_type,
                              const std::vector<unsigned char> &held_for)
{
    released = 0;
    return stepWalletOutputs(
        "DELETE FROM wallet_holds WHERE coin_type = ? AND (? IS NULL OR held_for = ?);",
        [&](sqlite3_stmt *stmt) {
            sqlite3_bind_int(stmt, 1, coin_type);
            bindBytesOrNull(stmt, 2, held_for);
            bindBytesOrNull(stmt, 3, held_for);
        },
        &released);
}

int BSXDB::releaseWalletHold(int coin_type, const std::vector<unsigned char> &txid, int txout_n)
{
    return stepWalletOutputs(
        "DELETE FROM wallet_holds WHERE coin_type = ? AND txid = ? AND txout_n = ?;",
        [&](sqlite3_stmt *stmt) {
            sqlite3_bind_int(stmt, 1, coin_type);
            bindBytes(stmt, 2, txid);
            sqlite3_bind_int(stmt, 3, txout_n);
        });
}

int BSXDB::rekeyWalletHolds(int coin_type, const std::vector<unsigned char> &held_for,
                            const std::vector<unsigned char> &new_held_for)
{
    sqlite3_stmt *stmt;
    const char *sql = "UPDATE wallet_holds SET held_for = @new_held_for"
                      " WHERE coin_type = @coin_type AND held_for = @held_for";
    if (SQLITE_OK != sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0)) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt(stmt, "@coin_type", coin_type) ||
        0 != bindDataVector(stmt, "@held_for", held_for) ||
        0 != bindDataVector(stmt, "@new_held_for", new_held_for)) {
        sqlite3_finalize(stmt);
        return 1;
    }
    int rv = 0;
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadWalletHolds(std::vector<WalletHold> &holds, int coin_type)
{
    holds.clear();
    sqlite3_stmt *stmt;
    const char *sql = "SELECT txid, txout_n, held_for, held_at, held_for_type FROM wallet_holds"
                      " WHERE coin_type = ? ORDER BY id;";
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_int(stmt, 1, coin_type);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        WalletHold &hold = holds.emplace_back();
        hold.m_coin_type = coin_type;
        setDataVector(stmt, size_t{0}, hold.m_txid);
        hold.m_txout_n = sqlite3_column_int(stmt, 1);
        setDataVector(stmt, 2, hold.m_held_for);
        hold.m_held_at = sqlite3_column_int64(stmt, 3);
        hold.m_held_for_type = sqlite3_column_int(stmt, 4);
    }
    const int rv = rc == SQLITE_DONE ? 0 : 1;
    if (rv != 0) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::saveWalletSend(const WalletSend &send)
{
    return stepWalletOutputs("INSERT INTO wallet_sends (coin_type, txid, address, amount, fee,"
                             " sent_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING;",
                             [&](sqlite3_stmt *stmt) {
                                 sqlite3_bind_int(stmt, 1, send.m_coin_type);
                                 bindBytes(stmt, 2, send.m_txid);
                                 sqlite3_bind_text(stmt, 3, send.m_address.c_str(), -1,
                                                   SQLITE_STATIC);
                                 sqlite3_bind_int64(stmt, 4, send.m_amount);
                                 sqlite3_bind_int64(stmt, 5, send.m_fee);
                                 sqlite3_bind_int64(stmt, 6, send.m_sent_at);
                             });
}

int BSXDB::loadWalletSends(std::vector<WalletSend> &sends, int coin_type)
{
    sends.clear();
    sqlite3_stmt *stmt;
    const char *sql = "SELECT txid, address, amount, fee, sent_at FROM wallet_sends"
                      " WHERE coin_type = ? ORDER BY id;";
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_int(stmt, 1, coin_type);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        WalletSend &send = sends.emplace_back();
        send.m_coin_type = coin_type;
        setDataVector(stmt, size_t{0}, send.m_txid);
        setString(stmt, 1, send.m_address);
        send.m_amount = sqlite3_column_int64(stmt, 2);
        send.m_fee = sqlite3_column_int64(stmt, 3);
        send.m_sent_at = sqlite3_column_int64(stmt, 4);
    }
    const int rv = rc == SQLITE_DONE ? 0 : 1;
    if (rv != 0) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadUnspentWalletOutputs(std::vector<WalletOutput> &outputs, int coin_type)
{
    return queryWalletOutputs(outputs, "coin_type = ? AND spend_txid IS NULL",
                              [&](sqlite3_stmt *stmt) { sqlite3_bind_int(stmt, 1, coin_type); });
}

int BSXDB::loadWalletOutputs(std::vector<WalletOutput> &outputs, int coin_type)
{
    return queryWalletOutputs(outputs, "coin_type = ?",
                              [&](sqlite3_stmt *stmt) { sqlite3_bind_int(stmt, 1, coin_type); });
}

int BSXDB::loadWalletOutputsForKey(std::vector<WalletOutput> &outputs, int coin_type,
                                   const std::vector<unsigned char> &key_id)
{
    return queryWalletOutputs(outputs, "coin_type = ? AND key_id = ?", [&](sqlite3_stmt *stmt) {
        sqlite3_bind_int(stmt, 1, coin_type);
        bindBytes(stmt, 2, key_id);
    });
}

int BSXDB::getWalletBalance(WalletBalance &balance, int coin_type)
{
    balance = WalletBalance();
    sqlite3_stmt *stmt;

    const char *sql =
        "SELECT"
        " COALESCE(SUM(CASE WHEN state = ? THEN txout_value END), 0),"
        " COALESCE(SUM(CASE WHEN state != ? AND NOT " OWN_CHANGE " THEN txout_value END), 0),"
        " COALESCE(SUM(CASE WHEN state != ? AND " OWN_CHANGE " THEN txout_value END), 0)"
        " FROM wallet_outputs WHERE coin_type = ? AND spend_txid IS NULL;";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    for (int i = 1; i <= 3; ++i) {
        sqlite3_bind_int(stmt, i, WalletOutputStates::CONFIRMED);
    }
    sqlite3_bind_int(stmt, 4, coin_type);

    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        balance.m_confirmed = sqlite3_column_int64(stmt, 0);
        balance.m_unconfirmed_incoming = sqlite3_column_int64(stmt, 1);
        balance.m_unconfirmed_change = sqlite3_column_int64(stmt, 2);
        rv = 0;
    } else {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::getKVInt(const std::string &key, int64_t &value)
{
    sqlite3_stmt *stmt;

    const char *sql = "SELECT value FROM kvint WHERE key = ?";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_text(stmt, 1, key.c_str(), key.size(), SQLITE_STATIC);

    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        value = sqlite3_column_int64(stmt, 0);
        rv = 0;
    } else if (rc == SQLITE_ERROR) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    } else if (rc == SQLITE_DONE) {
        rv = 2;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::getKVString(const std::string &key, std::string &value)
{
    sqlite3_stmt *stmt;
    const char *sql = "SELECT value FROM kvstring WHERE key = ?";
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_text(stmt, 1, key.c_str(), key.size(), SQLITE_STATIC);
    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        const unsigned char *text = sqlite3_column_text(stmt, 0);
        value = text ? reinterpret_cast<const char *>(text) : "";
        rv = 0;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::setKVString(const std::string &key, const std::string &value)
{
    sqlite3_stmt *stmt;
    const char *sql = "INSERT INTO kvstring (key, value) VALUES (?, ?)"
                      " ON CONFLICT(key) DO UPDATE SET value = excluded.value;";
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_text(stmt, 1, key.c_str(), key.size(), SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, value.c_str(), value.size(), SQLITE_STATIC);
    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

static int exec_sql(sqlite3 *db, const std::string &sql)
{
    char *err{nullptr};
    if (SQLITE_OK != sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err)) {
        LOGE("Execution failed: %s", err ? err : sqlite3_errmsg(db));
        sqlite3_free(err);
        return 1;
    }
    return 0;
}

int BSXDB::savepoint(const std::string &name)
{
    // Never nested: rolling back an outer savepoint undoes an inner one's release
    assert(sqlite3_get_autocommit(m_db));
    return exec_sql(m_db, "SAVEPOINT " + name + ";");
}

int BSXDB::releaseSavepoint(const std::string &name)
{
    return exec_sql(m_db, "RELEASE " + name + ";");
}

int BSXDB::rollbackToSavepoint(const std::string &name)
{
    return exec_sql(m_db, "ROLLBACK TO " + name + "; RELEASE " + name + ";");
}

Savepoint::Savepoint(BSXDB &db, const char *name) : m_db(db), m_name(name)
{
    m_open = 0 == m_db.savepoint(m_name);
}

Savepoint::~Savepoint() { rollback(); }

int Savepoint::release()
{
    if (!m_open) {
        return 1;
    }
    m_open = false;
    if (0 != m_db.releaseSavepoint(m_name)) {
        m_db.rollbackToSavepoint(m_name);
        return 1;
    }
    return 0;
}

void Savepoint::rollback()
{
    // Closing the connection has already rolled it back
    if (m_open && m_db.isDBOpen()) {
        m_db.rollbackToSavepoint(m_name);
    }
    m_open = false;
}

int BSXDB::setKVInt(const std::string &key, int64_t value)
{
    sqlite3_stmt *stmt;

    const char *sql = "INSERT INTO kvint (key, value) VALUES (?, ?)"
                      " ON CONFLICT(key) DO UPDATE SET value = excluded.value;";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_text(stmt, 1, key.c_str(), key.size(), SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 2, value);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::deleteKVString(const std::string &key)
{
    sqlite3_stmt *stmt;
    const char *sql = "DELETE FROM kvstring WHERE key = ?";
    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_text(stmt, 1, key.c_str(), key.size(), SQLITE_STATIC);
    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::deleteKVInt(const std::string &key)
{
    sqlite3_stmt *stmt;

    const char *sql = "DELETE FROM kvint WHERE key = ?";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_text(stmt, 1, key.c_str(), key.size(), SQLITE_STATIC);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadChainCaches(std::map<int, std::vector<unsigned char>> &caches)
{
    caches.clear();
    sqlite3_stmt *stmt;
    const char *sql = "SELECT coin_type, data FROM chaincaches";
    if (SQLITE_OK != sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0)) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const auto *data = (const unsigned char *)sqlite3_column_blob(stmt, 1);
        const int size = sqlite3_column_bytes(stmt, 1);
        auto &cache = caches[sqlite3_column_int(stmt, 0)];
        if (data && size > 0) {
            cache.assign(data, data + size);
        }
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    return 0;
}

int BSXDB::saveChainCache(int coin_type, const std::vector<unsigned char> &data)
{
    sqlite3_stmt *stmt;
    const char *sql = data.empty() ? "DELETE FROM chaincaches WHERE coin_type = ?"
                                   : "INSERT INTO chaincaches (coin_type, data) VALUES (?, ?)"
                                     " ON CONFLICT(coin_type) DO UPDATE SET data = excluded.data;";
    if (SQLITE_OK != sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0)) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_int(stmt, 1, coin_type);
    if (!data.empty()) {
        sqlite3_bind_blob(stmt, 2, data.data(), (int)data.size(), SQLITE_STATIC);
    }
    int rv = 0;
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::getDbVersion(int &version)
{
    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(m_db, "PRAGMA user_version;", -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    int rv = 1;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        version = sqlite3_column_int(stmt, 0);
        rv = 0;
    }
    sqlite3_finalize(stmt);
    return rv;
}

static const char *offer_columns =
    "offer_id, request_id, kind, bsx_offer_id, offerer_address, offerer_reliability, coin_from,"
    " coin_to, amount_from, amount_to, lock_type, lock_time_1, lock_time_2, fee_rate_from,"
    " fee_rate_to, expire_at, received_at, chosen, state, accepted_at, day_key_count, pubkey_a,"
    " pubkey_b, kbs_dleag, kbv, accept_utxos, change_script, coin_to_dest, fee_outputs,"
    " core_token_fees, provider_key, provider_label_changed, message_net";

static void readOffer(sqlite3_stmt *stmt, OfferData &offer)
{
    auto read_blob = [stmt](int col, std::vector<unsigned char> &out) {
        const unsigned char *p = (const unsigned char *)sqlite3_column_blob(stmt, col);
        int len = sqlite3_column_bytes(stmt, col);
        out.assign(p, p + (p ? len : 0));
    };
    read_blob(0, offer.m_offer_id);
    read_blob(1, offer.m_request_id);
    offer.m_kind = sqlite3_column_int(stmt, 2);
    read_blob(3, offer.m_bsx_offer_id);
    const unsigned char *offerer_address = sqlite3_column_text(stmt, 4);
    offer.m_offerer_address = offerer_address ? (const char *)offerer_address : "";
    offer.m_offerer_reliability = sqlite3_column_int(stmt, 5);
    offer.m_coin_from = sqlite3_column_int(stmt, 6);
    offer.m_coin_to = sqlite3_column_int(stmt, 7);
    offer.m_amount_from = sqlite3_column_int64(stmt, 8);
    offer.m_amount_to = sqlite3_column_int64(stmt, 9);
    offer.m_lock_type = sqlite3_column_int(stmt, 10);
    offer.m_lock_time_1 = sqlite3_column_int(stmt, 11);
    offer.m_lock_time_2 = sqlite3_column_int(stmt, 12);
    offer.m_fee_rate_from = sqlite3_column_int64(stmt, 13);
    offer.m_fee_rate_to = sqlite3_column_int64(stmt, 14);
    offer.m_expire_at = sqlite3_column_int64(stmt, 15);
    offer.m_received_at = sqlite3_column_int64(stmt, 16);
    offer.m_chosen = sqlite3_column_int(stmt, 17) != 0;
    offer.m_state = sqlite3_column_int(stmt, 18);
    offer.m_accepted_at = sqlite3_column_int64(stmt, 19);
    offer.m_day_key_count = sqlite3_column_int(stmt, 20);
    read_blob(21, offer.m_pubkey_a);
    read_blob(22, offer.m_pubkey_b);
    read_blob(23, offer.m_kbs_dleag);
    read_blob(24, offer.m_kbv);
    read_blob(25, offer.m_accept_utxos);
    read_blob(26, offer.m_change_script);
    read_blob(27, offer.m_coin_to_dest);
    read_blob(28, offer.m_fee_outputs);
    read_blob(29, offer.m_core_token_fees);
    read_blob(30, offer.m_provider_key);
    offer.m_provider_label_changed = sqlite3_column_int(stmt, 31) != 0;
    offer.m_message_net = sqlite3_column_int(stmt, 32);
}

int BSXDB::saveDeposit(const DepositInfo &deposit)
{
    sqlite3_stmt *stmt;

    const char *sql = "INSERT INTO deposits"
                      " (deposit_id, coin_type, script, created_at, expire_at, state, amount_due,"
                      "  received, refund_address, coin_to, min_amount_to, address_to,"
                      "  created_height, spent_outpoints, referrer, min_reputation, min_lock_time)"
                      " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_blob(stmt, 1, deposit.m_deposit_id.data(), deposit.m_deposit_id.size(),
                      SQLITE_STATIC);
    sqlite3_bind_int(stmt, 2, deposit.m_coin_type);
    sqlite3_bind_blob(stmt, 3, deposit.m_script.data(), deposit.m_script.size(), SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 4, deposit.m_created_at);
    sqlite3_bind_int64(stmt, 5, deposit.m_expire_at);
    sqlite3_bind_int(stmt, 6, deposit.m_state);
    sqlite3_bind_int64(stmt, 7, deposit.m_amount_due);
    sqlite3_bind_int64(stmt, 8, deposit.m_received);
    sqlite3_bind_text(stmt, 9, deposit.m_refund_address.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 10, deposit.m_coin_to);
    sqlite3_bind_int64(stmt, 11, deposit.m_min_amount_to);
    sqlite3_bind_text(stmt, 12, deposit.m_address_to.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 13, deposit.m_created_height);
    sqlite3_bind_blob(stmt, 14, deposit.m_spent_outpoints.data(), deposit.m_spent_outpoints.size(),
                      SQLITE_STATIC);
    sqlite3_bind_text(stmt, 15, deposit.m_referrer.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 16, deposit.m_min_reputation);
    sqlite3_bind_int(stmt, 17, deposit.m_min_lock_time);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::updateDeposit(const DepositInfo &deposit)
{
    sqlite3_stmt *stmt;

    const char *sql = "UPDATE deposits SET expire_at = ?, state = ?, amount_due = ?, received = ?,"
                      " min_amount_to = ?, swap_request_id = ?, sweep_txid = ?, sweep_tx = ?,"
                      " spent_outpoints = ?, refund_address = ?, coin_to = ?, address_to = ?,"
                      " sweep_inputs = ?, sweep_signed_at = ?, replaced_sweeps = ?"
                      " WHERE deposit_id = ?;";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_int64(stmt, 1, deposit.m_expire_at);
    sqlite3_bind_int(stmt, 2, deposit.m_state);
    sqlite3_bind_int64(stmt, 3, deposit.m_amount_due);
    sqlite3_bind_int64(stmt, 4, deposit.m_received);
    sqlite3_bind_int64(stmt, 5, deposit.m_min_amount_to);
    sqlite3_bind_blob(stmt, 6, deposit.m_request_id.data(), deposit.m_request_id.size(),
                      SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 7, deposit.m_sweep_txid.data(), deposit.m_sweep_txid.size(),
                      SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 8, deposit.m_sweep_tx.data(), deposit.m_sweep_tx.size(), SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 9, deposit.m_spent_outpoints.data(), deposit.m_spent_outpoints.size(),
                      SQLITE_STATIC);
    sqlite3_bind_text(stmt, 10, deposit.m_refund_address.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 11, deposit.m_coin_to);
    sqlite3_bind_text(stmt, 12, deposit.m_address_to.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 13, deposit.m_sweep_inputs.data(), deposit.m_sweep_inputs.size(),
                      SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 14, deposit.m_sweep_signed_at);
    sqlite3_bind_blob(stmt, 15, deposit.m_replaced_sweeps.data(), deposit.m_replaced_sweeps.size(),
                      SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 16, deposit.m_deposit_id.data(), deposit.m_deposit_id.size(),
                      SQLITE_STATIC);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    } else if (sqlite3_changes(m_db) != 1) {
        rv = 2;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadDeposits(std::vector<DepositInfo> &deposits, const std::vector<FilterData> &filters)
{
    deposits.clear();
    sqlite3_stmt *stmt;

    std::string filter_columns;
    if (0 != expandFilterColumns(filter_columns, filters)) {
        LOGE("Failed to expand filter columns");
        return 1;
    }
    std::string sql =
        strprintf("SELECT deposit_id, coin_type, script, created_at, expire_at, state,"
                  " amount_due, received, refund_address, coin_to, min_amount_to, address_to,"
                  " swap_request_id, sweep_txid, sweep_tx, spent_outpoints, created_height,"
                  " scan_height, sweep_inputs, sweep_signed_at, replaced_sweeps, referrer,"
                  " EXISTS (SELECT 1 FROM eventlog e WHERE e.linked_type = %d"
                  " AND e.linked_id = deposits.deposit_id AND e.event_type = %d),"
                  " min_reputation, min_lock_time FROM deposits"
                  " WHERE 1 = 1 %s ORDER BY created_at, id;",
                  Concepts::DEPOSIT, EventLogTypes::DEPOSIT_CANCELLED, filter_columns);

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindFilterData(stmt, filters)) {
        LOGE("Failed to bind filter data");
        sqlite3_finalize(stmt);
        return 1;
    }

    auto column_text = [&](int i) {
        const char *text = (const char *)sqlite3_column_text(stmt, i);
        return std::string(text ? text : "");
    };
    int rv = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        DepositInfo deposit;
        setDataVector(stmt, size_t(0), deposit.m_deposit_id);
        deposit.m_coin_type = sqlite3_column_int(stmt, 1);
        setDataVector(stmt, 2, deposit.m_script);
        deposit.m_created_at = sqlite3_column_int64(stmt, 3);
        deposit.m_expire_at = sqlite3_column_int64(stmt, 4);
        deposit.m_state = sqlite3_column_int(stmt, 5);
        deposit.m_amount_due = sqlite3_column_int64(stmt, 6);
        deposit.m_received = sqlite3_column_int64(stmt, 7);
        deposit.m_refund_address = column_text(8);
        deposit.m_coin_to = sqlite3_column_int(stmt, 9);
        deposit.m_min_amount_to = sqlite3_column_int64(stmt, 10);
        deposit.m_address_to = column_text(11);
        setDataVector(stmt, 12, deposit.m_request_id);
        setDataVector(stmt, 13, deposit.m_sweep_txid);
        setDataVector(stmt, 14, deposit.m_sweep_tx);
        setDataVector(stmt, 15, deposit.m_spent_outpoints);
        deposit.m_created_height = sqlite3_column_int(stmt, 16);
        deposit.m_scan_height = sqlite3_column_int64(stmt, 17);
        setDataVector(stmt, 18, deposit.m_sweep_inputs);
        deposit.m_sweep_signed_at = sqlite3_column_int64(stmt, 19);
        setDataVector(stmt, 20, deposit.m_replaced_sweeps);
        deposit.m_referrer = column_text(21);
        deposit.m_cancelled = sqlite3_column_int(stmt, 22) != 0;
        deposit.m_min_reputation = sqlite3_column_int(stmt, 23);
        deposit.m_min_lock_time = sqlite3_column_int(stmt, 24);
        deposits.push_back(std::move(deposit));
    }
    if (rc != SQLITE_DONE) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::saveWalletLock(const WalletLock &lock)
{
    sqlite3_stmt *stmt;

    // A coin locked again belongs to whichever request locked it last, so the
    // new row replaces the old one rather than joining it.
    const char *sql = "INSERT INTO walletlocks"
                      " (coin, txid, vout, lock_handle, request_id, value, locked_at, released)"
                      " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
                      " ON CONFLICT (coin, txid, vout) DO UPDATE SET"
                      "  lock_handle = excluded.lock_handle, request_id = excluded.request_id,"
                      "  value = excluded.value, locked_at = excluded.locked_at,"
                      "  released = excluded.released;";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_int(stmt, 1, lock.m_coin);
    sqlite3_bind_blob(stmt, 2, lock.m_txid.data(), lock.m_txid.size(), SQLITE_STATIC);
    sqlite3_bind_int(stmt, 3, lock.m_vout);
    sqlite3_bind_blob(stmt, 4, lock.m_handle.data(), lock.m_handle.size(), SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 5, lock.m_request_id.data(), lock.m_request_id.size(), SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 6, lock.m_value);
    sqlite3_bind_int64(stmt, 7, lock.m_locked_at);
    sqlite3_bind_int(stmt, 8, lock.m_released ? 1 : 0);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadWalletLocks(std::vector<WalletLock> &locks, const RequestId *request_id,
                           bool unreleased_only)
{
    locks.clear();
    sqlite3_stmt *stmt;

    std::string sql = "SELECT coin, txid, vout, lock_handle, request_id, value, locked_at, released"
                      " FROM walletlocks WHERE (? = 0 OR released = 0)";
    if (request_id != nullptr) {
        sql += " AND request_id = ?";
    }
    sql += " ORDER BY locked_at, txid, vout;";

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_int(stmt, 1, unreleased_only ? 1 : 0);
    if (request_id != nullptr) {
        sqlite3_bind_blob(stmt, 2, request_id->data(), request_id->size(), SQLITE_STATIC);
    }

    int rv = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        WalletLock lock;
        lock.m_coin = sqlite3_column_int(stmt, 0);
        setDataVector(stmt, 1, lock.m_txid);
        lock.m_vout = sqlite3_column_int(stmt, 2);
        setDataVector(stmt, 3, lock.m_handle);
        setDataVector(stmt, 4, lock.m_request_id);
        lock.m_value = sqlite3_column_int64(stmt, 5);
        lock.m_locked_at = sqlite3_column_int64(stmt, 6);
        lock.m_released = sqlite3_column_int(stmt, 7) != 0;
        locks.push_back(std::move(lock));
    }
    if (rc != SQLITE_DONE) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::setWalletLockReleased(int coin, const std::vector<unsigned char> &txid, int vout,
                                 const RequestId &request_id)
{
    sqlite3_stmt *stmt;

    // The outpoint is unique, so a coin relocked by another request is this row.
    const char *sql = "UPDATE walletlocks SET released = 1"
                      " WHERE coin = ? AND txid = ? AND vout = ? AND request_id = ?;";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_int(stmt, 1, coin);
    sqlite3_bind_blob(stmt, 2, txid.data(), txid.size(), SQLITE_STATIC);
    sqlite3_bind_int(stmt, 3, vout);
    sqlite3_bind_blob(stmt, 4, request_id.data(), request_id.size(), SQLITE_STATIC);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    // No row matched: another request owns it now, which is not an sqlite error
    if (rv == 0 && sqlite3_changes(m_db) < 1) {
        return 2;
    }
    return rv;
}

int BSXDB::saveOffer(const OfferData &offer)
{
    sqlite3_stmt *stmt;

    std::string sql = std::string("INSERT INTO offers (") + offer_columns +
                      ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,"
                      " ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    auto bind_blob = [stmt](int col, const std::vector<unsigned char> &in) {
        sqlite3_bind_blob(stmt, col, in.data(), in.size(), SQLITE_STATIC);
    };
    bind_blob(1, offer.m_offer_id);
    bind_blob(2, offer.m_request_id);
    sqlite3_bind_int(stmt, 3, offer.m_kind);
    bind_blob(4, offer.m_bsx_offer_id);
    sqlite3_bind_text(stmt, 5, offer.m_offerer_address.c_str(), (int)offer.m_offerer_address.size(),
                      SQLITE_STATIC);
    sqlite3_bind_int(stmt, 6, offer.m_offerer_reliability);
    sqlite3_bind_int(stmt, 7, offer.m_coin_from);
    sqlite3_bind_int(stmt, 8, offer.m_coin_to);
    sqlite3_bind_int64(stmt, 9, offer.m_amount_from);
    sqlite3_bind_int64(stmt, 10, offer.m_amount_to);
    sqlite3_bind_int(stmt, 11, offer.m_lock_type);
    sqlite3_bind_int(stmt, 12, offer.m_lock_time_1);
    sqlite3_bind_int(stmt, 13, offer.m_lock_time_2);
    sqlite3_bind_int64(stmt, 14, offer.m_fee_rate_from);
    sqlite3_bind_int64(stmt, 15, offer.m_fee_rate_to);
    sqlite3_bind_int64(stmt, 16, offer.m_expire_at);
    sqlite3_bind_int64(stmt, 17, offer.m_received_at);
    sqlite3_bind_int(stmt, 18, offer.m_chosen ? 1 : 0);
    sqlite3_bind_int(stmt, 19, offer.m_state);
    sqlite3_bind_int64(stmt, 20, offer.m_accepted_at);
    sqlite3_bind_int(stmt, 21, offer.m_day_key_count);
    bind_blob(22, offer.m_pubkey_a);
    bind_blob(23, offer.m_pubkey_b);
    bind_blob(24, offer.m_kbs_dleag);
    bind_blob(25, offer.m_kbv);
    bind_blob(26, offer.m_accept_utxos);
    bind_blob(27, offer.m_change_script);
    bind_blob(28, offer.m_coin_to_dest);
    bind_blob(29, offer.m_fee_outputs);
    bind_blob(30, offer.m_core_token_fees);
    bind_blob(31, offer.m_provider_key);
    sqlite3_bind_int(stmt, 32, offer.m_provider_label_changed ? 1 : 0);
    sqlite3_bind_int(stmt, 33, offer.m_message_net);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadOffer(OfferData &offer, const std::vector<unsigned char> &offer_id)
{
    sqlite3_stmt *stmt;

    std::string sql = std::string("SELECT ") + offer_columns + " FROM offers WHERE offer_id = ?;";

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_blob(stmt, 1, offer_id.data(), offer_id.size(), SQLITE_STATIC);

    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        readOffer(stmt, offer);
        rv = 0;
    } else if (rc != SQLITE_DONE) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadOffers(std::vector<OfferData> &offers, const RequestId &request_id, bool chosen_only)
{
    offers.clear();
    sqlite3_stmt *stmt;

    std::string sql = std::string("SELECT ") + offer_columns +
                      " FROM offers WHERE request_id = ? AND (? = 0 OR chosen = 1)"
                      " ORDER BY received_at, offer_id;";

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_blob(stmt, 1, request_id.data(), request_id.size(), SQLITE_STATIC);
    sqlite3_bind_int(stmt, 2, chosen_only ? 1 : 0);

    int rv = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        OfferData offer;
        readOffer(stmt, offer);
        offers.push_back(std::move(offer));
    }
    if (rc != SQLITE_DONE) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::setOfferChosen(const std::vector<unsigned char> &offer_id, bool chosen)
{
    sqlite3_stmt *stmt;

    const char *sql = "UPDATE offers SET chosen = ? WHERE offer_id = ?;";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_int(stmt, 1, chosen ? 1 : 0);
    sqlite3_bind_blob(stmt, 2, offer_id.data(), offer_id.size(), SQLITE_STATIC);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    if (rv == 0 && sqlite3_changes(m_db) < 1) {
        return 1;
    }
    return rv;
}

int BSXDB::saveOfferAccept(const OfferData &offer)
{
    sqlite3_stmt *stmt;

    const char *sql = "UPDATE offers SET chosen = 1, accepted_at = ?, day_key_count = ?,"
                      " pubkey_a = ?, pubkey_b = ?, kbs_dleag = ?, kbv = ?, accept_utxos = ?,"
                      " change_script = ?, coin_to_dest = ? WHERE offer_id = ?;";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    auto bind_blob = [stmt](int col, const std::vector<unsigned char> &in) {
        sqlite3_bind_blob(stmt, col, in.data(), in.size(), SQLITE_STATIC);
    };
    sqlite3_bind_int64(stmt, 1, offer.m_accepted_at);
    sqlite3_bind_int(stmt, 2, offer.m_day_key_count);
    bind_blob(3, offer.m_pubkey_a);
    bind_blob(4, offer.m_pubkey_b);
    bind_blob(5, offer.m_kbs_dleag);
    bind_blob(6, offer.m_kbv);
    bind_blob(7, offer.m_accept_utxos);
    bind_blob(8, offer.m_change_script);
    bind_blob(9, offer.m_coin_to_dest);
    bind_blob(10, offer.m_offer_id);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    if (rv == 0 && sqlite3_changes(m_db) < 1) {
        return 1;
    }
    return rv;
}

int BSXDB::setOfferRevoked(const std::vector<unsigned char> &offer_id)
{
    sqlite3_stmt *stmt;

    std::string sql = strprintf("UPDATE offers SET state = %d"
                                " WHERE offer_id = ? AND chosen = 0 AND state = %d;",
                                OfferStates::REVOKED, OfferStates::RECEIVED);

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_blob(stmt, 1, offer_id.data(), offer_id.size(), SQLITE_STATIC);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    if (rv == 0 && sqlite3_changes(m_db) < 1) {
        return ReturnTypes::DUPLICATE;
    }
    return rv;
}

int BSXDB::setOfferRejected(const std::vector<unsigned char> &offer_id)
{
    sqlite3_stmt *stmt;

    std::string sql = strprintf("UPDATE offers SET state = %d, chosen = 0"
                                " WHERE offer_id = ? AND chosen = 1;",
                                OfferStates::REJECTED);

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_blob(stmt, 1, offer_id.data(), offer_id.size(), SQLITE_STATIC);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    if (rv == 0 && sqlite3_changes(m_db) < 1) {
        return 1;
    }
    return rv;
}

int BSXDB::saveMainExtkey(const std::vector<unsigned char> &encrypted_extkey,
                          const std::vector<unsigned char> &encrypted_mnemonic,
                          const std::string &birthday)
{
    sqlite3_stmt *stmt;

    const char *sql = "INSERT INTO main_extkey (encrypted_extkey, encrypted_mnemonic, birthday)"
                      " VALUES (?, ?, ?);";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_blob(stmt, 1, encrypted_extkey.data(), encrypted_extkey.size(), SQLITE_STATIC);
    if (encrypted_mnemonic.empty()) {
        sqlite3_bind_null(stmt, 2);
    } else {
        sqlite3_bind_blob(stmt, 2, encrypted_mnemonic.data(), encrypted_mnemonic.size(),
                          SQLITE_STATIC);
    }
    if (birthday.empty()) {
        sqlite3_bind_null(stmt, 3);
    } else {
        sqlite3_bind_text(stmt, 3, birthday.c_str(), -1, SQLITE_STATIC);
    }

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::updateMainExtkey(const std::vector<unsigned char> &encrypted_extkey,
                            const std::vector<unsigned char> &encrypted_mnemonic)
{
    sqlite3_stmt *stmt;

    const char *sql = "UPDATE main_extkey SET encrypted_extkey = ?, encrypted_mnemonic = ?;";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_blob(stmt, 1, encrypted_extkey.data(), encrypted_extkey.size(), SQLITE_STATIC);
    if (encrypted_mnemonic.empty()) {
        sqlite3_bind_null(stmt, 2);
    } else {
        sqlite3_bind_blob(stmt, 2, encrypted_mnemonic.data(), encrypted_mnemonic.size(),
                          SQLITE_STATIC);
    }

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    } else if (sqlite3_changes(m_db) != 1) {
        LOGE("updateMainExtkey: no main extkey row.");
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadMainMnemonic(std::vector<unsigned char> &encrypted_mnemonic, std::string &birthday)
{
    sqlite3_stmt *stmt;

    const char *sql = "SELECT encrypted_mnemonic, birthday FROM main_extkey";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        const void *data = sqlite3_column_blob(stmt, 0);
        const size_t data_size = sqlite3_column_bytes(stmt, 0);
        encrypted_mnemonic.assign((const unsigned char *)data,
                                  (const unsigned char *)data + (data ? data_size : 0));
        const unsigned char *text = sqlite3_column_text(stmt, 1);
        birthday = text ? (const char *)text : "";
        rv = encrypted_mnemonic.empty() ? 2 : 0;
    } else if (rc == SQLITE_ERROR) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    } else if (rc == SQLITE_DONE) {
        rv = 2;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadMainExtkey(std::vector<unsigned char> &encrypted_extkey)
{
    sqlite3_stmt *stmt;

    const char *sql = "SELECT encrypted_extkey FROM main_extkey";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        const void *data = sqlite3_column_blob(stmt, 0);
        size_t data_size = sqlite3_column_bytes(stmt, 0);
        encrypted_extkey.resize(data_size);
        if (data_size) {
            memcpy(encrypted_extkey.data(), data, data_size);
        }
        rv = 0;
    } else if (rc == SQLITE_ERROR) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    } else if (rc == SQLITE_DONE) {
        rv = 2;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::saveSwapKey(const std::vector<unsigned char> &key,
                       const std::vector<unsigned char> &swap_id, int key_type)
{
    sqlite3_stmt *stmt;

    const char *sql = "INSERT INTO swapkeys (swap_id, key_type, key)"
                      " VALUES (@swap_id, @key_type, @key);";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindDataVector(stmt, "@swap_id", swap_id) ||
        0 != bindInt(stmt, "@key_type", key_type) || 0 != bindDataVector(stmt, "@key", key)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::loadSwapKey(std::vector<unsigned char> &key, const std::vector<unsigned char> &swap_id,
                       int key_type)
{
    sqlite3_stmt *stmt;

    const char *sql = "SELECT key FROM swapkeys"
                      " WHERE swap_id = ? AND key_type = ?";

    int rc = sqlite3_prepare_v2(m_db, sql, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    sqlite3_bind_blob(stmt, 1, swap_id.data(), swap_id.size(), SQLITE_STATIC);
    sqlite3_bind_int(stmt, 2, key_type);

    int rv = 1;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        const void *key_data = sqlite3_column_blob(stmt, 0);
        size_t key_size = sqlite3_column_bytes(stmt, 0);
        key.resize(key_size);
        memcpy(key.data(), key_data, key_size);
        rv = 0;
    } else if (rc == SQLITE_ERROR) {
        LOGE("Error from select: %s", sqlite3_errmsg(m_db));
    } else if (rc == SQLITE_DONE) {
        LOGW("No row found.");
        rv = 2;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::saveAction(int64_t &rowid, const Action &action)
{
    sqlite3_stmt *stmt;

    const char *sql_select = "SELECT action_id FROM actions WHERE active_ind = 1"
                             " AND linked_type = @linked_type AND linked_id = @linked_id"
                             " AND action_type = @action_type LIMIT 1;";
    int rc_select = sqlite3_prepare_v2(m_db, sql_select, -1, &stmt, 0);
    if (rc_select != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt(stmt, "@linked_type", action.m_linked_type) ||
        0 != bindDataVector(stmt, "@linked_id", action.m_linked_id) ||
        0 != bindInt(stmt, "@action_type", action.m_action_type)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        rowid = sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
        LOGD("Action already queued.");
        return 0;
    }
    sqlite3_finalize(stmt);

    const char *sql_insert = "INSERT INTO actions (active_ind, created_at, trigger_at, num_tries, "
                             "linked_type, linked_id, "
                             "action_type, action_data)"
                             " VALUES (1, @created_at, @trigger_at, @num_tries, @linked_type, "
                             "@linked_id, @action_type, @action_data);";
    int rc = sqlite3_prepare_v2(m_db, sql_insert, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    if (0 != bindInt64(stmt, "@created_at", action.m_created_at) ||
        0 != bindInt64(stmt, "@trigger_at", action.m_trigger_at) ||
        0 != bindInt(stmt, "@num_tries", action.m_num_tries) ||
        0 != bindInt(stmt, "@linked_type", action.m_linked_type) ||
        0 != bindDataVector(stmt, "@linked_id", action.m_linked_id) ||
        0 != bindInt(stmt, "@action_type", action.m_action_type) ||
        0 != bindDataVector(stmt, "@action_data", action.m_action_data)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::getActions(std::vector<Action> &actions, const std::vector<FilterData> &filters)
{
    sqlite3_stmt *stmt;

    std::string retrieve_columns, filter_columns;
    const db::Table *actions_schema = db::get_table_schema("actions");
    if (!actions_schema) {
        LOGE("Failed to get table definition: %s", "actions");
        return 2;
    }
    for (const auto &col : actions_schema->m_columns) {
        retrieve_columns += std::string(retrieve_columns.size() ? "," : "") + col.m_name;
    }

    if (0 != expandFilterColumns(filter_columns, filters)) {
        LOGE("Failed to expand filter columns");
        return 1;
    }
    std::string sql = strprintf("SELECT %s FROM actions"
                                " WHERE 1 = 1 %s",
                                retrieve_columns, filter_columns);

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindFilterData(stmt, filters)) {
        LOGE("Failed to bind filter data");
        sqlite3_finalize(stmt);
        return 1;
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        Action action;
        setInt64(stmt, "action_id", action.m_action_id);
        setInt64(stmt, "created_at", action.m_created_at);
        setInt64(stmt, "trigger_at", action.m_trigger_at);
        setInt(stmt, "num_tries", action.m_num_tries);
        setInt(stmt, "linked_type", action.m_linked_type);
        setDataVector(stmt, "linked_id", action.m_linked_id);
        setInt(stmt, "action_type", action.m_action_type);
        setDataVector(stmt, "action_data", action.m_action_data);
        actions.push_back(action);
    }
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "actions", sqlite3_errmsg(m_db));
    }

    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : 1;
}

int BSXDB::removeRows(const char *table_name, const std::vector<FilterData> &filters)
{
    sqlite3_stmt *stmt;
    std::string filter_columns;
    if (0 != expandFilterColumns(filter_columns, filters)) {
        LOGE("Failed to expand filter columns");
        return 1;
    }
    std::string sql = strprintf("DELETE FROM %s"
                                " WHERE 1 = 1 %s",
                                table_name, filter_columns);

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    if (0 != bindFilterData(stmt, filters)) {
        LOGE("Failed to bind filter data");
        sqlite3_finalize(stmt);
        return 1;
    }

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::removeActions(const std::vector<FilterData> &filters)
{
    return removeRows("actions", filters);
}

int BSXDB::updateAction(const Action &action, const std::vector<std::string> *fields)
{

    sqlite3_stmt *stmt;

    std::string sql_query = "UPDATE actions SET ";
    size_t updated_columns{0};
    if (fields) {
        for (const auto &col_name : *fields) {
            if (updated_columns) {
                sql_query += ",";
            }
            sql_query += col_name + "=@" + col_name;
            updated_columns++;
        }
    } else {
        const db::Table *actions_schema = db::get_table_schema("actions");
        if (!actions_schema) {
            LOGE("Failed to get table definition: %s", "actions");
            return 2;
        }

        for (const auto &col : actions_schema->m_columns) {
            if (col.m_name == "id") {
                continue;
            }
            if (updated_columns) {
                sql_query += ",";
            }
            sql_query += col.m_name + "=@" + col.m_name;
            updated_columns++;
        }
    }

    sql_query += " WHERE action_id = @action_id";

    int rc = sqlite3_prepare_v2(m_db, sql_query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt(stmt, "@action_id", action.m_action_id)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }

    bindInt(stmt, "@active_ind", action.m_active_ind);
    bindInt64(stmt, "@created_at", action.m_created_at);
    bindInt64(stmt, "@trigger_at", action.m_trigger_at);
    bindInt(stmt, "@num_tries", action.m_num_tries);
    bindInt(stmt, "@linked_type", action.m_linked_type);
    bindDataVector(stmt, "@linked_id", action.m_linked_id);
    bindInt(stmt, "@action_type", action.m_action_type);
    bindDataVector(stmt, "@action_data", action.m_action_data);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::logEvent(const std::vector<unsigned char> &swap_id, Event &new_event)
{
    sqlite3_stmt *stmt{nullptr};

    const char *sql_insert = "INSERT INTO eventlog (active_ind, created_at, swap_id, linked_type, "
                             "linked_id, event_type, event_sub_type, "
                             "event_msg, event_data, visible)"
                             " VALUES (1, @created_at, @swap_id, @linked_type, @linked_id, "
                             "@event_type, @event_sub_type, @event_msg, @event_data, @visible);";
    int rc = sqlite3_prepare_v2(m_db, sql_insert, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    new_event.m_created_at = getTime();
    new_event.m_visible = new_event.m_visible && EventLogTypes::visible(new_event.m_event_type);

    if (0 != bindInt64(stmt, "@created_at", new_event.m_created_at) ||
        0 != bindDataVector(stmt, "@swap_id", swap_id) ||
        0 != bindInt(stmt, "@linked_type", new_event.m_linked_type) ||
        0 != bindDataVector(stmt, "@linked_id", new_event.m_linked_id) ||
        0 != bindInt(stmt, "@event_type", new_event.m_event_type) ||
        0 != bindInt(stmt, "@event_sub_type", new_event.m_event_sub_type) ||
        0 != bindText(stmt, "@event_msg", new_event.m_event_msg) ||
        0 != bindInt(stmt, "@event_data", new_event.m_event_data_int) ||
        0 != bindInt(stmt, "@visible", new_event.m_visible ? 1 : 0)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    new_event.m_event_id = sqlite3_last_insert_rowid(m_db);
    notifyEvent(new_event);

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::logEvent(const std::vector<unsigned char> &swap_id, int concept_type,
                    const std::vector<unsigned char> &linked_id, int event_type, int event_sub_type,
                    int event_data)
{
    Event new_event = {.m_linked_type = concept_type,
                       .m_linked_id = linked_id,
                       .m_event_type = event_type,
                       .m_event_sub_type = event_sub_type,
                       .m_event_data_int = event_data};
    return logEvent(swap_id, new_event);
}

int BSXDB::logEvent(const std::vector<unsigned char> &swap_id, int event_type,
                    std::string &event_description, int event_sub_type)
{
    Event new_event = {.m_event_type = event_type,
                       .m_event_sub_type = event_sub_type,
                       .m_event_msg = event_description};
    return logEvent(swap_id, new_event);
}

int BSXDB::logEvent(const std::vector<unsigned char> &swap_id, int event_type, int event_sub_type)
{
    Event new_event = {.m_event_type = event_type, .m_event_sub_type = event_sub_type};
    return logEvent(swap_id, new_event);
}

int BSXDB::getEvents(std::vector<Event> &events, const std::vector<FilterData> &filters)
{
    sqlite3_stmt *stmt;

    std::string filter_columns;
    if (0 != expandFilterColumns(filter_columns, filters)) {
        LOGE("Failed to expand filter columns");
        return 1;
    }

    std::string sql = strprintf("SELECT event_id, linked_type, linked_id, created_at, event_type, "
                                "event_sub_type, event_msg, event_data, visible FROM eventlog"
                                " WHERE 1 = 1 %s ORDER BY event_id ASC",
                                filter_columns);

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindFilterData(stmt, filters)) {
        LOGE("Failed to bind filter data");
        sqlite3_finalize(stmt);
        return 1;
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        Event event;
        event.m_event_id = sqlite3_column_int(stmt, 0);
        event.m_linked_type = sqlite3_column_int(stmt, 1);
        setDataVector(stmt, 2, event.m_linked_id);
        event.m_created_at = sqlite3_column_int64(stmt, 3);
        event.m_event_type = sqlite3_column_int(stmt, 4);
        event.m_event_sub_type = sqlite3_column_int(stmt, 5);
        event.m_event_msg = (const char *)sqlite3_column_text(stmt, 6);
        event.m_event_data_int = sqlite3_column_int(stmt, 7);
        event.m_visible = sqlite3_column_int(stmt, 8) != 0;
        events.push_back(std::move(event));
    }
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from \"%s\": %s", "eventlog", sqlite3_errmsg(m_db));
    }

    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : 1;
}

int BSXDB::countEvents(int64_t &num_events, const std::vector<FilterData> &filters)
{
    sqlite3_stmt *stmt;
    num_events = 0;

    std::string filter_columns;
    if (0 != expandFilterColumns(filter_columns, filters)) {
        LOGE("Failed to expand filter columns");
        return 1;
    }

    std::string sql = strprintf("SELECT COUNT(*) FROM eventlog"
                                " WHERE 1 = 1 %s",
                                filter_columns);

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindFilterData(stmt, filters)) {
        LOGE("Failed to bind filter data");
        sqlite3_finalize(stmt);
        return 1;
    }

    if ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        num_events = sqlite3_column_int64(stmt, 0);
    } else {
        LOGE("Selecting from \"%s\": %s", "eventlog", sqlite3_errmsg(m_db));
        sqlite3_finalize(stmt);
        return 1;
    }

    sqlite3_finalize(stmt);
    return 0;
}

int BSXDB::insertBlockIndex(int coin_type, const BlockIndexData &bi_data)
{
    sqlite3_stmt *stmt{nullptr};

    std::string insert_columns, insert_values;
    const db::Table *table_schema = db::get_table_schema("blockindex");
    if (!table_schema) {
        LOGE("Failed to get table definition: %s", "blockindex");
        return 2;
    }
    for (const auto &col : table_schema->m_columns) {
        if (col.m_name == "id") {
            continue;
        }
        insert_columns += std::string(insert_columns.size() ? "," : "") + col.m_name;
        insert_values += std::string(insert_values.size() ? "," : "") + "@" + col.m_name;
    }

    std::string sql_insert = strprintf("INSERT INTO blockindex (%s)"
                                       " VALUES (%s) ",
                                       insert_columns, insert_values);
    sql_insert += " ON CONFLICT(coin_type, block_height) DO UPDATE SET ";
    size_t upserted_columns{0};
    for (const auto &col : table_schema->m_columns) {
        if (col.m_name == "id") {
            continue;
        }
        if (upserted_columns) {
            sql_insert += ",";
        }
        sql_insert += col.m_name + "=excluded." + col.m_name;
        upserted_columns++;
    }
    int rc = sqlite3_prepare_v2(m_db, sql_insert.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }

    bindInt(stmt, "@coin_type", coin_type);
    bindInt(stmt, "@block_height", bi_data.m_block_height);
    bindDataVector(stmt, "@header_data", bi_data.m_header_data);
    bindDataVector(stmt, "@chain_work", bi_data.m_chain_work);
    bindInt64(stmt, "@block_time", bi_data.m_block_time);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::expireBlockIndices(int &num_removed, int coin_type, int below_height, int64_t expired_at)
{
    sqlite3_stmt *stmt;
    // A NULL block_time never matches, so rows of unknown age are kept.
    const char *sql_delete = "DELETE FROM blockindex WHERE coin_type = @coin_type"
                             " AND block_height < @below_height AND block_time <= @expired_at;";
    int rc = sqlite3_prepare_v2(m_db, sql_delete, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt(stmt, "@coin_type", coin_type) ||
        0 != bindInt(stmt, "@below_height", below_height) ||
        0 != bindInt64(stmt, "@expired_at", expired_at)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }
    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    } else {
        num_removed = sqlite3_changes(m_db);
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::deleteBlockIndicesAbove(int coin_type, int above_height)
{
    sqlite3_stmt *stmt;
    const char *sql_delete = "DELETE FROM blockindex WHERE coin_type = @coin_type"
                             " AND block_height > @above_height;";
    int rc = sqlite3_prepare_v2(m_db, sql_delete, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt(stmt, "@coin_type", coin_type) ||
        0 != bindInt(stmt, "@above_height", above_height)) {
        LOGE("Failed to bind parameters.");
        sqlite3_finalize(stmt);
        return 1;
    }
    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }
    sqlite3_finalize(stmt);
    return rv;
}

int BSXDB::getAnchorHeader(BlockIndexData &bi_data, int coin_type, int max_height)
{
    DBCursor cursor;
    QueryOptions query_opts;
    // Only an anchor carries chain_work, and only an anchor can start a chain,
    // so the highest row below max_height is the wrong one unless it is one.
    query_opts.m_filters = {FilterData("block_height", ComparisonTypes::LTE, max_height),
                            FilterData("chain_work", ComparisonTypes::LENGTH_EQUAL, (int64_t)32)};
    query_opts.m_sorts = {SortData("block_height", SortTypes::DESC)};
    query_opts.m_limit = 1;
    int rv = prepareBlockIndexQuery(cursor, coin_type, query_opts);
    if (rv != 0) {
        closeCursor(cursor);
        return rv;
    }
    rv = stepBlockIndexQuery(cursor, bi_data);
    closeCursor(cursor);
    return rv;
}

int BSXDB::prepareBlockIndexQuery(DBCursor &cursor, int coin_type, const QueryOptions &query_opts)
{
    std::string filter_columns, sort_columns, offset_str, limit_str;
    if (0 != expandFilterColumns(filter_columns, query_opts.m_filters)) {
        LOGE("Failed to expand filter columns");
        return 1;
    }
    if (0 != expandSortColumns(sort_columns, query_opts.m_sorts)) {
        LOGE("Failed to expand sort columns");
        return 1;
    }

    if (query_opts.m_offset) {
        offset_str = " OFFSET :query_offset_val";
    }
    if (query_opts.m_limit) {
        limit_str = " LIMIT :query_limit_val";
    }

    std::string sql = strprintf("SELECT block_height, header_data, chain_work, block_time"
                                " FROM blockindex"
                                " WHERE coin_type = :coin_type %s %s %s %s",
                                filter_columns, sort_columns, offset_str, limit_str);

    int rc = sqlite3_prepare_v2(m_db, sql.c_str(), -1, &cursor.m_stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    if (0 != bindInt(cursor.m_stmt, ":coin_type", coin_type) ||
        0 != bindFilterData(cursor.m_stmt, query_opts.m_filters)) {
        LOGE("Failed to bind filter data");
        sqlite3_finalize(cursor.m_stmt);
        return 1;
    }
    if (query_opts.m_offset) {
        bindInt64(cursor.m_stmt, ":query_offset_val", query_opts.m_offset);
    }
    if (query_opts.m_limit) {
        bindInt64(cursor.m_stmt, ":query_limit_val", query_opts.m_limit);
    }

    return 0;
}

int BSXDB::stepBlockIndexQuery(DBCursor &cursor, BlockIndexData &bi_data)
{
    int rc = sqlite3_step(cursor.m_stmt);
    if (rc == SQLITE_ROW) {
        bi_data.m_block_height = sqlite3_column_int(cursor.m_stmt, 0);
        setDataVector(cursor.m_stmt, 1, bi_data.m_header_data);
        setDataVector(cursor.m_stmt, 2, bi_data.m_chain_work);
        bi_data.m_block_time = sqlite3_column_int64(cursor.m_stmt, 3);
    } else if (rc == SQLITE_DONE) {
        return 2;
    } else {
        LOGE("Selecting from \"%s\": %s", "blockindex", sqlite3_errmsg(m_db));
        return 1;
    }
    return 0;
}

int BSXDB::closeCursor(DBCursor &cursor)
{
    if (!cursor.m_stmt) {
        LOGE("Cursor not open");
        return 1;
    }
    sqlite3_finalize(cursor.m_stmt);
    cursor.m_stmt = nullptr;
    return 0;
}

int BSXDB::setDebugFlag(int linked_ind, const std::vector<unsigned char> &linked_id, int flag)
{
    sqlite3_stmt *stmt;
    const char *sql_insert =
        "INSERT INTO links (active_ind, created_at, link_type, from_type, from_id, "
        "to_type)"
        " VALUES (1, @created_at, @link_type, @from_type, @from_id, "
        "@to_type);";
    int rc = sqlite3_prepare_v2(m_db, sql_insert, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return 1;
    }
    time_t now = getTime();
    sqlite3_bind_int64(stmt, 1, now);
    sqlite3_bind_int(stmt, 2, LinkTypes::DEBUG_FLAG);
    sqlite3_bind_int(stmt, 3, linked_ind);
    sqlite3_bind_blob(stmt, 4, linked_id.data(), linked_id.size(), SQLITE_STATIC);
    sqlite3_bind_int(stmt, 5, flag);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(m_db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    return rv;
}

bool BSXDB::haveDebugFlag(const std::vector<unsigned char> &swap_id, int flag)
{

    sqlite3_stmt *stmt;
    const char *sql_str =
        "SELECT EXISTS(SELECT 1 FROM swapinfo AS s WHERE s.swap_id = @swap_id AND EXISTS (SELECT 1 FROM links AS l WHERE l.active_ind = 1 "
        " AND l.link_type = @link_type AND l.from_type = @from_type AND l.from_id = s.request_id AND l.to_type = @to_type))";
    int rc = sqlite3_prepare_v2(m_db, sql_str, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(m_db));
        return true; // Fail enabling debug
    }

    sqlite3_bind_blob(stmt, 1, swap_id.data(), swap_id.size(), SQLITE_STATIC);
    sqlite3_bind_int(stmt, 2, LinkTypes::DEBUG_FLAG);
    sqlite3_bind_int(stmt, 3, Concepts::SWAP_REQUEST);
    sqlite3_bind_int(stmt, 4, flag);

    bool exists = true; // Fail enabling debug
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
        LOGE("Query failed: %s", sqlite3_errmsg(m_db));
    } else {
        exists = sqlite3_column_int(stmt, 0);
    }

    sqlite3_finalize(stmt);
    return exists;
}

static std::string filter_param(size_t n) { return ":filter_" + std::to_string(n); }

int BSXDB::expandFilterColumns(std::string &filter_columns, const std::vector<FilterData> &filters)
{
    for (size_t n = 0; n < filters.size(); ++n) {
        const auto &filter = filters[n];
        const std::string param = filter_param(n);
        std::string comparison_type;
        std::string compare_with = filter.m_column_name;
        switch (filter.m_compare_type) {
            case ComparisonTypes::EQUAL:
                comparison_type = "=";
                break;
            case ComparisonTypes::GT:
                comparison_type = ">";
                break;
            case ComparisonTypes::LT:
                comparison_type = "<";
                break;
            case ComparisonTypes::GTE:
                comparison_type = ">=";
                break;
            case ComparisonTypes::LTE:
                comparison_type = "<=";
                break;
            case ComparisonTypes::LENGTH_EQUAL:
                comparison_type = "=";
                compare_with = "length(" + filter.m_column_name + ")";
                break;
            case ComparisonTypes::NOT_EQUAL:
                comparison_type = "!=";
                break;
            case ComparisonTypes::IN:
            case ComparisonTypes::NOT_IN: {
                const bool is_in = filter.m_compare_type == ComparisonTypes::IN;
                if (filter.m_int_list.empty()) {
                    // Nothing is in an empty set, and nothing is excluded by one.
                    if (is_in) {
                        filter_columns += " AND 0";
                    }
                    continue;
                }
                std::string placeholders;
                for (size_t i = 0; i < filter.m_int_list.size(); ++i) {
                    if (i > 0) {
                        placeholders += ", ";
                    }
                    placeholders += param + "_" + std::to_string(i);
                }
                filter_columns += " AND " + filter.m_column_name + (is_in ? " IN (" : " NOT IN (") +
                                  placeholders + ")";
                continue;
            }
            default:
                LOGE("Failed to convert comparison type %d", (int)filter.m_compare_type);
                return 1;
        }
        filter_columns += " AND " + compare_with + " " + comparison_type + " " + param;
    }

    return 0;
}

int BSXDB::expandSortColumns(std::string &sort_columns, const std::vector<SortData> &sorts)
{
    if (sorts.size() < 1) {
        return 0;
    }
    sort_columns = " ORDER BY ";
    int sort_count{0};
    for (const auto &sort : sorts) {
        sort_columns += (sort_count ? " ," : "") + sort.m_column_name +
                        (sort.m_sort_dir == SortTypes::ASC ? " ASC" : " DESC");
        sort_count++;
    }

    return 0;
}

int BSXDB::bindFilterData(sqlite3_stmt *stmt, const std::vector<FilterData> &filters)
{
    for (size_t n = 0; n < filters.size(); ++n) {
        const auto &filter = filters[n];
        const std::string param = filter_param(n);
        if (filter.m_compare_type == ComparisonTypes::IN ||
            filter.m_compare_type == ComparisonTypes::NOT_IN) {
            for (size_t i = 0; i < filter.m_int_list.size(); ++i) {
                std::string list_index = param + "_" + std::to_string(i);
                int list_param = sqlite3_bind_parameter_index(stmt, list_index.c_str());
                if (list_param < 1) {
                    LOGE("Could not find parameter index: %s", list_index.c_str());
                    return 2;
                }
                sqlite3_bind_int64(stmt, list_param, filter.m_int_list[i]);
            }
            continue;
        }
        int index = sqlite3_bind_parameter_index(stmt, param.c_str());
        if (index < 1) {
            LOGE("Could not find parameter index: %s", param.c_str());
            return 2;
        }
        if (filter.m_data_type == db::CT_BYTES) {
            sqlite3_bind_blob(stmt, index, filter.m_bytes_data.data(), filter.m_bytes_data.size(),
                              SQLITE_STATIC);
        } else if (filter.m_data_type == db::CT_INT64) {
            sqlite3_bind_int64(stmt, index, filter.m_int_data);
        } else if (filter.m_data_type == db::CT_INT) {
            sqlite3_bind_int64(stmt, index, filter.m_int_data);
        } else {
            LOGE("Unknown parameter type for: %s", filter.m_column_name.c_str());
            return 2;
        }
    }
    return 0;
}

int BSXDB::bindRowData(sqlite3_stmt *stmt, const std::vector<FieldData> &columns)
{
    for (const auto &column : columns) {
        std::string str_index = ":" + column.m_column_name;
        int index = sqlite3_bind_parameter_index(stmt, str_index.c_str());
        if (index < 1) {
            LOGE("Could not find parameter index: %s", str_index.c_str());
            return 2;
        }
        if (column.m_data_type == db::CT_BYTES) {
            sqlite3_bind_blob(stmt, index, column.m_bytes_data.data(), column.m_bytes_data.size(),
                              SQLITE_STATIC);
        } else if (column.m_data_type == db::CT_INT64) {
            sqlite3_bind_int64(stmt, index, column.m_int_data);
        } else if (column.m_data_type == db::CT_INT) {
            sqlite3_bind_int64(stmt, index, column.m_int_data);
        } else {
            LOGE("Unknown parameter type for: %s", str_index.c_str());
            return 2;
        }
    }
    return 0;
}

int BSXDB::bindSwapInfoData(sqlite3_stmt *stmt, const SwapInfo &swap_info)
{
    bindInt(stmt, "@protocol_version", swap_info.m_protocol_version);
    bindInt64(stmt, "@created_at", swap_info.m_created_at);
    bindInt(stmt, "@day_key_count", swap_info.m_day_key_count);
    bindInt64(stmt, "@expire_at", swap_info.m_expire_at);
    bindDataVector(stmt, "@swap_id", swap_info.m_swap_id);
    bindDataVector(stmt, "@request_id", swap_info.m_request_id);
    bindDataVector(stmt, "@offer_id", swap_info.m_offer_id);
    bindInt(stmt, "@state", swap_info.m_state);
    bindInt(stmt, "@coin_from", swap_info.m_coin_from);
    bindInt(stmt, "@coin_to", swap_info.m_coin_to);
    bindInt(stmt, "@initiating", swap_info.m_initiating);
    bindInt(stmt, "@participating", swap_info.m_participating);
    bindInt64(stmt, "@amount_from", swap_info.m_amount_from);
    bindInt64(stmt, "@amount_to", swap_info.m_amount_to);
    bindInt64(stmt, "@fee_rate_from", swap_info.m_fee_rate_from);
    bindInt64(stmt, "@fee_rate_to", swap_info.m_fee_rate_to);
    bindInt(stmt, "@lock_type", swap_info.m_lock_type);
    bindInt(stmt, "@lock_time_1", swap_info.m_lock_time_1);
    bindInt(stmt, "@lock_time_2", swap_info.m_lock_time_2);
    bindDataVector(stmt, "@Kal", swap_info.m_Kal);
    bindDataVector(stmt, "@Kaf", swap_info.m_Kaf);
    bindDataVector(stmt, "@Kbl", swap_info.m_Kbl);
    bindDataVector(stmt, "@Kbf", swap_info.m_Kbf);
    bindDataVector(stmt, "@Kbl_a", swap_info.m_Kbl_a);
    bindDataVector(stmt, "@Kbf_a", swap_info.m_Kbf_a);
    bindDataVector(stmt, "@lock_tx_a", swap_info.m_lock_tx_a);
    bindDataVector(stmt, "@lock_tx_a_script", swap_info.m_lock_tx_a_script);
    bindInt(stmt, "@lock_a_txo_n", swap_info.m_lock_a_txo_n);
    bindDataVector(stmt, "@lock_spend_tx_a", swap_info.m_lock_spend_tx_a);
    bindDataVector(stmt, "@lock_refund_tx_a", swap_info.m_lock_refund_tx_a);
    bindDataVector(stmt, "@lock_refund_spend_tx_a", swap_info.m_lock_refund_spend_tx_a);
    bindDataVector(stmt, "@change_script", swap_info.m_change_script);
    bindDataVector(stmt, "@script_to", swap_info.m_script_to);
    bindDataVector(stmt, "@lock_tx_spend_a_vout", swap_info.m_lock_tx_spend_a_vout);
    bindDataVector(stmt, "@lock_tx_spend_a_otves_l", swap_info.m_lock_tx_spend_a_otves_l);
    bindDataVector(stmt, "@lock_tx_spend_a_sig_f", swap_info.m_lock_tx_spend_a_sig_f);
    bindDataVector(stmt, "@lock_tx_refund_a_sig_l", swap_info.m_lock_tx_refund_a_sig_l);
    bindDataVector(stmt, "@lock_tx_refund_a_sig_f", swap_info.m_lock_tx_refund_a_sig_f);
    bindDataVector(stmt, "@lock_tx_refund_spend_a_otves_f",
                   swap_info.m_lock_tx_refund_spend_a_otves_f);
    bindInt(stmt, "@chain_from_height", swap_info.m_chain_from_height);
    bindInt(stmt, "@chain_to_height", swap_info.m_chain_to_height);
    bindDataVector(stmt, "@fee_outputs", swap_info.m_fee_outputs);
    bindDataVector(stmt, "@kal_sig", swap_info.m_kal_sig);
    bindDataVector(stmt, "@lock_spend_a_fee_outputs", swap_info.m_lock_spend_a_fee_outputs);
    bindDataVector(stmt, "@lock_spend_b_fee_outputs", swap_info.m_lock_spend_b_fee_outputs);
    bindInt64(stmt, "@lock_b_scan_height", swap_info.m_lock_b_scan_height);
    bindInt64(stmt, "@lock_sigs_at", swap_info.m_lock_sigs_at);
    bindInt(stmt, "@change_as_given", swap_info.m_change_as_given);
    bindDataVector(stmt, "@bsx_bid_id", swap_info.m_bsx_bid_id);
    bindDataVector(stmt, "@kbsl_dleag", swap_info.m_kbsl_dleag);
    return 0;
}
} // namespace bsx
