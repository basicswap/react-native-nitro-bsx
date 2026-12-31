/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "schema.h"
#include "bsx/types.h"
#include "contrib/sqlite3mc_amalgamation.h"
#include "messages_npb.h"
#include "util/log.h"
#include "util/str.h"
#include "util/tinyformat.h"
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace bsx {
namespace db {
const static int CURRENT_DB_VERSION = 31;
const static int CURRENT_DB_DATA_VERSION = 3;

std::vector<Table> tables = {
    Table("kvint",
          {
              Column("key", CT_STRING, true),
              Column("value", CT_INT),
          }),
    Table("kvstring",
          {
              Column("key", CT_STRING, true),
              Column("value", CT_STRING),
          }),
    Table("offers",
          {
              Column("offer_id", CT_BYTES, false, true),
              Column("request_id", CT_BYTES),
              Column("kind", CT_INT),
              Column("bsx_offer_id", CT_BYTES),
              Column("offerer_address", CT_STRING),
              Column("offerer_reliability", CT_INT),
              Column("coin_from", CT_INT),
              Column("coin_to", CT_INT),
              Column("amount_from", CT_INT64),
              Column("amount_to", CT_INT64),
              Column("lock_type", CT_INT),
              Column("lock_time_1", CT_INT),
              Column("lock_time_2", CT_INT),
              Column("fee_rate_from", CT_INT64),
              Column("fee_rate_to", CT_INT64),
              Column("expire_at", CT_INT64),
              Column("received_at", CT_INT64),
              Column("chosen", CT_BOOL),
              Column("state", CT_INT),
              Column("accepted_at", CT_INT64),
              Column("day_key_count", CT_INT),
              Column("pubkey_a", CT_BYTES),
              Column("pubkey_b", CT_BYTES),
              Column("kbs_dleag", CT_BYTES),
              Column("kbv", CT_BYTES),
              Column("accept_utxos", CT_BYTES),
              Column("change_script", CT_BYTES),
              Column("coin_to_dest", CT_BYTES),
              Column("fee_outputs", CT_BYTES),
              Column("core_token_fees", CT_BYTES),
              Column("provider_key", CT_BYTES),
              Column("provider_label_changed", CT_INT),
              Column("message_net", CT_INT),
          },
          {
              Index("offers_request", {"request_id"}),
          }),
    // Opaque handles a host wallet needs back to unlock the coins funding a
    // request. Rows outlive the request, so a refused release stays retryable.
    Table("walletlocks",
          {
              Column("coin", CT_INT),
              Column("txid", CT_BYTES),
              Column("vout", CT_INT),
              Column("lock_handle", CT_BYTES),
              Column("request_id", CT_BYTES),
              Column("value", CT_INT64),
              Column("locked_at", CT_INT64),
              Column("released", CT_BOOL),
          },
          {
              Index("walletlocks_outpoint", {"coin", "txid", "vout"}, /* unique */ true),
              Index("walletlocks_request", {"request_id"}),
          }),
    Table("swapstates",
          {
              Column("id", CT_INT, true),
              Column("state_ind", CT_INT, false, true),
              Column("label", CT_STRING),
              Column("note", CT_STRING),
              Column("in_progress", CT_INT),
              Column("in_error", CT_INT),
              Column("swap_failed", CT_INT),
              Column("swap_ended", CT_INT),
              Column("can_accept", CT_INT),
              Column("can_expire", CT_INT),
              Column("can_timeout", CT_INT),
          }),
    Table("swaprequests",
          {
              Column("id", CT_INT, true),
              Column("protocol_version", CT_INT),
              Column("created_at", CT_INT64),
              Column("day_key_count", CT_INT),
              Column("expire_at", CT_INT64),
              Column("swap_request_id", CT_BYTES),
              Column("state", CT_INT),
              Column("coin_from", CT_INT),
              Column("coin_to", CT_INT),
              Column("amount_from", CT_INT64),
              Column("script_to", CT_BYTES),
              Column("min_amount_to", CT_INT64),
              Column("change_script", CT_BYTES),
              Column("spend_all", CT_INT),
              Column("fee_rate_from", CT_INT64),
              Column("referrer", CT_STRING),
              Column("min_reputation", CT_INT),
              Column("min_lock_time", CT_INT),
          },
          {
              Index("swaprequests_request_id", {"swap_request_id"}, /* unique */ true),
          }),
    Table("swapinfo",
          {
              Column("id", CT_INT, true),
              Column("protocol_version", CT_INT),
              Column("created_at", CT_INT64),
              Column("day_key_count", CT_INT),
              Column("expire_at", CT_INT64),
              Column("swap_id", CT_BYTES, false, true),
              Column("request_id", CT_BYTES),
              Column("offer_id", CT_BYTES),
              Column("state", CT_INT),
              Column("coin_from", CT_INT),
              Column("coin_to", CT_INT),
              Column("initiating", CT_BOOL),
              Column("participating", CT_BOOL),
              Column("amount_from", CT_INT64),
              Column("amount_to", CT_INT64),
              Column("fee_rate_from", CT_INT64),
              Column("fee_rate_to", CT_INT64),
              Column("lock_type", CT_INT),
              Column("lock_time_1", CT_INT),
              Column("lock_time_2", CT_INT),
              Column("Kal", CT_BYTES),
              Column("Kaf", CT_BYTES),
              Column("Kbl", CT_BYTES),
              Column("Kbf", CT_BYTES),
              Column("Kbl_a", CT_BYTES),
              Column("Kbf_a", CT_BYTES),
              Column("lock_tx_a", CT_BYTES),
              Column("lock_tx_a_script", CT_BYTES),
              Column("lock_a_txo_n", CT_INT),
              Column("lock_spend_tx_a", CT_BYTES),
              Column("lock_refund_tx_a", CT_BYTES),
              Column("lock_refund_spend_tx_a", CT_BYTES),
              Column("change_script", CT_BYTES),
              Column("script_to", CT_BYTES),
              Column("lock_tx_spend_a_vout", CT_BYTES),
              Column("lock_tx_spend_a_otves_l", CT_BYTES),
              Column("lock_tx_spend_a_sig_f", CT_BYTES),
              Column("lock_tx_refund_a_sig_l", CT_BYTES),
              Column("lock_tx_refund_a_sig_f", CT_BYTES),
              Column("lock_tx_refund_spend_a_otves_f", CT_BYTES),
              Column("chain_from_height", CT_INT),
              Column("chain_to_height", CT_INT),
              Column("fee_outputs", CT_BYTES),
              Column("kal_sig", CT_BYTES),
              Column("lock_spend_a_fee_outputs", CT_BYTES),
              Column("lock_spend_b_fee_outputs", CT_BYTES),
              Column("lock_b_scan_height", CT_INT64),
              Column("bsx_bid_id", CT_BYTES),
              Column("kbsl_dleag", CT_BYTES),
              Column("change_as_given", CT_INT),
              Column("lock_sigs_at", CT_INT64),
          },
          {
              Index("swapinfo_request_id", {"request_id"}),
              Index("swapinfo_state", {"state"}),
          }),
    Table("swaptxns",
          {
              Column("id", CT_INT, true),
              Column("state", CT_INT),
              Column("swap_id", CT_BYTES),
              Column("coin_type", CT_INT),
              Column("tx_type", CT_INT),
              Column("txid", CT_BYTES, false, true),
              Column("txout_n", CT_INT),
              Column("txout_value", CT_INT64),
              Column("txout_script", CT_BYTES),
              Column("tx_data", CT_BYTES),
              Column("block_hash", CT_BYTES),
              Column("block_height", CT_INT),
              Column("block_time", CT_INT64),
              Column("merkle_hash", CT_BYTES),
              Column("spend_txid", CT_BYTES),
              Column("spend_n", CT_INT),
          },
          {
              Index("swaptxns_swap_id", {"swap_id", "tx_type"}),
          }),
    Table("outputs",
          {
              Column("id", CT_INT, true),
              Column("coin_type", CT_INT),
              Column("txid", CT_BYTES),
              Column("n", CT_INT),
              Column("value", CT_INT),
              Column("script", CT_BYTES),
          }),
    Table("outputlinks",
          {
              Column("id", CT_INT, true),
              Column("output_id", CT_INT),
              Column("link_type", CT_INT),
              Column("linked_type", CT_INT),
              Column("linked_id", CT_INT),
          }),
    Table("eventlog",
          {
              Column("event_id", CT_INT, true),
              Column("active_ind", CT_INT),
              Column("created_at", CT_INT),
              Column("swap_id", CT_BYTES),
              Column("linked_type", CT_INT),
              Column("linked_id", CT_BYTES),
              Column("event_type", CT_INT),
              Column("event_sub_type", CT_INT),
              Column("event_data", CT_BYTES),
              Column("event_msg", CT_STRING),
              Column("visible", CT_BOOL),
          },
          {
              Index("main_index", {"linked_type", "linked_id"}),
              Index("eventlog_swap_id", {"swap_id"}),
          }),
    Table("actions",
          {
              Column("action_id", CT_INT, true),
              Column("active_ind", CT_INT),
              Column("created_at", CT_INT64),
              Column("trigger_at", CT_INT64),
              Column("num_tries", CT_INT),
              Column("linked_type", CT_INT),
              Column("linked_id", CT_BYTES),
              Column("action_type", CT_INT),
              Column("action_data", CT_BYTES),
          },
          {
              Index("actions_trigger_at", {"trigger_at"}),
              Index("actions_linked_id", {"linked_id", "action_type"}),
          }),
    Table("links",
          {
              Column("link_id", CT_INT, true),
              Column("active_ind", CT_INT),
              Column("created_at", CT_INT64),
              Column("link_type", CT_INT),
              Column("from_type", CT_INT),
              Column("from_id", CT_BYTES),
              Column("to_type", CT_INT),
              Column("to_id", CT_BYTES),
              Column("link_data", CT_BYTES),
          }),
    Table("chaincaches",
          {
              Column("coin_type", CT_INT, true),
              Column("data", CT_BYTES),
          }),
    Table("blockindex",
          {
              Column("id", CT_INT, true),
              Column("coin_type", CT_INT),
              Column("block_height", CT_INT),
              Column("header_data", CT_BYTES),
              Column("chain_work", CT_BYTES),
              Column("block_time", CT_INT64),
          },
          {
              Index("bh_index", {"coin_type", "block_height"}, /* unique */ true),
          }),
    Table("swapkeys",
          {
              Column("id", CT_INT, true),
              Column("swap_id", CT_BYTES),
              Column("key_type", CT_INT),
              Column("key", CT_BYTES),
          },
          {
              Index("swapkeys_swap_id", {"swap_id"}),
          }),

    Table("debug_keys",
          {
              Column("id", CT_INT, true),
              Column("key_hash", CT_BYTES, false, true),
              Column("key", CT_BYTES),
          }),

    Table("identities",
          {
              Column("id", CT_INT, true),
              Column("identity", CT_INT, false, true),
              Column("account_extkey", CT_BYTES),
              Column("key_id", CT_BYTES),
              Column("label", CT_STRING),
          }),

    Table("deposits",
          {
              Column("id", CT_INT, true),
              Column("deposit_id", CT_BYTES),
              Column("coin_type", CT_INT),
              Column("script", CT_BYTES),
              Column("created_at", CT_INT64),
              Column("expire_at", CT_INT64),
              Column("state", CT_INT),
              Column("amount_due", CT_INT64),
              Column("received", CT_INT64),
              Column("refund_address", CT_STRING),
              Column("coin_to", CT_INT),
              Column("min_amount_to", CT_INT64),
              Column("address_to", CT_STRING),
              Column("swap_request_id", CT_BYTES),
              Column("sweep_txid", CT_BYTES),
              Column("sweep_tx", CT_BYTES),
              Column("spent_outpoints", CT_BYTES),
              Column("created_height", CT_INT),
              Column("scan_height", CT_INT64),
              Column("sweep_inputs", CT_BYTES),
              Column("sweep_signed_at", CT_INT64),
              Column("replaced_sweeps", CT_BYTES),
              Column("referrer", CT_STRING),
              Column("min_reputation", CT_INT),
              Column("min_lock_time", CT_INT),
          },
          {
              Index("deposits_deposit_id", {"deposit_id"}, /* unique */ true),
              Index("deposits_state", {"state"}),
              Index("deposits_request_id", {"swap_request_id"}),
          }),
    Table("wallet_keys",
          {
              Column("id", CT_INT, true),
              Column("coin_type", CT_INT),
              Column("key_id", CT_BYTES),
              Column("path", CT_BYTES),
              Column("pubkey", CT_BYTES),
              Column("purpose", CT_INT),
          },
          {
              Index("wk_coin_key_id", {"coin_type", "key_id"}, /* unique */ true),
          }),
    Table("wallet_outputs",
          {
              Column("id", CT_INT, true),
              Column("coin_type", CT_INT),
              Column("txid", CT_BYTES),
              Column("txout_n", CT_INT),
              Column("txout_value", CT_INT64),
              Column("txout_script", CT_BYTES),
              Column("key_id", CT_BYTES),
              Column("chain", CT_INT),
              Column("block_hash", CT_BYTES),
              Column("block_height", CT_INT),
              Column("spend_txid", CT_BYTES),
              Column("state", CT_INT),
          },
          {
              Index("wo_coin_txid_n", {"coin_type", "txid", "txout_n"}, /* unique */ true),
          }),
    Table("xmr_wallet_outputs",
          {
              Column("id", CT_INT, true),
              Column("coin_type", CT_INT),
              Column("txid", CT_BYTES),
              Column("txout_n", CT_INT),
              Column("block_height", CT_INT64),
              Column("amount", CT_INT64),
              Column("subaddress_index", CT_INT),
              Column("output_key", CT_BYTES),
              Column("commitment", CT_BYTES),
              Column("global_index", CT_INT64),
              Column("mask", CT_BYTES),
              Column("derivation", CT_BYTES),
              Column("tx_pubkey", CT_BYTES),
              Column("unlock_time", CT_INT64),
              Column("key_image", CT_BYTES),
              Column("spend_txid", CT_BYTES),
              Column("spend_height", CT_INT64),
              Column("block_time", CT_INT64),
          },
          {
              Index("xwo_coin_txid_n", {"coin_type", "txid", "txout_n"}, /* unique */ true),
          }),
    Table("wallet_holds",
          {
              Column("id", CT_INT, true),
              Column("coin_type", CT_INT),
              Column("txid", CT_BYTES),
              Column("txout_n", CT_INT),
              Column("held_for", CT_BYTES),
              Column("held_at", CT_INT64),
              Column("held_for_type", CT_INT),
          },
          {
              Index("wh_coin_txid_n", {"coin_type", "txid", "txout_n"}, /* unique */ true),
          }),
    Table("wallet_sends",
          {
              Column("id", CT_INT, true),
              Column("coin_type", CT_INT),
              Column("txid", CT_BYTES),
              Column("address", CT_STRING),
              Column("amount", CT_INT64),
              Column("fee", CT_INT64),
              Column("sent_at", CT_INT64),
          },
          {
              Index("ws_coin_txid", {"coin_type", "txid"}, /* unique */ true),
          }),

    Table("pinned_certs",
          {
              Column("id", CT_INT, true),
              Column("host", CT_STRING),
              Column("port", CT_INT),
              Column("fingerprint", CT_BYTES),
              Column("first_seen", CT_INT64),
              Column("can_change", CT_BOOL),
          },
          {
              Index("pc_host_port", {"host", "port"}, /* unique */ true),
          }),

    // Trust anchors the user supplied. A row with a host is that server's alone:
    // openssl req -x509 sets CA:TRUE, so a self-signed server certificate is a
    // ca its operator controls, and one added for every server would be able to
    // vouch for every server.
    Table("ca_certs",
          {
              Column("id", CT_INT, true),
              Column("label", CT_STRING),
              Column("host", CT_STRING),
              Column("port", CT_INT),
              Column("pem", CT_STRING),
              Column("added_at", CT_INT64),
          },
          {
              Index("cc_host_port", {"host", "port"}, /* unique */ false),
          }),

    // One row: coin accounts and identities all derive from it.
    Table("main_extkey",
          {
              Column("id", CT_INT, true),
              Column("encrypted_extkey", CT_BYTES),
              Column("encrypted_mnemonic", CT_BYTES),
              Column("birthday", CT_STRING),
          }),
    Table("saved_addresses",
          {
              Column("id", CT_INT, true),
              Column("coin_type", CT_INT),
              Column("address", CT_STRING),
              Column("label", CT_STRING),
              Column("source", CT_STRING),
              Column("last_used_at", CT_INT64),
          },
          {
              Index("sa_coin_address", {"coin_type", "address"}, /* unique */ true),
          }),
    Table("known_providers",
          {
              Column("id", CT_INT, true),
              Column("provider_key", CT_BYTES),
              Column("label", CT_STRING),
              Column("listed", CT_INT),
              Column("first_seen_at", CT_INT64),
              Column("last_seen_at", CT_INT64),
          },
          {
              Index("kp_key", {"provider_key"}, /* unique */ true),
          }),
    // A node client's scan, as basicswap keeps its last height checked and the txs it found
    Table("node_scan_blocks",
          {
              Column("id", CT_INT, true),
              Column("coin_type", CT_INT),
              Column("block_height", CT_INT),
              Column("block_hash", CT_BYTES),
          },
          {
              Index("nsb_coin_height", {"coin_type", "block_height"}, /* unique */ true),
          }),
    Table("node_scan_watches",
          {
              Column("id", CT_INT, true),
              Column("coin_type", CT_INT),
              Column("script", CT_BYTES),
              Column("since", CT_INT64),
              Column("from_height", CT_INT),
          },
          {
              Index("nsw_coin_script", {"coin_type", "script"}, /* unique */ true),
          }),
    Table("node_scan_outputs",
          {
              Column("id", CT_INT, true),
              Column("coin_type", CT_INT),
              Column("txid", CT_BYTES),
              Column("txout_n", CT_INT),
              Column("script", CT_BYTES),
              Column("value", CT_INT64),
              Column("block_height", CT_INT),
              Column("spent_by", CT_BYTES),
              Column("spent_height", CT_INT),
          },
          {
              Index("nso_coin_txid_n", {"coin_type", "txid", "txout_n"}, /* unique */ true),
          }),
};

const Table *get_table_schema(const char *table_name)
{
    for (const auto &table : tables) {
        if (strcmp(table_name, table.m_name.c_str()) == 0) {
            return &table;
        }
    }
    return nullptr;
}

const char *get_column_type_str(int col_type)
{
    switch (col_type) {
        case CT_INT:
        case CT_INT64:
        case CT_BOOL:
            return "INTEGER";
        case CT_STRING:
            return "TEXT";
        case CT_BYTES:
            return "BLOB";
    }
    return nullptr;
}

int get_column_type_enum(const char *col_type)
{
    if (strcmp(col_type, "INTEGER") == 0) {
        return CT_INT;
    }
    if (strcmp(col_type, "TEXT") == 0) {
        return CT_STRING;
    }
    if (strcmp(col_type, "BLOB") == 0) {
        return CT_BYTES;
    }

    LOGW("Unknown column type %s", col_type);
    return CT_INT;
}

int create_table(sqlite3 *db, const Table &table)
{
    std::string query = strprintf("CREATE TABLE %s (", table.m_name);

    int n_cols = 0;
    for (const auto &col : table.m_columns) {
        const char *col_type = get_column_type_str(col.m_type);
        if (!col_type) {
            LOGE("Unknown column type %d for %s.%s", col.m_type, table.m_name.c_str(),
                 col.m_name.c_str());
            return 1;
        }
        if (n_cols) {
            query += " ,";
        }
        query += col.m_name;
        query += " ";
        query += col_type;
        if (col.m_primary_key) {
            query += " PRIMARY KEY";
        }
        if (col.m_unique) {
            query += " UNIQUE";
        }
        n_cols++;
    }
    query += ")";

    char *err_msg{nullptr};
    int rc = sqlite3_exec(db, query.c_str(), 0, 0, &err_msg);
    if (rc != SQLITE_OK) {
        LOGE("SQL error: %s", err_msg);
        sqlite3_free(err_msg);
        return 1;
    }

    for (const auto &index : table.m_indices) {
        query = strprintf("CREATE %sINDEX %s ON %s (", index.m_unique ? "UNIQUE " : "",
                          index.m_name, table.m_name);
        size_t col{0};
        for (const auto &column_name : index.m_columns) {
            if (col) {
                query += ", ";
            }
            query += column_name;
            col++;
        }
        query += ")";
        int rc = sqlite3_exec(db, query.c_str(), 0, 0, &err_msg);
        if (rc != SQLITE_OK) {
            LOGE("SQL error: %s", err_msg);
            sqlite3_free(err_msg);
            return 1;
        }
    }

    return 0;
}

static int exec_sql(sqlite3 *db, const std::string &sql)
{
    char *err_msg{nullptr};
    if (SQLITE_OK != sqlite3_exec(db, sql.c_str(), 0, 0, &err_msg)) {
        LOGE("SQL error: %s", err_msg);
        sqlite3_free(err_msg);
        return 1;
    }
    return 0;
}

static bool table_exists(sqlite3 *db, const char *table_name)
{
    sqlite3_stmt *stmt;
    if (SQLITE_OK != sqlite3_prepare_v2(db,
                                        "SELECT 1 FROM sqlite_master WHERE type='table'"
                                        " AND name = ?;",
                                        -1, &stmt, 0)) {
        return false;
    }
    sqlite3_bind_text(stmt, 1, table_name, -1, SQLITE_STATIC);
    const bool exists = sqlite3_step(stmt) == SQLITE_ROW;
    sqlite3_finalize(stmt);
    return exists;
}

static bool column_exists(sqlite3 *db, const char *table_name, const char *column_name)
{
    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM pragma_table_info(?) WHERE name = ?;", -1, &stmt,
                           0) != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(db));
        return false;
    }
    sqlite3_bind_text(stmt, 1, table_name, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, column_name, -1, SQLITE_STATIC);
    const bool exists = sqlite3_step(stmt) == SQLITE_ROW;
    sqlite3_finalize(stmt);
    return exists;
}

static int migrate_before_sync(sqlite3 *db, int user_version)
{
    // A retried requestSwap stored copies under one id, which the unique index refuses
    if (user_version < 28 && table_exists(db, "swaprequests")) {
        const std::string copies = "SELECT id FROM swaprequests WHERE swap_request_id IS NOT NULL"
                                   " AND id NOT IN (SELECT MIN(id) FROM swaprequests"
                                   " WHERE swap_request_id IS NOT NULL GROUP BY swap_request_id)";
        for (const auto &sql :
             {strprintf("DELETE FROM outputs WHERE id IN (SELECT output_id FROM outputlinks"
                        " WHERE linked_type = %d AND linked_id IN (%s));",
                        Concepts::SWAP_REQUEST, copies),
              strprintf("DELETE FROM outputlinks WHERE linked_type = %d AND linked_id IN (%s);",
                        Concepts::SWAP_REQUEST, copies),
              strprintf("DELETE FROM swaprequests WHERE id IN (%s);", copies)}) {
            if (0 != exec_sql(db, sql)) {
                return 1;
            }
        }
    }
    if (user_version < 23) {
        for (const auto &[table, column] :
             {std::pair{"offers", "provider_label"}, std::pair{"swapinfo", "provider_key"},
              std::pair{"swapinfo", "provider_label"}, std::pair{"swapinfo", "core_token_fees"}}) {
            if (column_exists(db, table, column) &&
                0 != exec_sql(db, strprintf("ALTER TABLE %s DROP COLUMN %s;", table, column))) {
                return 1;
            }
        }
    }
    if (user_version < 23 && column_exists(db, "xmr_wallet_outputs", "address") &&
        0 != exec_sql(db, "ALTER TABLE xmr_wallet_outputs RENAME COLUMN address TO"
                          " subaddress_index;")) {
        return 1;
    }
    // Moved aside for migrate_after_sync to copy into the TEXT column sync_table adds
    if (user_version < 23 && column_exists(db, "offers", "offerer_address") &&
        0 != exec_sql(db, "ALTER TABLE offers RENAME COLUMN offerer_address TO"
                          " offerer_address_blob;")) {
        return 1;
    }
    if (user_version < 2 && table_exists(db, "bridgedoffers") &&
        (0 != exec_sql(db, "ALTER TABLE bridgedoffers RENAME TO offers;") ||
         0 != exec_sql(db, "ALTER TABLE offers RENAME COLUMN bridged_offer_id TO offer_id;") ||
         0 != exec_sql(db, "DROP INDEX IF EXISTS bridgedoffers_request;"))) {
        return 1;
    }
    return 0;
}

static int fill_request_spend_columns(sqlite3 *db)
{
    sqlite3_stmt *select, *update;
    if (sqlite3_prepare_v2(db, "SELECT id, message_data FROM swaprequests;", -1, &select, 0) !=
        SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(db));
        return 1;
    }
    if (sqlite3_prepare_v2(db,
                           "UPDATE swaprequests SET spend_all = ?, fee_rate_from = ? WHERE id = ?;",
                           -1, &update, 0) != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(db));
        sqlite3_finalize(select);
        return 1;
    }
    int rv = 0, rc;
    while ((rc = sqlite3_step(select)) == SQLITE_ROW) {
        const int64_t id = sqlite3_column_int64(select, 0);
        const unsigned char *data = (const unsigned char *)sqlite3_column_blob(select, 1);
        const int size = sqlite3_column_bytes(select, 1);
        npb::SwapRequest request;
        if (size < 1 || 0 != request.from_bytes(data + 1, size - 1)) {
            LOGE("Stored swap request %lld does not decode", (long long)id);
            continue;
        }
        sqlite3_bind_int(update, 1, request.spend_all != 0);
        sqlite3_bind_int64(update, 2, request.fee_rate_from);
        sqlite3_bind_int64(update, 3, id);
        if (sqlite3_step(update) != SQLITE_DONE) {
            LOGE("Updating swaprequests: %s", sqlite3_errmsg(db));
            rv = 1;
            break;
        }
        sqlite3_reset(update);
    }
    if (rv == 0 && rc != SQLITE_DONE) {
        LOGE("Selecting from swaprequests: %s", sqlite3_errmsg(db));
        rv = 1;
    }
    sqlite3_finalize(update);
    sqlite3_finalize(select);
    return rv;
}

static int migrate_after_sync(sqlite3 *db, int user_version)
{
    if (user_version < 31 &&
        0 != exec_sql(db, strprintf("UPDATE swaprequests SET min_reputation = %d;"
                                    "UPDATE deposits SET min_reputation = %d;",
                                    DEFAULT_MIN_REPUTATION, DEFAULT_MIN_REPUTATION))) {
        return 1;
    }
    if (user_version < 23 && column_exists(db, "offers", "offerer_address_blob") &&
        0 != exec_sql(db, "UPDATE offers SET offerer_address = CAST(offerer_address_blob AS TEXT);"
                          "ALTER TABLE offers DROP COLUMN offerer_address_blob;")) {
        return 1;
    }
    if (user_version < 23 &&
        0 != exec_sql(db, strprintf("UPDATE wallet_holds SET held_for_type = CASE WHEN held_for IN"
                                    " (SELECT swap_request_id FROM swaprequests) THEN %d"
                                    " ELSE %d END;",
                                    WalletHoldTypes::REQUEST, WalletHoldTypes::SEND))) {
        return 1;
    }
    if (user_version < 15 && 0 != exec_sql(db, "UPDATE wallet_keys SET purpose = 44;")) {
        return 1;
    }
    if (user_version < 14 &&
        0 != exec_sql(db,
                      "UPDATE swapinfo SET lock_b_scan_height = (SELECT value FROM kvint"
                      " WHERE key = 'lock_b_scan_' || lower(hex(swapinfo.swap_id)));"
                      "DELETE FROM kvint WHERE key LIKE 'lock_b_scan_%';"
                      "UPDATE deposits SET scan_height = (SELECT value FROM kvint"
                      " WHERE key = 'deposit_scan_' || lower(hex(deposits.deposit_id)));"
                      "DELETE FROM kvint WHERE key LIKE 'deposit_scan_%' AND length(key) = 53;")) {
        return 1;
    }
    if (user_version < 13 && 0 != fill_request_spend_columns(db)) {
        return 1;
    }
    // After the version 13 fill, which reads it
    if (user_version < 23 && column_exists(db, "swaprequests", "message_data") &&
        0 != exec_sql(db, "ALTER TABLE swaprequests DROP COLUMN message_data;")) {
        return 1;
    }
    if (user_version < 7 && 0 != exec_sql(db, "DROP TABLE IF EXISTS serverfees;")) {
        return 1;
    }
    if (user_version < 2 &&
        0 != exec_sql(db, strprintf("UPDATE offers SET kind = %d WHERE kind IS NULL;",
                                    OfferKinds::BRIDGED))) {
        return 1;
    }
    return 0;
}

int sync_table(sqlite3 *db, const Table &table)
{
    LOGD("sync_table %s", table.m_name.c_str());
    sqlite3_stmt *stmt;
    std::string query = strprintf("PRAGMA table_info(%s)", table.m_name);

    int rc = sqlite3_prepare_v2(db, query.c_str(), -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare PRAGMA statement: %s", sqlite3_errmsg(db));
        return 1;
    }
    std::vector<Column> existing_columns;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const char *col_name = (const char *)sqlite3_column_text(stmt, 1);
        const char *col_type = (const char *)sqlite3_column_text(stmt, 2);
        int col_type_enum = get_column_type_enum(col_type);
        existing_columns.emplace_back(col_name, col_type_enum);
    }
    if (rc != SQLITE_DONE) {
        LOGE("Failed to execute PRAGMA statement: %s", sqlite3_errmsg(db));
    }
    sqlite3_finalize(stmt);

    for (const auto &col : table.m_columns) {
        bool found = false;
        for (const auto &have_column : existing_columns) {
            if (have_column.m_name == col.m_name) {
                found = true;
                break;
            }
        }
        if (found) {
            // TODO: Check type
            continue;
        }
        const char *col_type = get_column_type_str(col.m_type);
        if (!col_type) {
            LOGE("Unknown column type %d for %s.%s", col.m_type, table.m_name.c_str(),
                 col.m_name.c_str());
            return 1;
        }
        std::string query =
            strprintf("ALTER TABLE %s ADD COLUMN %s %s %s %s", table.m_name, col.m_name, col_type,
                      col.m_primary_key ? "PRIMARY KEY" : "", col.m_unique ? "UNIQUE" : "");
        char *err_msg{nullptr};
        int rc = sqlite3_exec(db, query.c_str(), 0, 0, &err_msg);
        if (rc != SQLITE_OK) {
            LOGE("SQL error: %s", err_msg);
            sqlite3_free(err_msg);
            return 1;
        }
    }

    for (const auto &index : table.m_indices) {
        std::string query = strprintf("CREATE %sINDEX IF NOT EXISTS %s ON %s (",
                                      index.m_unique ? "UNIQUE " : "", index.m_name, table.m_name);
        size_t col{0};
        for (const auto &column_name : index.m_columns) {
            query += (col++ ? ", " : "") + column_name;
        }
        query += ")";
        if (0 != exec_sql(db, query)) {
            return 1;
        }
    }

    return 0;
}

int check_schema(sqlite3 *db)
{
    sqlite3_stmt *stmt;
    char *err_msg{nullptr};

    const char *sql_get_uv = "PRAGMA user_version;";
    int rc = sqlite3_prepare_v2(db, sql_get_uv, -1, &stmt, 0);

    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(db));
        return 1;
    }

    int user_version = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        user_version = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);

    LOGD("Current database version: %d.", user_version);

    if (user_version >= CURRENT_DB_VERSION) {
        return 0;
    }
    if (user_version > 0) {
        LOGI("Upgrading database version: %d -> %d.", user_version, CURRENT_DB_VERSION);
        if (0 != migrate_before_sync(db, user_version)) {
            return 1;
        }
    } else {
        LOGI("Initialising database, version %d.", CURRENT_DB_VERSION);
    }

    std::vector<std::string> existing_tables;
    const char *sql_tables = "SELECT name FROM sqlite_master WHERE type='table';";
    rc = sqlite3_prepare_v2(db, sql_tables, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(db));
        return 1;
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const char *table_name = (const char *)sqlite3_column_text(stmt, 0);
        existing_tables.emplace_back(table_name);
    }
    if (rc != SQLITE_DONE) {
        LOGE("Selecting from table: %s", sqlite3_errmsg(db));
    }

    sqlite3_finalize(stmt);

    for (const auto &table : tables) {
        bool found = false;
        for (const auto &have_table_name : existing_tables) {
            if (have_table_name == table.m_name) {
                found = true;
                break;
            }
        }
        if ((found ? sync_table(db, table) : create_table(db, table)) != 0) {
            return 1;
        }
    }
    if (user_version > 0 && 0 != migrate_after_sync(db, user_version)) {
        return 1;
    }

    std::string sql_set_uv = strprintf("PRAGMA user_version = %d;", CURRENT_DB_VERSION);
    rc = sqlite3_exec(db, sql_set_uv.c_str(), 0, 0, &err_msg);
    if (rc != SQLITE_OK) {
        LOGE("SQL error: %s", err_msg);
        sqlite3_free(err_msg);
        return 1;
    }

    LOGI("Set database version to %d.", CURRENT_DB_VERSION);
    return 0;
}

const std::vector<StateData> &swapStateData()
{
    static const std::vector<StateData> states = {
        {.m_state_ind = SwapStates::SENT, .m_label = "Sent", .m_can_expire = true},
        {.m_state_ind = SwapStates::RECEIVING, .m_label = "Receiving", .m_can_expire = true},
        {.m_state_ind = SwapStates::RECEIVED,
         .m_label = "Received",
         .m_can_accept = true,
         .m_can_expire = true},
        {.m_state_ind = SwapStates::RECEIVING_ACC, .m_label = "Receiving Accept"},
        {.m_state_ind = SwapStates::ACCEPTED,
         .m_label = "Accepted",
         .m_in_progress = true,
         .m_can_timeout = true},
        {.m_state_ind = SwapStates::AWAITING_LOCK_SIGS,
         .m_label = "Awaiting Lock Sigs",
         .m_in_progress = true,
         .m_can_timeout = true},
        {.m_state_ind = SwapStates::COMPLETED, .m_label = "Completed", .m_swap_ended = true},
        {.m_state_ind = SwapStates::SCRIPT_COIN_LOCKED,
         .m_label = "Script Coin Locked",
         .m_in_progress = true},
        {.m_state_ind = SwapStates::NOSCRIPT_COIN_LOCKED,
         .m_label = "Non-Script Coin Locked",
         .m_in_progress = true},
        {.m_state_ind = SwapStates::SCRIPT_COIN_LOCK_RELEASED,
         .m_label = "Script Coin Lock Released",
         .m_in_progress = true},
        {.m_state_ind = SwapStates::SCRIPT_COIN_LOCK_REDEEMED,
         .m_label = "Script Coin Lock Redeemed",
         .m_in_progress = true},
        {.m_state_ind = SwapStates::SCRIPT_COIN_LOCK_PREREFUND,
         .m_label = "Script Coin Lock Pre-Refund",
         .m_in_progress = true,
         .m_swap_failed = true},
        {.m_state_ind = SwapStates::NOSCRIPT_TX_REDEEMED,
         .m_label = "Non-Script Lock Redeemed",
         .m_in_progress = true},
        {.m_state_ind = SwapStates::NOSCRIPT_TX_RECOVERED,
         .m_label = "Non-Script Lock Recovered",
         .m_swap_failed = true},
        {.m_state_ind = SwapStates::FAILED_REFUNDED,
         .m_label = "Swap Failed, Refunded",
         .m_swap_failed = true,
         .m_swap_ended = true},
        {.m_state_ind = SwapStates::FAILED_SWIPED,
         .m_label = "Swap Failed, Swiped",
         .m_swap_failed = true,
         .m_swap_ended = true},
        {.m_state_ind = SwapStates::FAILED_SWIPED_USING_MERCY,
         .m_label = "Swap Failed, Swiped, Recovering",
         .m_in_progress = true,
         .m_swap_failed = true},
        {.m_state_ind = SwapStates::FAILED_SWIPED_MERCY_UNUSED,
         .m_label = "Swap Failed, Swiped, Mercy Unused",
         .m_in_error = true,
         .m_swap_failed = true,
         .m_swap_ended = true},
        {.m_state_ind = SwapStates::FAILED_SWIPED_USED_MERCY,
         .m_label = "Swap Failed, Swiped, Recovered",
         .m_swap_failed = true,
         .m_swap_ended = true},
        {.m_state_ind = SwapStates::FAILED_SWIPED_SENDING_MERCY,
         .m_label = "Swap Failed, Swiped, Sending Mercy",
         .m_in_progress = true,
         .m_swap_failed = true},
        {.m_state_ind = SwapStates::FAILED,
         .m_label = "Swap Failed",
         .m_swap_failed = true,
         .m_swap_ended = true},
        {.m_state_ind = SwapStates::FAILED_NOTHING_TO_RECOVER,
         .m_label = "Swap Failed, Nothing to Recover",
         .m_swap_failed = true,
         .m_swap_ended = true},
        {.m_state_ind = SwapStates::TIMEDOUT, .m_label = "Swap Timedout", .m_swap_ended = true},
        {.m_state_ind = SwapStates::ABANDONED, .m_label = "Swap Abandoned", .m_swap_ended = true},
        {.m_state_ind = SwapStates::ERROR,
         .m_label = "Swap Errored",
         .m_in_error = true,
         .m_swap_ended = true},
        {.m_state_ind = SwapStates::STALLED_FOR_TEST,
         .m_label = "Stalled (Debug)",
         .m_swap_ended = true},
        {.m_state_ind = SwapStates::REJECTED, .m_label = "Rejected", .m_swap_ended = true},
        {.m_state_ind = SwapStates::EXPIRED, .m_label = "Expired", .m_swap_ended = true},
        {.m_state_ind = SwapStates::NOSCRIPT_COIN_LOCK_RELEASED,
         .m_label = "Non-Script Coin Lock Released",
         .m_in_progress = true}};
    return states;
}

int check_data(sqlite3 *db)
{
    sqlite3_stmt *stmt;

    const char *sql_get = "SELECT value FROM kvint WHERE key = 'db_data_version';";
    int rc = sqlite3_prepare_v2(db, sql_get, -1, &stmt, 0);

    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(db));
        return 1;
    }

    int data_version = 0;
    if ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        data_version = sqlite3_column_int(stmt, 0);
    } else if (rc != SQLITE_DONE) {
        LOGE("Selecting db_data_version: %s", sqlite3_errmsg(db));
    }
    sqlite3_finalize(stmt);

    LOGD("Current database data version: %d.", data_version);
    if (data_version >= CURRENT_DB_DATA_VERSION) {
        return 0;
    }

    const std::vector<StateData> &swap_states = swapStateData();

    const char *sql_insert_state =
        "INSERT INTO swapstates (state_ind, label, note, in_progress, in_error, swap_failed, "
        "swap_ended, can_accept, can_expire, can_timeout)"
        " VALUES (@state_ind, @label, @note, @in_progress, @in_error, @swap_failed, @swap_ended, "
        "@can_accept, @can_expire, @can_timeout) "
        " ON CONFLICT(state_ind) DO UPDATE SET label = @label, note = "
        "@note, in_progress = @in_progress, in_error = @in_error, swap_failed = @swap_failed, "
        "swap_ended = @swap_ended, can_accept = @can_accept, can_expire = @can_expire, "
        "can_timeout = @can_timeout;";
    rc = sqlite3_prepare_v2(db, sql_insert_state, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(db));
        return 1;
    }
    for (const auto &swap_state : swap_states) {
        sqlite3_bind_int(stmt, 1, swap_state.m_state_ind);
        sqlite3_bind_text(stmt, 2, swap_state.m_label.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(stmt, 3, swap_state.m_note.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_int(stmt, 4, swap_state.m_in_progress);
        sqlite3_bind_int(stmt, 5, swap_state.m_in_error);
        sqlite3_bind_int(stmt, 6, swap_state.m_swap_failed);
        sqlite3_bind_int(stmt, 7, swap_state.m_swap_ended);
        sqlite3_bind_int(stmt, 8, swap_state.m_can_accept);
        sqlite3_bind_int(stmt, 9, swap_state.m_can_expire);
        sqlite3_bind_int(stmt, 10, swap_state.m_can_timeout);
        rc = sqlite3_step(stmt);

        if (rc != SQLITE_DONE) {
            LOGE("Execution failed: %s", sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            return 1;
        }
        sqlite3_reset(stmt);
    }
    sqlite3_finalize(stmt);

    const char *sql_insert = "INSERT INTO kvint (key, value)"
                             " VALUES (@key, @value) "
                             " ON CONFLICT(key) DO UPDATE SET value = @value";

    rc = sqlite3_prepare_v2(db, sql_insert, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(db));
        return 1;
    }

    const char *key = "db_data_version";
    if (sqlite3_bind_text(stmt, 1, key, -1, SQLITE_STATIC) != SQLITE_OK) {
        LOGE("sqlite3_bind_text failed: %s", sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        return 1;
    }
    if (sqlite3_bind_int(stmt, 2, CURRENT_DB_DATA_VERSION) != SQLITE_OK) {
        LOGE("sqlite3_bind_int failed: %s", sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        return 1;
    }
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        return 1;
    }

    sqlite3_finalize(stmt);
    LOGI("Set database data version to %d.", CURRENT_DB_DATA_VERSION);
    return 0;
}

static secure_bytes raw_key(const secure_bytes &key)
{
    static const char prefix[] = "raw:";
    secure_bytes raw(sizeof(prefix) - 1 + key.size());
    memcpy(raw.data(), prefix, sizeof(prefix) - 1);
    memcpy(raw.data() + sizeof(prefix) - 1, key.data(), key.size());
    return raw;
}

int open_db(sqlite3 **out, const std::string &db_path, const secure_bytes &key)
{
    sqlite3 *db{nullptr};
    if (SQLITE_OK != sqlite3_open(db_path.c_str(), &db)) {
        LOGE("Cannot open database: %s", sqlite3_errmsg(db));
        // sqlite3_open hands back a handle even when it fails
        sqlite3_close(db);
        return 1;
    }
    if (!key.empty()) {
        const secure_bytes raw = raw_key(key);
        if (SQLITE_OK != sqlite3_key(db, raw.data(), (int)raw.size())) {
            LOGE("Cannot set the database key: %s", sqlite3_errmsg(db));
            sqlite3_close(db);
            return 1;
        }
    }
    *out = db;
    return 0;
}

void read_db_header(const std::string &db_path, unsigned char (&header)[DB_HEADER_LEN],
                    bool &have_header, bool &encrypted)
{
    std::ifstream file(db_path, std::ios::binary);
    have_header = file.read((char *)header, DB_HEADER_LEN) && file.gcount() == DB_HEADER_LEN;
    static const char plain_header[DB_HEADER_LEN] = "SQLite format 3";
    encrypted = have_header && 0 != memcmp(header, plain_header, DB_HEADER_LEN);
}

int rekey_db(sqlite3 *db, const secure_bytes &key)
{
    const secure_bytes raw = key.empty() ? secure_bytes() : raw_key(key);
    if (SQLITE_OK != sqlite3_rekey(db, raw.empty() ? nullptr : raw.data(), (int)raw.size())) {
        LOGE("Rekeying the database failed: %s", sqlite3_errmsg(db));
        return 1;
    }
    return 0;
}

int check_db(const std::string &db_path, const secure_bytes &key)
{
    LOGD("Checking DB schema and data versions");
    sqlite3 *db;
    if (0 != open_db(&db, db_path, key)) {
        return 1;
    }

    int rv = 0;
    for (auto migrate : {check_schema, check_data}) {
        if (SQLITE_OK != sqlite3_exec(db, "BEGIN IMMEDIATE;", 0, 0, 0)) {
            LOGE("check_db: BEGIN failed: %s", sqlite3_errmsg(db));
            rv = 1;
            break;
        }
        if (0 != migrate(db)) {
            sqlite3_exec(db, "ROLLBACK;", 0, 0, 0);
            LOGE("check_db: migration failed and was rolled back.");
            rv = 1;
            break;
        }
        if (SQLITE_OK != sqlite3_exec(db, "COMMIT;", 0, 0, 0)) {
            LOGE("check_db: COMMIT failed: %s", sqlite3_errmsg(db));
            rv = 1;
            break;
        }
    }

    sqlite3_close(db);

    return rv;
}

int save_debug_key(const std::string &db_path, const secure_bytes &key, const DebugKey &data)
{
    sqlite3 *db;
    if (0 != open_db(&db, db_path, key)) {
        return 1;
    }
    int rc;
    sqlite3_stmt *stmt;
    const char *sql_insert = "INSERT OR IGNORE INTO debug_keys (key_hash, key)"
                             " VALUES (@key_hash, @key);";

    rc = sqlite3_prepare_v2(db, sql_insert, -1, &stmt, 0);
    if (rc != SQLITE_OK) {
        LOGE("Failed to prepare statement: %s", sqlite3_errmsg(db));
        sqlite3_close(db);
        return 1;
    }

    sqlite3_bind_blob(stmt, 1, data.m_key_hash, 20, SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 2, data.m_key, 32, SQLITE_STATIC);

    int rv = 0;
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        LOGE("Execution failed: %s", sqlite3_errmsg(db));
        rv = 1;
    }

    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rv;
}

} // namespace db

namespace SwapStates {

const std::vector<int64_t> &endedStates()
{
    static const std::vector<int64_t> states = [] {
        std::vector<int64_t> ended;
        for (const auto &state : db::swapStateData()) {
            if (state.m_swap_ended) {
                ended.push_back(state.m_state_ind);
            }
        }
        return ended;
    }();
    return states;
}

const std::vector<int64_t> &reportedStates()
{
    static const std::vector<int64_t> states = [] {
        std::vector<int64_t> reported = endedStates();
        reported.push_back(NOSCRIPT_TX_REDEEMED);
        return reported;
    }();
    return states;
}

} // namespace SwapStates
} // namespace bsx
