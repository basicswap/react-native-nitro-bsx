/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "bsx_db.h"
#include "contrib/sqlite3.h"
#include "db_previous_schema.h"
#include "schema.h"

#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace fs = std::filesystem;

static std::set<std::string> query_column(sqlite3 *db, const std::string &sql, int col)
{
    std::set<std::string> rv;
    sqlite3_stmt *stmt;
    munit_assert(SQLITE_OK == sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, 0));
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *text = (const char *)sqlite3_column_text(stmt, col);
        if (text) {
            rv.insert(text);
        }
    }
    sqlite3_finalize(stmt);
    return rv;
}

MunitResult test_schema_wallet_tables(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests";
    fs::create_directories(dir);
    const std::string db_path = dir + "/test_schema.sqlite";
    fs::remove(db_path);

    munit_assert(0 == bsx::db::check_db(db_path));

    sqlite3 *db;
    munit_assert(SQLITE_OK == sqlite3_open(db_path.c_str(), &db));

    std::set<std::string> tables =
        query_column(db, "SELECT name FROM sqlite_master WHERE type='table';", 0);
    for (const char *name :
         {"identities", "wallet_keys", "main_extkey", "swapkeys", "debug_keys", "pinned_certs"}) {
        munit_assert(tables.count(name) == 1);
    }

    std::set<std::string> identities = query_column(db, "PRAGMA table_info(identities);", 1);
    munit_assert(identities ==
                 std::set<std::string>({"id", "identity", "account_extkey", "key_id", "label"}));

    std::set<std::string> wallet_keys = query_column(db, "PRAGMA table_info(wallet_keys);", 1);
    munit_assert(wallet_keys ==
                 std::set<std::string>({"id", "coin_type", "key_id", "path", "pubkey", "purpose"}));

    std::set<std::string> main_extkey = query_column(db, "PRAGMA table_info(main_extkey);", 1);
    munit_assert(main_extkey == std::set<std::string>(
                                    {"id", "encrypted_extkey", "encrypted_mnemonic", "birthday"}));

    // The same key id may exist for two coins, but not twice for one.
    std::set<std::string> indices = query_column(db, "PRAGMA index_list(wallet_keys);", 1);
    munit_assert(indices.count("wk_coin_key_id") == 1);

    std::set<std::string> pinned_certs = query_column(db, "PRAGMA table_info(pinned_certs);", 1);
    munit_assert(pinned_certs == std::set<std::string>({"id", "host", "port", "fingerprint",
                                                        "first_seen", "can_change"}));

    // One pin per host and port, so a second connection cannot quietly add a
    // second trusted certificate beside the first.
    std::set<std::string> cert_indices = query_column(db, "PRAGMA index_list(pinned_certs);", 1);
    munit_assert(cert_indices.count("pc_host_port") == 1);

    std::set<std::string> ca_certs = query_column(db, "PRAGMA table_info(ca_certs);", 1);
    munit_assert(ca_certs ==
                 std::set<std::string>({"id", "label", "host", "port", "pem", "added_at"}));

    // Not unique: one server can need more than one anchor.
    std::set<std::string> ca_indices = query_column(db, "PRAGMA index_list(ca_certs);", 1);
    munit_assert(ca_indices.count("cc_host_port") == 1);

    munit_assert(SQLITE_OK ==
                 sqlite3_exec(db,
                              "INSERT INTO wallet_keys (coin_type, key_id, path, pubkey)"
                              " VALUES (1, x'0011', x'0000000000000000', x'02');",
                              0, 0, 0));
    munit_assert(SQLITE_OK ==
                 sqlite3_exec(db,
                              "INSERT INTO wallet_keys (coin_type, key_id, path, pubkey)"
                              " VALUES (2, x'0011', x'0000000000000000', x'02');",
                              0, 0, 0));
    munit_assert(SQLITE_OK !=
                 sqlite3_exec(db,
                              "INSERT INTO wallet_keys (coin_type, key_id, path, pubkey)"
                              " VALUES (1, x'0011', x'0000000100000005', x'03');",
                              0, 0, 0));

    sqlite3_close(db);

    // Re-checking an existing db must not fail or duplicate anything.
    munit_assert(0 == bsx::db::check_db(db_path));
    munit_assert(SQLITE_OK == sqlite3_open(db_path.c_str(), &db));
    munit_assert(query_column(db, "SELECT name FROM sqlite_master WHERE type='table';", 0)
                     .count("wallet_keys") == 1);
    sqlite3_close(db);

    fs::remove(db_path);
    return MUNIT_OK;
}

// LENGTH_EQUAL filters on the length of a blob rather than on its value, so it
// is the one comparison whose left side is not the bound column. Driven through
// the cursor because the builder itself is private, which covers the binding
// too: the parameter is still named for the column.
MunitResult test_schema_filter_length_equal(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests";
    fs::create_directories(dir);
    const std::string db_path = dir + "/test_schema_filter.sqlite";
    fs::remove(db_path);
    munit_assert(0 == bsx::db::check_db(db_path));

    const int coin_type = 2;
    bsx::BSXDB db;
    db.m_db_path = db_path;
    munit_assert(0 == db.openDB());

    bsx::BlockIndexData bi;
    bi.m_header_data.assign(80, 0x11);
    bi.m_chain_work.assign(32, 0x01);
    bi.m_block_height = 588;
    munit_assert(0 == db.insertBlockIndex(coin_type, bi));

    // An ordinary header is stored without chain_work.
    bi.m_chain_work.clear();
    bi.m_header_data.assign(80, 0x22);
    for (int height : {600, 627}) {
        bi.m_block_height = height;
        munit_assert(0 == db.insertBlockIndex(coin_type, bi));
    }

    bsx::QueryOptions query_opts;
    query_opts.m_sorts = {bsx::SortData("block_height", bsx::SortTypes::DESC)};
    query_opts.m_limit = 1;
    bsx::DBCursor cursor;
    bsx::BlockIndexData row;

    // Without the length filter the highest row wins, and it is the wrong one.
    query_opts.m_filters = {
        bsx::FilterData("block_height", bsx::ComparisonTypes::LTE, (int64_t)627)};
    munit_assert(0 == db.prepareBlockIndexQuery(cursor, coin_type, query_opts));
    munit_assert(0 == db.stepBlockIndexQuery(cursor, row));
    munit_assert(627 == row.m_block_height);
    munit_assert(0 == db.closeCursor(cursor));

    query_opts.m_filters.emplace_back("chain_work", bsx::ComparisonTypes::LENGTH_EQUAL,
                                      (int64_t)32);
    munit_assert(0 == db.prepareBlockIndexQuery(cursor, coin_type, query_opts));
    munit_assert(0 == db.stepBlockIndexQuery(cursor, row));
    munit_assert(588 == row.m_block_height);
    munit_assert(32 == row.m_chain_work.size());
    munit_assert(0 == db.closeCursor(cursor));

    // A length nothing has matches nothing, rather than everything.
    query_opts.m_filters.back() =
        bsx::FilterData("chain_work", bsx::ComparisonTypes::LENGTH_EQUAL, (int64_t)31);
    munit_assert(0 == db.prepareBlockIndexQuery(cursor, coin_type, query_opts));
    munit_assert(0 != db.stepBlockIndexQuery(cursor, row));
    munit_assert(0 == db.closeCursor(cursor));

    munit_assert(0 == db.closeDB());
    fs::remove(db_path);
    return MUNIT_OK;
}

static int user_version(sqlite3 *db)
{
    sqlite3_stmt *stmt;
    munit_assert(SQLITE_OK == sqlite3_prepare_v2(db, "PRAGMA user_version;", -1, &stmt, 0));
    munit_assert(SQLITE_ROW == sqlite3_step(stmt));
    const int version = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    return version;
}

MunitResult test_schema_unknown_column_type(const MunitParameter params[], void *data)
{
    sqlite3 *mem_db;
    munit_assert(SQLITE_OK == sqlite3_open(":memory:", &mem_db));
    const bsx::db::Table bad("t", {bsx::db::Column("id", bsx::db::CT_INT, true),
                                   bsx::db::Column("value", bsx::db::CT_STRING + 1)});
    munit_assert(0 != bsx::db::create_table(mem_db, bad));
    munit_assert(0 == bsx::db::create_table(mem_db, bsx::db::Table("t", {bad.m_columns[0]})));
    munit_assert(0 != bsx::db::sync_table(mem_db, bad));
    munit_assert(query_column(mem_db, "SELECT name FROM pragma_table_info('t');", 0) ==
                 std::set<std::string>({"id"}));
    sqlite3_close(mem_db);
    return MUNIT_OK;
}

MunitResult test_schema_failed_migration(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests";
    fs::create_directories(dir);
    const std::string db_path = dir + "/test_schema_not_a_db.sqlite";
    {
        std::ofstream f(db_path, std::ios::binary | std::ios::trunc);
        f << std::string(4096, 'x');
    }
    munit_assert(0 != bsx::db::check_db(db_path));
    fs::remove(db_path);
    return MUNIT_OK;
}

// Columns and indexes per table: an upgrade appends the columns it adds
static std::map<std::string, std::set<std::string>> schema_of(sqlite3 *db)
{
    std::map<std::string, std::set<std::string>> rv;
    for (const auto &table : query_column(
             db,
             "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%';",
             0)) {
        rv[table] = query_column(db,
                                 "SELECT name || ':' || type || ':' || \"notnull\" || ':' ||"
                                 " ifnull(dflt_value, '') || ':' || pk FROM pragma_table_info('" +
                                     table + "');",
                                 0);
        for (const auto &index :
             query_column(db,
                          "SELECT (SELECT group_concat(name) FROM pragma_index_info(il.name)) ||"
                          " ':' || il.\"unique\" FROM pragma_index_list('" +
                              table + "') AS il;",
                          0)) {
            rv[table].insert("index " + index);
        }
    }
    return rv;
}

static void check_upgrade(const char *old_schema, int old_version,
                          const std::function<void(sqlite3 *)> &check_upgraded = nullptr)
{
    const std::string dir = "/tmp/mbsx_unittests";
    fs::create_directories(dir);
    const std::string fresh_path = dir + "/test_schema_fresh.sqlite";
    const std::string db_path = dir + "/test_schema_v" + std::to_string(old_version) + ".sqlite";
    fs::remove(fresh_path);
    fs::remove(db_path);
    munit_assert(0 == bsx::db::check_db(fresh_path));
    sqlite3 *db;
    munit_assert(SQLITE_OK == sqlite3_open(fresh_path.c_str(), &db));
    const int current_version = user_version(db);
    const auto fresh = schema_of(db);
    sqlite3_close(db);
    munit_assert(SQLITE_OK == sqlite3_open(db_path.c_str(), &db));
    munit_assert(SQLITE_OK == sqlite3_exec(db, old_schema, 0, 0, 0));
    const auto tables = schema_of(db);
    for (const auto &[table, _] : tables) {
        if (table == "kvint") {
            continue;
        }
        const std::set<std::string> insert = query_column(
            db,
            "SELECT 'INSERT INTO " + table +
                " (' || group_concat(name, ', ') || ') VALUES (' || group_concat(CASE type"
                " WHEN 'INTEGER' THEN '1' WHEN 'BLOB' THEN 'x''01''' ELSE '''1''' END, ', ')"
                " || ');' FROM pragma_table_info('" +
                table + "');",
            0);
        munit_assert_size(insert.size(), ==, 1);
        munit_assert(SQLITE_OK == sqlite3_exec(db, insert.begin()->c_str(), 0, 0, 0));
    }
    const std::string set_version = "INSERT INTO kvint (key, value) VALUES ('db_data_version', 3);"
                                    "PRAGMA user_version = " +
                                    std::to_string(old_version) + ";";
    munit_assert(SQLITE_OK == sqlite3_exec(db, set_version.c_str(), 0, 0, 0));
    sqlite3_close(db);
    munit_assert(0 == bsx::db::check_db(db_path));
    munit_assert(SQLITE_OK == sqlite3_open(db_path.c_str(), &db));
    munit_assert_int(user_version(db), ==, current_version);
    munit_assert(schema_of(db) == fresh);
    for (const auto &[table, _] : tables) {
        munit_assert(query_column(db, "SELECT COUNT(*) FROM " + table + ";", 0) ==
                     std::set<std::string>({"1"}));
    }
    if (check_upgraded) {
        check_upgraded(db);
    }
    sqlite3_close(db);
    fs::remove(fresh_path);
    fs::remove(db_path);
}

MunitResult test_schema_upgrade(const MunitParameter params[], void *data)
{
    const std::string dir = "/tmp/mbsx_unittests";
    fs::create_directories(dir);
    const std::string fresh_path = dir + "/test_schema_current.sqlite";
    fs::remove(fresh_path);
    munit_assert(0 == bsx::db::check_db(fresh_path));
    sqlite3 *db;
    munit_assert(SQLITE_OK == sqlite3_open(fresh_path.c_str(), &db));
    const int current_version = user_version(db);
    sqlite3_close(db);
    fs::remove(fresh_path);
    if (DB_PREVIOUS_SCHEMA_VERSION != current_version - 1) {
        munit_errorf("db_previous_schema.h holds version %d, the current version is %d: replace it"
                     " with version %d's schema",
                     DB_PREVIOUS_SCHEMA_VERSION, current_version, current_version - 1);
    }
    check_upgrade(DB_PREVIOUS_SCHEMA, DB_PREVIOUS_SCHEMA_VERSION, [](sqlite3 *db) {
        for (const char *table : {"swaprequests", "deposits"}) {
            munit_assert(query_column(db, std::string("SELECT min_reputation FROM ") + table, 0) ==
                         std::set<std::string>({std::to_string(bsx::DEFAULT_MIN_REPUTATION)}));
        }
    });
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"schema_wallet_tables", test_schema_wallet_tables, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {(char *)"schema_filter_length_equal", test_schema_filter_length_equal, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"schema_unknown_column_type", test_schema_unknown_column_type, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"schema_failed_migration", test_schema_failed_migration, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"schema_upgrade", test_schema_upgrade, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_schema_tests() { return tests; }
