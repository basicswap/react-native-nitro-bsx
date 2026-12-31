/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "crypto/secure_bytes.h"
#include "messages_npb.h"
#include <string>
#include <vector>

struct sqlite3;

struct sqlite3;

namespace bsx {

class StateData {
  public:
    int m_state_ind;
    std::string m_label;
    std::string m_note;
    bool m_in_progress{0};
    bool m_in_error{0};
    bool m_swap_failed{0};
    bool m_swap_ended{0};
    bool m_can_accept{0};
    bool m_can_expire{0};
    bool m_can_timeout{0};
};

namespace db {

// Each swap state's flags, as the swapstates table holds them
const std::vector<StateData> &swapStateData();

enum ColumnTypes {
    CT_BOOL = 0,
    CT_BYTES = 1,
    CT_INT = 2,
    CT_INT64 = 3,
    CT_STRING = 4,
};

class Column {
  public:
    Column(std::string name, int type) : m_name(name), m_type(type) {};
    Column(std::string name, int type, bool primary_key)
        : m_name(name), m_type(type), m_primary_key(primary_key) {};
    Column(std::string name, int type, bool primary_key, bool unique)
        : m_name(name), m_type(type), m_primary_key(primary_key), m_unique(unique) {};
    std::string m_name;
    int m_type;
    bool m_primary_key{false};
    bool m_unique{false};
};

class Index {
  public:
    Index(std::string name, std::vector<std::string> columns, bool unique = false)
        : m_name(name), m_columns(columns), m_unique(unique) {};
    std::string m_name;
    std::vector<std::string> m_columns;
    bool m_unique;
};

class Table {
  public:
    Table(std::string name, std::vector<Column> columns) : m_name(name), m_columns(columns) {};
    Table(std::string name, std::vector<Column> columns, std::vector<Index> indices)
        : m_name(name), m_columns(columns), m_indices(indices) {};
    std::string m_name;
    std::vector<Column> m_columns;
    std::vector<Index> m_indices;
};

const Table *get_table_schema(const char *table_name);
int create_table(sqlite3 *db, const Table &table);
int sync_table(sqlite3 *db, const Table &table);
// key is an encrypted db's raw cipher key and salt, empty for a plain db
int open_db(sqlite3 **db, const std::string &db_path, const secure_bytes &key);
// An empty key decrypts the db
int rekey_db(sqlite3 *db, const secure_bytes &key);
int check_db(const std::string &db_path, const secure_bytes &key = secure_bytes());
constexpr size_t DB_HEADER_LEN = 16;
// An encrypted db's first bytes are its salt; a plain one's are sqlite's magic string
void read_db_header(const std::string &db_path, unsigned char (&header)[DB_HEADER_LEN],
                    bool &have_header, bool &encrypted);

class SwapRequestData {
  public:
    int m_protocol_version{0};
    int64_t m_created_at{0};
    int64_t m_expire_at{0};
    int m_day_key_count{0};
    unsigned char *m_request_id{nullptr};
    int m_state{0};
    std::vector<unsigned char> m_script_to;
    std::vector<unsigned char> m_change_script;
    int m_min_reputation{0};
    int m_min_lock_time{0};

    std::vector<std::vector<unsigned char>> m_data_stack; // null field pointers will point here
};

class SwapOutput {
  public:
    int m_coin_type{0};
    unsigned char *m_txid{nullptr};
    int m_n{0};
    int64_t m_value{0};
    unsigned char *m_script{nullptr};
    int m_script_size{0};

    std::vector<std::vector<unsigned char>> m_data_stack; // null field pointers will point here
};

class DebugKey {
  public:
    // Debug
    DebugKey() {};
    DebugKey(unsigned char *key_hash, unsigned char *key) : m_key_hash(key_hash), m_key(key) {};

    unsigned char *m_key_hash{nullptr};
    unsigned char *m_key{nullptr};

    std::vector<std::vector<unsigned char>> m_data_stack; // null field pointers will point here
};

int save_debug_key(const std::string &db_path, const secure_bytes &key, const DebugKey &data);
int load_debug_key(const std::string &db_path, DebugKey &data,
                   const std::vector<unsigned char> &key_hash);
} // namespace db
} // namespace bsx
