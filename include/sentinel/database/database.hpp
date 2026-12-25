#pragma once
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>

struct sqlite3;
struct sqlite3_stmt;

namespace sentinel {

struct DbError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

/// Prepared statement. Values are always bound, never concatenated into SQL.
class Statement {
public:
    Statement(sqlite3* db, const std::string& sql);
    ~Statement();
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    Statement& bind(std::int64_t v);
    Statement& bind(int v) { return bind(static_cast<std::int64_t>(v)); }
    Statement& bind(double v);
    Statement& bind(std::string_view v);
    Statement& bind(const std::string& v) { return bind(std::string_view(v)); }
    Statement& bind(const char* v) { return bind(std::string_view(v)); }

    bool step();  ///< true while a row is available
    void run();   ///< execute to completion
    std::int64_t integer(int column) const;
    std::string text(int column) const;

private:
    sqlite3* db_;
    sqlite3_stmt* stmt_ = nullptr;
    int next_ = 1;
};

class Database {
public:
    /// Opens (creating if needed) and migrates the database. ":memory:" is allowed.
    explicit Database(const std::string& path);
    ~Database();
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    Statement prepare(const std::string& sql) { return Statement(db_, sql); }
    void exec(const std::string& sql);
    int changes() const;
    std::int64_t last_insert_id() const;
    void backup_to(const std::string& path);
    bool integrity_ok();
    int schema_version();
    const std::string& path() const { return path_; }
    /// Serialises access; hold it for any multi-statement operation.
    std::recursive_mutex& mutex() { return mutex_; }

private:
    void migrate();
    sqlite3* db_ = nullptr;
    std::string path_;
    std::recursive_mutex mutex_;
};

/// RAII transaction that rolls back unless committed. Nested uses become savepoints.
class Transaction {
public:
    explicit Transaction(Database& db);
    ~Transaction();
    void commit();

private:
    Database& db_;
    std::unique_lock<std::recursive_mutex> lock_;
    bool done_ = false;
};

}  // namespace sentinel
