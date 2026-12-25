#include "sentinel/database/database.hpp"

#include <sqlite3.h>

#include <cstdlib>
#include <filesystem>
#include <vector>

namespace sentinel {

Statement::Statement(sqlite3* db, const std::string& sql) : db_(db) {
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt_, nullptr) != SQLITE_OK)
        throw DbError(std::string("prepare failed: ") + sqlite3_errmsg(db));
}
Statement::~Statement() { sqlite3_finalize(stmt_); }

Statement& Statement::bind(std::int64_t v) {
    if (sqlite3_bind_int64(stmt_, next_++, v) != SQLITE_OK) throw DbError(sqlite3_errmsg(db_));
    return *this;
}
Statement& Statement::bind(double v) {
    if (sqlite3_bind_double(stmt_, next_++, v) != SQLITE_OK) throw DbError(sqlite3_errmsg(db_));
    return *this;
}
Statement& Statement::bind(std::string_view v) {
    const char* data = v.data() ? v.data() : "";
    if (sqlite3_bind_text(stmt_, next_++, data, static_cast<int>(v.size()), SQLITE_TRANSIENT) != SQLITE_OK)
        throw DbError(sqlite3_errmsg(db_));
    return *this;
}
bool Statement::step() {
    const int rc = sqlite3_step(stmt_);
    if (rc == SQLITE_ROW) return true;
    if (rc == SQLITE_DONE) return false;
    throw DbError(std::string("statement failed: ") + sqlite3_errmsg(db_));
}
void Statement::run() {
    while (step()) {
    }
}
std::int64_t Statement::integer(int c) const { return sqlite3_column_int64(stmt_, c); }
std::string Statement::text(int c) const {
    const auto* p = reinterpret_cast<const char*>(sqlite3_column_text(stmt_, c));
    return p ? std::string(p, static_cast<std::size_t>(sqlite3_column_bytes(stmt_, c))) : std::string();
}

namespace {

// Append new migrations; never edit an existing one.
const std::vector<const char*> kMigrations{
    R"sql(
CREATE TABLE roles(name TEXT PRIMARY KEY);
CREATE TABLE permissions(name TEXT PRIMARY KEY);
CREATE TABLE role_permissions(role TEXT NOT NULL REFERENCES roles(name), permission TEXT NOT NULL REFERENCES permissions(name), PRIMARY KEY(role, permission));
CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
  role TEXT NOT NULL REFERENCES roles(name), active INTEGER NOT NULL DEFAULT 1, failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
CREATE TABLE security_events(id TEXT PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL, host TEXT, category TEXT,
  action TEXT, severity INTEGER NOT NULL, user TEXT, src_ip TEXT, dst_ip TEXT, dst_port INTEGER, process TEXT, command TEXT,
  domain TEXT, file_hash TEXT, message TEXT, raw TEXT, synthetic INTEGER NOT NULL, fingerprint TEXT NOT NULL UNIQUE);
CREATE INDEX idx_events_ts ON security_events(ts);
CREATE INDEX idx_events_src ON security_events(src_ip, ts);
CREATE INDEX idx_events_action ON security_events(action, ts);
CREATE TABLE alerts(id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, rule_name TEXT NOT NULL, group_key TEXT NOT NULL,
  source TEXT, created INTEGER NOT NULL, updated INTEGER NOT NULL, severity INTEGER NOT NULL, score INTEGER NOT NULL,
  status TEXT NOT NULL, event_count INTEGER NOT NULL, explanation TEXT, evidence TEXT, steps TEXT, mitre TEXT,
  synthetic INTEGER NOT NULL);
CREATE INDEX idx_alerts_group ON alerts(rule_id, group_key, status);
CREATE INDEX idx_alerts_created ON alerts(created);
CREATE TABLE alert_events(alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  event_id TEXT NOT NULL REFERENCES security_events(id), PRIMARY KEY(alert_id, event_id));
CREATE TABLE incidents(id TEXT PRIMARY KEY, title TEXT NOT NULL, severity INTEGER NOT NULL, status TEXT NOT NULL,
  assignee TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, updated INTEGER NOT NULL, resolution TEXT NOT NULL DEFAULT '');
CREATE TABLE incident_alerts(incident_id TEXT NOT NULL REFERENCES incidents(id), alert_id TEXT NOT NULL REFERENCES alerts(id), PRIMARY KEY(incident_id, alert_id));
CREATE TABLE incident_events(incident_id TEXT NOT NULL REFERENCES incidents(id), event_id TEXT NOT NULL REFERENCES security_events(id), PRIMARY KEY(incident_id, event_id));
CREATE TABLE incident_notes(id INTEGER PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id), author TEXT NOT NULL, created INTEGER NOT NULL, body TEXT NOT NULL);
CREATE TABLE assets(name TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE threat_indicators(value TEXT PRIMARY KEY, type TEXT NOT NULL, reputation TEXT NOT NULL, source TEXT NOT NULL,
  confidence INTEGER NOT NULL, expires INTEGER NOT NULL, last_seen INTEGER NOT NULL, description TEXT);
CREATE TABLE detection_rules(id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT, enabled INTEGER NOT NULL,
  threshold INTEGER NOT NULL, window_seconds INTEGER NOT NULL, base_score INTEGER NOT NULL, mitre TEXT);
CREATE TABLE model_versions(id INTEGER PRIMARY KEY, created INTEGER NOT NULL, algorithm TEXT NOT NULL,
  training_rows INTEGER NOT NULL, threshold REAL NOT NULL, active INTEGER NOT NULL, model TEXT NOT NULL, metrics TEXT NOT NULL);
CREATE TABLE notifications(id INTEGER PRIMARY KEY, created INTEGER NOT NULL, severity INTEGER NOT NULL, title TEXT NOT NULL, alert_id TEXT, read INTEGER NOT NULL DEFAULT 0);
CREATE TABLE audit_logs(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE application_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE collector_diagnostics(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, collector TEXT NOT NULL, error TEXT NOT NULL, sample TEXT NOT NULL);
)sql"};

}  // namespace

Database::Database(const std::string& path) : path_(path) {
    const bool is_file = path != ":memory:";
    if (sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                        nullptr) != SQLITE_OK) {
        const std::string msg = db_ ? sqlite3_errmsg(db_) : "out of memory";
        sqlite3_close(db_);
        throw DbError("cannot open database: " + msg);
    }
    try {
        if (is_file) {
            std::error_code ec;  // best effort: not every filesystem has POSIX permissions
            std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, ec);
        }
        sqlite3_busy_timeout(db_, 5000);
#ifdef SENTINEL_SQLCIPHER
        if (is_file) {
            const char* key = std::getenv("SENTINEL_DB_KEY");
            if (!key || std::string(key).size() < 10)
                throw DbError("this build encrypts the database: set SENTINEL_DB_KEY (10+ characters)");
            if (sqlite3_key(db_, key, static_cast<int>(std::string(key).size())) != SQLITE_OK)
                throw DbError("cannot set the database key");
            try {
                prepare("SELECT count(*) FROM sqlite_master").step();
            } catch (const DbError&) {
                throw DbError("wrong SENTINEL_DB_KEY, or the database is not encrypted");
            }
        }
#endif
        exec("PRAGMA foreign_keys=ON");
        if (is_file) exec("PRAGMA journal_mode=WAL");
        migrate();
    } catch (...) {
        sqlite3_close(db_);
        throw;
    }
}

Database::~Database() { sqlite3_close(db_); }

void Database::exec(const std::string& sql) {
    std::lock_guard lock(mutex_);
    char* err = nullptr;
    if (sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        const std::string msg = err ? err : "unknown error";
        sqlite3_free(err);
        throw DbError(msg);
    }
}

int Database::changes() const { return sqlite3_changes(db_); }
std::int64_t Database::last_insert_id() const { return sqlite3_last_insert_rowid(db_); }

int Database::schema_version() {
    auto s = prepare("PRAGMA user_version");
    return s.step() ? static_cast<int>(s.integer(0)) : 0;
}

void Database::migrate() {
    const int version = schema_version();
    if (version > static_cast<int>(kMigrations.size()))
        throw DbError("database was created by a newer SentinelAI version");
    for (std::size_t i = static_cast<std::size_t>(version); i < kMigrations.size(); ++i) {
        Transaction tx(*this);
        exec(kMigrations[i]);
        exec("PRAGMA user_version=" + std::to_string(i + 1));
        tx.commit();
    }
}

void Database::backup_to(const std::string& path) {
    std::lock_guard lock(mutex_);
    std::error_code ec;
    if (std::filesystem::exists(path, ec)) throw DbError("backup target already exists: " + path);
    prepare("VACUUM INTO ?").bind(path).run();
    std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, ec);
}

bool Database::integrity_ok() {
    std::lock_guard lock(mutex_);
    auto s = prepare("PRAGMA integrity_check");
    return s.step() && s.text(0) == "ok";
}

Transaction::Transaction(Database& db) : db_(db), lock_(db.mutex()) { db_.exec("SAVEPOINT tx"); }
Transaction::~Transaction() {
    if (done_) return;
    try {
        db_.exec("ROLLBACK TO tx; RELEASE tx");
    } catch (const DbError&) {
    }
}
void Transaction::commit() {
    db_.exec("RELEASE tx");
    done_ = true;
}

}  // namespace sentinel
