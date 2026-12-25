#include <algorithm>

#include "sentinel/database/store.hpp"

namespace sentinel {
namespace {

#define EVENT_COLUMNS \
    "e.id,e.ts,e.source,e.host,e.category,e.action,e.severity,e.user,e.src_ip,e.dst_ip,e.dst_port," \
    "e.process,e.command,e.domain,e.file_hash,e.message,e.raw,e.synthetic,e.fingerprint"

Event read_event(const Statement& s) {
    Event e;
    e.id = s.text(0);
    e.timestamp = s.integer(1);
    e.source = s.text(2);
    e.host = s.text(3);
    e.category = s.text(4);
    e.action = s.text(5);
    e.severity = static_cast<Severity>(s.integer(6));
    e.user = s.text(7);
    e.src_ip = s.text(8);
    e.dst_ip = s.text(9);
    e.dst_port = static_cast<int>(s.integer(10));
    e.process = s.text(11);
    e.command = s.text(12);
    e.domain = s.text(13);
    e.file_hash = s.text(14);
    e.message = s.text(15);
    e.raw = s.text(16);
    e.synthetic = s.integer(17) != 0;
    e.fingerprint = s.text(18);
    return e;
}

const char* kWhere =
    " FROM security_events e WHERE e.severity>=? AND (?='' OR e.category=?) AND (?='' OR "
    "e.message LIKE ? ESCAPE '\\' OR e.user LIKE ? ESCAPE '\\' OR e.src_ip LIKE ? ESCAPE '\\' OR "
    "e.host LIKE ? ESCAPE '\\' OR e.command LIKE ? ESCAPE '\\' OR e.action LIKE ? ESCAPE '\\')";

void bind_filter(Statement& s, const EventFilter& f) {
    std::string like = "%";
    for (char c : f.text) {
        if (c == '%' || c == '_' || c == '\\') like += '\\';
        like += c;
    }
    like += '%';
    s.bind(f.min_severity).bind(f.category).bind(f.category).bind(f.text);
    for (int i = 0; i < 6; ++i) s.bind(like);
}

}  // namespace

bool Store::insert_event(const Event& e) {
    std::lock_guard lock(db_.mutex());
    db_.prepare("INSERT OR IGNORE INTO security_events(id,ts,source,host,category,action,severity,user,src_ip,dst_ip,"
                "dst_port,process,command,domain,file_hash,message,raw,synthetic,fingerprint) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(e.id).bind(e.timestamp).bind(e.source).bind(e.host).bind(e.category).bind(e.action)
        .bind(static_cast<int>(e.severity)).bind(e.user).bind(e.src_ip).bind(e.dst_ip).bind(e.dst_port)
        .bind(e.process).bind(e.command).bind(e.domain).bind(e.file_hash).bind(e.message).bind(e.raw)
        .bind(e.synthetic ? 1 : 0).bind(e.fingerprint).run();
    if (db_.changes() == 0) return false;
    if (!e.host.empty())
        db_.prepare("INSERT INTO assets(name,first_seen,last_seen) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET "
                    "first_seen=MIN(first_seen,excluded.first_seen), last_seen=MAX(last_seen,excluded.last_seen)")
            .bind(e.host).bind(e.timestamp).bind(e.timestamp).run();
    return true;
}

std::optional<Event> Store::event(const std::string& id) {
    std::lock_guard lock(db_.mutex());
    auto s = db_.prepare("SELECT " EVENT_COLUMNS " FROM security_events e WHERE e.id=?");
    s.bind(id);
    if (!s.step()) return std::nullopt;
    return read_event(s);
}

std::vector<Event> Store::events(const EventFilter& f) {
    std::lock_guard lock(db_.mutex());
    // Column names cannot be bound, so the sort key is matched against a fixed list.
    static const std::vector<std::string> sortable{"ts", "severity", "source", "category", "user", "src_ip", "action", "host"};
    const std::string column = std::find(sortable.begin(), sortable.end(), f.sort) != sortable.end() ? f.sort : "ts";
    auto s = db_.prepare("SELECT " EVENT_COLUMNS + std::string(kWhere) + " ORDER BY e." + column +
                         (f.descending ? " DESC" : " ASC") + ", e.rowid DESC LIMIT ? OFFSET ?");
    bind_filter(s, f);
    s.bind(std::clamp(f.limit, 1, 100000)).bind(std::max(0, f.offset));
    std::vector<Event> out;
    while (s.step()) out.push_back(read_event(s));
    return out;
}

std::int64_t Store::count_events(const EventFilter& f) {
    std::lock_guard lock(db_.mutex());
    auto s = db_.prepare("SELECT COUNT(*)" + std::string(kWhere));
    bind_filter(s, f);
    return s.step() ? s.integer(0) : 0;
}

std::vector<Event> Store::events_between(TimeMs from, TimeMs to, int limit) {
    std::lock_guard lock(db_.mutex());
    // Newest `limit` rows in the range, returned oldest first.
    auto s = db_.prepare("SELECT " EVENT_COLUMNS " FROM security_events e WHERE e.ts>=? AND e.ts<=? ORDER BY e.ts DESC LIMIT ?");
    s.bind(from).bind(to).bind(limit);
    std::vector<Event> out;
    while (s.step()) out.push_back(read_event(s));
    std::reverse(out.begin(), out.end());
    return out;
}

std::vector<Event> Store::alert_events(const std::string& alert_id) {
    std::lock_guard lock(db_.mutex());
    auto s = db_.prepare("SELECT " EVENT_COLUMNS " FROM security_events e JOIN alert_events a ON a.event_id=e.id "
                         "WHERE a.alert_id=? ORDER BY e.ts");
    s.bind(alert_id);
    std::vector<Event> out;
    while (s.step()) out.push_back(read_event(s));
    return out;
}

}  // namespace sentinel
