#include <algorithm>

#include "sentinel/database/store.hpp"

namespace sentinel {

void Store::upsert_indicator(const Indicator& i) {
    const auto value = canonical_indicator(i.type, i.value);
    if (!value) throw std::invalid_argument("invalid " + sanitize(i.type, 16) + " indicator");
    std::lock_guard lock(db_.mutex());
    db_.prepare("INSERT INTO threat_indicators(value,type,reputation,source,confidence,expires,last_seen,description) "
                "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(value) DO UPDATE SET type=excluded.type, reputation=excluded.reputation, "
                "source=excluded.source, confidence=excluded.confidence, expires=excluded.expires, description=excluded.description")
        .bind(*value).bind(i.type).bind(i.reputation).bind(i.source).bind(std::clamp(i.confidence, 0, 100))
        .bind(i.expires).bind(i.last_seen).bind(i.description).run();
}

void Store::delete_indicator(const std::string& value) {
    std::lock_guard lock(db_.mutex());
    db_.prepare("DELETE FROM threat_indicators WHERE value=?").bind(value).run();
}

std::vector<Indicator> Store::indicators() {
    std::lock_guard lock(db_.mutex());
    auto s = db_.prepare("SELECT type,value,reputation,source,confidence,expires,last_seen,description FROM threat_indicators ORDER BY type,value");
    std::vector<Indicator> out;
    while (s.step())
        out.push_back({s.text(0), s.text(1), s.text(2), s.text(3), static_cast<int>(s.integer(4)), s.integer(5),
                       s.integer(6), s.text(7)});
    return out;
}

void Store::touch_indicator(const std::string& value, TimeMs seen) {
    std::lock_guard lock(db_.mutex());
    db_.prepare("UPDATE threat_indicators SET last_seen=MAX(last_seen,?) WHERE value=?").bind(seen).bind(value).run();
}

void Store::seed_rules(const std::vector<RuleConfig>& rules) {
    std::lock_guard lock(db_.mutex());
    for (const auto& r : rules)
        db_.prepare("INSERT OR IGNORE INTO detection_rules VALUES(?,?,?,?,?,?,?,?)")
            .bind(r.id).bind(r.name).bind(r.description).bind(r.enabled ? 1 : 0).bind(r.threshold)
            .bind(r.window_seconds).bind(r.base_score).bind(r.mitre).run();
}

void Store::save_rule(const RuleConfig& r) {
    if (r.threshold < 1 || r.window_seconds < 1 || r.window_seconds > 86400 || r.base_score < 0 || r.base_score > 100)
        throw std::invalid_argument("rule values out of range (threshold>=1, window 1-86400 s, score 0-100)");
    std::lock_guard lock(db_.mutex());
    db_.prepare("UPDATE detection_rules SET enabled=?, threshold=?, window_seconds=?, base_score=? WHERE id=?")
        .bind(r.enabled ? 1 : 0).bind(r.threshold).bind(r.window_seconds).bind(r.base_score).bind(r.id).run();
}

std::vector<RuleConfig> Store::rules() {
    std::lock_guard lock(db_.mutex());
    auto s = db_.prepare("SELECT id,name,description,enabled,threshold,window_seconds,base_score,mitre FROM detection_rules ORDER BY id");
    std::vector<RuleConfig> out;
    while (s.step())
        out.push_back({s.text(0), s.text(1), s.text(2), s.integer(3) != 0, static_cast<int>(s.integer(4)),
                       static_cast<int>(s.integer(5)), static_cast<int>(s.integer(6)), s.text(7)});
    return out;
}

std::string Store::setting(const std::string& key, const std::string& fallback) {
    std::lock_guard lock(db_.mutex());
    auto s = db_.prepare("SELECT value FROM application_settings WHERE key=?");
    s.bind(key);
    return s.step() ? s.text(0) : fallback;
}

void Store::set_setting(const std::string& key, const std::string& value) {
    std::lock_guard lock(db_.mutex());
    db_.prepare("INSERT INTO application_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        .bind(key).bind(value).run();
}

void Store::add_notification(Severity sev, const std::string& title, const std::string& alert_id) {
    std::lock_guard lock(db_.mutex());
    db_.prepare("INSERT INTO notifications(created,severity,title,alert_id) VALUES(?,?,?,?)")
        .bind(now_ms()).bind(static_cast<int>(sev)).bind(title).bind(alert_id).run();
}

std::vector<Notification> Store::notifications(int limit) {
    std::lock_guard lock(db_.mutex());
    auto s = db_.prepare("SELECT id,created,severity,title,alert_id,read FROM notifications ORDER BY id DESC LIMIT ?");
    s.bind(limit);
    std::vector<Notification> out;
    while (s.step())
        out.push_back({s.integer(0), s.integer(1), static_cast<Severity>(s.integer(2)), s.text(3), s.text(4), s.integer(5) != 0});
    return out;
}

void Store::mark_notifications_read() {
    std::lock_guard lock(db_.mutex());
    db_.exec("UPDATE notifications SET read=1 WHERE read=0");
}

namespace {
std::string audit_hash(const std::string& prev, TimeMs ts, const std::string& actor, const std::string& action,
                       const std::string& target, const std::string& detail) {
    // Length-prefixing keeps field boundaries unambiguous.
    std::string data = prev + std::to_string(ts);
    for (const auto* f : {&actor, &action, &target, &detail}) data += std::to_string(f->size()) + ':' + *f;
    return sha256_hex(data);
}
}  // namespace

void Store::audit(const std::string& actor, const std::string& action, const std::string& target, const std::string& detail) {
    Transaction tx(db_);
    std::string prev;
    {
        auto s = db_.prepare("SELECT hash FROM audit_logs ORDER BY id DESC LIMIT 1");
        if (s.step()) prev = s.text(0);
    }
    const TimeMs ts = now_ms();
    const std::string a = sanitize(actor, 128), t = sanitize(target, 256), d = sanitize(detail, 1024);
    db_.prepare("INSERT INTO audit_logs(ts,actor,action,target,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?)")
        .bind(ts).bind(a).bind(action).bind(t).bind(d).bind(prev).bind(audit_hash(prev, ts, a, action, t, d)).run();
    tx.commit();
}

std::vector<AuditEntry> Store::audit_entries(int limit) {
    std::lock_guard lock(db_.mutex());
    auto s = db_.prepare("SELECT id,ts,actor,action,target,detail FROM audit_logs ORDER BY id DESC LIMIT ?");
    s.bind(limit);
    std::vector<AuditEntry> out;
    while (s.step()) out.push_back({s.integer(0), s.integer(1), s.text(2), s.text(3), s.text(4), s.text(5)});
    return out;
}

bool Store::verify_audit_chain() {
    std::lock_guard lock(db_.mutex());
    auto s = db_.prepare("SELECT ts,actor,action,target,detail,prev_hash,hash FROM audit_logs ORDER BY id");
    std::string prev;
    while (s.step()) {
        if (s.text(5) != prev) return false;
        if (audit_hash(prev, s.integer(0), s.text(1), s.text(2), s.text(3), s.text(4)) != s.text(6)) return false;
        prev = s.text(6);
    }
    return true;
}

std::int64_t Store::add_model(const ModelRecord& m) {
    Transaction tx(db_);
    db_.exec("UPDATE model_versions SET active=0");
    db_.prepare("INSERT INTO model_versions(created,algorithm,training_rows,threshold,active,model,metrics) VALUES(?,?,?,?,1,?,?)")
        .bind(m.created).bind(m.algorithm).bind(m.training_rows).bind(m.threshold).bind(m.model).bind(m.metrics).run();
    const auto id = db_.last_insert_id();
    tx.commit();
    return id;
}

std::vector<ModelRecord> Store::models() {
    std::lock_guard lock(db_.mutex());
    auto s = db_.prepare("SELECT id,created,algorithm,model,metrics,training_rows,threshold,active FROM model_versions ORDER BY id DESC");
    std::vector<ModelRecord> out;
    while (s.step()) {
        double threshold = 0;
        const auto j = nlohmann::json::parse(s.text(3), nullptr, false);
        if (j.is_object()) threshold = j.value("threshold", 0.0);
        out.push_back({s.integer(0), s.integer(1), s.text(2), s.text(3), s.text(4), static_cast<int>(s.integer(5)),
                       threshold, s.integer(7) != 0});
    }
    return out;
}

std::optional<ModelRecord> Store::active_model() {
    for (auto& m : models())
        if (m.active) return m;
    return std::nullopt;
}

void Store::set_model_active(std::int64_t id, bool active) {
    Transaction tx(db_);
    if (active) db_.exec("UPDATE model_versions SET active=0");
    db_.prepare("UPDATE model_versions SET active=? WHERE id=?").bind(active ? 1 : 0).bind(id).run();
    tx.commit();
}

void Store::add_diagnostic(const std::string& collector, const std::string& error, const std::string& sample) {
    std::lock_guard lock(db_.mutex());
    db_.prepare("INSERT INTO collector_diagnostics(ts,collector,error,sample) VALUES(?,?,?,?)")
        .bind(now_ms()).bind(sanitize(collector, 128)).bind(sanitize(error, 256)).bind(sanitize(sample, 256)).run();
    // Bounded so a noisy or hostile source cannot fill the disk.
    db_.exec("DELETE FROM collector_diagnostics WHERE id <= (SELECT MAX(id) FROM collector_diagnostics) - 5000");
}

std::vector<Diagnostic> Store::diagnostics(int limit) {
    std::lock_guard lock(db_.mutex());
    auto s = db_.prepare("SELECT ts,collector,error,sample FROM collector_diagnostics ORDER BY id DESC LIMIT ?");
    s.bind(limit);
    std::vector<Diagnostic> out;
    while (s.step()) out.push_back({s.integer(0), s.text(1), s.text(2), s.text(3)});
    return out;
}

Stats Store::stats(TimeMs now) {
    std::lock_guard lock(db_.mutex());
    Stats st;
    const auto scalar = [this](const std::string& sql) {
        auto s = db_.prepare(sql);
        return s.step() ? s.integer(0) : 0;
    };
    st.events = scalar("SELECT COUNT(*) FROM security_events");
    {
        auto s = db_.prepare("SELECT COUNT(*) FROM security_events WHERE ts>? AND ts<=?");
        s.bind(now - 60000).bind(now);
        if (s.step()) st.events_last_minute = s.integer(0);
    }
    const std::string open = " FROM alerts WHERE status IN ('open','escalated')";
    st.open_alerts = scalar("SELECT COUNT(*)" + open);
    st.critical_alerts = scalar("SELECT COUNT(*)" + open + " AND severity=4");
    st.high_alerts = scalar("SELECT COUNT(*)" + open + " AND severity=3");
    st.active_incidents = scalar("SELECT COUNT(*) FROM incidents WHERE status IN ('New','Investigating','Contained')");
    st.resolved_incidents = scalar("SELECT COUNT(*) FROM incidents WHERE status IN ('Resolved','Closed')");
    st.unread_notifications = scalar("SELECT COUNT(*) FROM notifications WHERE read=0");
    st.parse_failures = scalar("SELECT COUNT(*) FROM collector_diagnostics");
    {
        auto s = db_.prepare("SELECT severity,COUNT(*) FROM security_events GROUP BY severity");
        while (s.step()) st.by_severity[to_string(static_cast<Severity>(s.integer(0)))] = s.integer(1);
    }
    {
        auto s = db_.prepare("SELECT category,COUNT(*) FROM security_events GROUP BY category");
        while (s.step()) st.by_category[s.text(0)] = s.integer(1);
    }
    {
        auto s = db_.prepare("SELECT rule_name,COUNT(*) FROM alerts GROUP BY rule_name");
        while (s.step()) st.by_rule[s.text(0)] = s.integer(1);
    }
    // 30 one-minute buckets ending now.
    constexpr TimeMs kBucket = 60000;
    constexpr int kBuckets = 30;
    const TimeMs start = (now / kBucket - (kBuckets - 1)) * kBucket;
    for (int i = 0; i < kBuckets; ++i) st.timeline.emplace_back(start + i * kBucket, 0);
    auto s = db_.prepare("SELECT (ts-?)/60000, COUNT(*) FROM security_events WHERE ts>=? AND ts<=? GROUP BY 1");
    s.bind(start).bind(start).bind(now);
    while (s.step()) {
        const auto i = s.integer(0);
        if (i >= 0 && i < kBuckets) st.timeline[static_cast<std::size_t>(i)].second = s.integer(1);
    }
    return st;
}

int Store::apply_retention(int days, TimeMs now) {
    if (days < 1) return 0;
    std::lock_guard lock(db_.mutex());
    db_.prepare("DELETE FROM security_events WHERE ts<? AND id NOT IN (SELECT event_id FROM alert_events) "
                "AND id NOT IN (SELECT event_id FROM incident_events)")
        .bind(now - static_cast<TimeMs>(days) * 86400000).run();
    return db_.changes();
}

}  // namespace sentinel
