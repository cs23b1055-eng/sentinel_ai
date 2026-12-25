#include <algorithm>

#include "sentinel/database/store.hpp"

namespace sentinel {
namespace {

#define ALERT_COLUMNS \
    "id,rule_id,rule_name,group_key,source,created,updated,severity,score,status,event_count,explanation,evidence,steps,mitre,synthetic"

std::vector<std::string> strings(const std::string& json) {
    const auto j = nlohmann::json::parse(json, nullptr, false);
    std::vector<std::string> out;
    if (j.is_array())
        for (const auto& v : j)
            if (v.is_string()) out.push_back(v.get<std::string>());
    return out;
}

// Log-derived text can contain invalid UTF-8; replace it rather than throw.
std::string dump(const std::vector<std::string>& v) {
    return nlohmann::json(v).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

Alert read_alert(const Statement& s) {
    Alert a;
    a.id = s.text(0);
    a.rule_id = s.text(1);
    a.rule_name = s.text(2);
    a.group_key = s.text(3);
    a.source = s.text(4);
    a.created = s.integer(5);
    a.updated = s.integer(6);
    a.severity = static_cast<Severity>(s.integer(7));
    a.score = static_cast<int>(s.integer(8));
    a.status = s.text(9);
    a.event_count = static_cast<int>(s.integer(10));
    a.explanation = s.text(11);
    a.evidence = strings(s.text(12));
    a.steps = strings(s.text(13));
    a.mitre = s.text(14);
    a.synthetic = s.integer(15) != 0;
    return a;
}

}  // namespace

std::pair<Alert, bool> Store::upsert_alert(const Detection& d) {
    Transaction tx(db_);
    const TimeMs window = static_cast<TimeMs>(d.window_seconds) * 1000;
    std::string id;
    int previous = 0, previous_count = 0;
    TimeMs previous_updated = 0;
    {
        auto s = db_.prepare("SELECT id,score,event_count,updated FROM alerts WHERE rule_id=? AND group_key=? AND "
                             "status IN ('open','escalated') AND updated>=? AND created<=? ORDER BY updated DESC LIMIT 1");
        s.bind(d.rule_id).bind(d.group_key).bind(d.timestamp - window).bind(d.timestamp + window);
        if (s.step()) {
            id = s.text(0);
            previous = static_cast<int>(s.integer(1));
            previous_count = static_cast<int>(s.integer(2));
            previous_updated = s.integer(3);
        }
    }

    ScoreInput score = d.score;
    {
        auto s = db_.prepare("SELECT COUNT(DISTINCT rule_id) FROM alerts WHERE source=? AND source<>'' AND rule_id<>? AND updated>=?");
        s.bind(d.source).bind(d.rule_id).bind(d.timestamp - 3600000);
        if (s.step()) score.correlated_rules = static_cast<int>(s.integer(0));
    }
    {
        auto s = db_.prepare("SELECT COUNT(*) FROM alerts WHERE source=? AND source<>'' AND updated<? AND id<>?");
        s.bind(d.source).bind(d.timestamp - 3600000).bind(id);
        if (s.step()) score.prior_alerts = static_cast<int>(s.integer(0));
    }

    const bool created = id.empty();
    if (created) id = "alr-" + random_hex(8);
    const int value = std::max(previous, compute_score(score));
    if (created) {
        db_.prepare("INSERT INTO alerts(" ALERT_COLUMNS ") VALUES(?,?,?,?,?,?,?,?,?,'open',0,?,?,?,?,?)")
            .bind(id).bind(d.rule_id).bind(d.rule_name).bind(d.group_key).bind(d.source).bind(d.timestamp)
            .bind(d.timestamp).bind(static_cast<int>(severity_from_score(value))).bind(value)
            .bind(d.explanation).bind(dump(d.evidence)).bind(dump(d.steps)).bind(d.mitre).bind(d.synthetic ? 1 : 0).run();
    }
    db_.prepare("INSERT OR IGNORE INTO alert_events(alert_id,event_id) SELECT ?, id FROM security_events "
                "WHERE id IN (SELECT value FROM json_each(?))")
        .bind(id).bind(dump(d.event_ids)).run();
    int count = 0;
    {
        auto s = db_.prepare("SELECT COUNT(*) FROM alert_events WHERE alert_id=?");
        s.bind(id);
        if (s.step()) count = static_cast<int>(s.integer(0));
    }
    db_.prepare("UPDATE alerts SET updated=?, score=?, severity=?, event_count=?, evidence=?, explanation=? WHERE id=?")
        .bind(std::max(previous_updated, d.timestamp)).bind(value).bind(static_cast<int>(severity_from_score(value)))
        .bind(std::max(previous_count, count)).bind(dump(d.evidence)).bind(d.explanation).bind(id).run();
    auto result = alert(id);
    tx.commit();
    const bool escalated = created || severity_from_score(value) > severity_from_score(previous);
    return {*result, escalated};
}

std::optional<Alert> Store::alert(const std::string& id) {
    std::lock_guard lock(db_.mutex());
    auto s = db_.prepare("SELECT " ALERT_COLUMNS " FROM alerts WHERE id=?");
    s.bind(id);
    if (!s.step()) return std::nullopt;
    return read_alert(s);
}

std::vector<Alert> Store::alerts(int limit, const std::string& status) {
    std::lock_guard lock(db_.mutex());
    auto s = db_.prepare("SELECT " ALERT_COLUMNS " FROM alerts WHERE (?='' OR status=?) ORDER BY updated DESC, score DESC LIMIT ?");
    s.bind(status).bind(status).bind(limit);
    std::vector<Alert> out;
    while (s.step()) out.push_back(read_alert(s));
    return out;
}

void Store::set_alert_status(const std::string& id, const std::string& status) {
    if (status != "open" && status != "escalated" && status != "dismissed" && status != "false_positive")
        throw std::invalid_argument("unknown alert status");
    std::lock_guard lock(db_.mutex());
    db_.prepare("UPDATE alerts SET status=? WHERE id=?").bind(status).bind(id).run();
}

}  // namespace sentinel
