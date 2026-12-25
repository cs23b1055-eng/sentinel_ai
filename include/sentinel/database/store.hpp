#pragma once
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "sentinel/database/database.hpp"
#include "sentinel/detection/engine.hpp"

namespace sentinel {

struct Alert {
    std::string id, rule_id, rule_name, group_key, source, status, explanation, mitre;
    TimeMs created = 0, updated = 0;
    Severity severity = Severity::Informational;
    int score = 0, event_count = 0;
    std::vector<std::string> evidence, steps;
    bool synthetic = false;
};

struct EventFilter {
    std::string text;  ///< substring of message, user, address, host or command
    std::string category;
    int min_severity = 0;
    std::string sort = "ts";  ///< ts, severity, source, category, user, src_ip
    bool descending = true;
    int limit = 200;
    int offset = 0;
};

struct Notification {
    std::int64_t id = 0;
    TimeMs created = 0;
    Severity severity = Severity::Informational;
    std::string title, alert_id;
    bool read = false;
};

struct AuditEntry {
    std::int64_t id = 0;
    TimeMs ts = 0;
    std::string actor, action, target, detail;
};

struct ModelRecord {
    std::int64_t id = 0;
    TimeMs created = 0;
    std::string algorithm, model, metrics;
    int training_rows = 0;
    double threshold = 0;
    bool active = false;
};

struct Diagnostic {
    TimeMs ts = 0;
    std::string collector, error, sample;
};

struct Stats {
    std::int64_t events = 0, events_last_minute = 0, critical_alerts = 0, high_alerts = 0, open_alerts = 0,
                 active_incidents = 0, resolved_incidents = 0, unread_notifications = 0, parse_failures = 0;
    std::map<std::string, std::int64_t> by_severity, by_category, by_rule;
    std::vector<std::pair<TimeMs, std::int64_t>> timeline;  ///< events per bucket, oldest first
};

/// Repository over the SQLite schema. All methods are thread safe.
class Store {
public:
    explicit Store(Database& db) : db_(db) {}
    Database& db() { return db_; }

    bool insert_event(const Event& e);  ///< false when it is a duplicate
    std::optional<Event> event(const std::string& id);
    std::vector<Event> events(const EventFilter& f);
    std::int64_t count_events(const EventFilter& f);
    std::vector<Event> events_between(TimeMs from, TimeMs to, int limit);  ///< oldest first

    /// Merges into an open alert for the same rule and key when inside the rule window.
    /// Returns the alert and whether it is new or became more severe.
    std::pair<Alert, bool> upsert_alert(const Detection& d);
    std::optional<Alert> alert(const std::string& id);
    std::vector<Alert> alerts(int limit = 500, const std::string& status = {});
    std::vector<Event> alert_events(const std::string& alert_id);
    void set_alert_status(const std::string& id, const std::string& status);

    void upsert_indicator(const Indicator& i);
    void delete_indicator(const std::string& value);
    std::vector<Indicator> indicators();
    void touch_indicator(const std::string& value, TimeMs seen);

    void seed_rules(const std::vector<RuleConfig>& rules);  ///< keeps existing settings
    void save_rule(const RuleConfig& r);
    std::vector<RuleConfig> rules();

    std::string setting(const std::string& key, const std::string& fallback = {});
    void set_setting(const std::string& key, const std::string& value);

    void add_notification(Severity s, const std::string& title, const std::string& alert_id);
    std::vector<Notification> notifications(int limit = 200);
    void mark_notifications_read();

    void audit(const std::string& actor, const std::string& action, const std::string& target, const std::string& detail = {});
    std::vector<AuditEntry> audit_entries(int limit = 500);
    /// Recomputes the hash chain; false means rows were edited or removed from the middle.
    bool verify_audit_chain();

    std::int64_t add_model(const ModelRecord& m);  ///< becomes the only active model
    std::optional<ModelRecord> active_model();
    std::vector<ModelRecord> models();
    void set_model_active(std::int64_t id, bool active);

    void add_diagnostic(const std::string& collector, const std::string& error, const std::string& sample);
    std::vector<Diagnostic> diagnostics(int limit = 200);

    Stats stats(TimeMs now = now_ms());
    /// Deletes old events that no alert or incident refers to. Returns the number removed.
    int apply_retention(int days, TimeMs now = now_ms());

private:
    Database& db_;
};

}  // namespace sentinel
