#include "sentinel/investigation/incidents.hpp"

#include <algorithm>

namespace sentinel {
namespace {
Incident read(const Statement& s) {
    return {s.text(0), s.text(1), s.text(2), s.text(3), s.text(4), static_cast<Severity>(s.integer(5)), s.integer(6), s.integer(7)};
}
#define INCIDENT_COLUMNS "id,title,status,assignee,resolution,severity,created,updated"
}  // namespace

const std::vector<std::string>& incident_statuses() {
    static const std::vector<std::string> v{"New", "Investigating", "Contained", "Resolved", "Closed"};
    return v;
}

bool can_transition(const std::string& from, const std::string& to) {
    if (from == "New") return to == "Investigating" || to == "Resolved";
    if (from == "Investigating") return to == "Contained" || to == "Resolved";
    if (from == "Contained") return to == "Investigating" || to == "Resolved";
    if (from == "Resolved") return to == "Closed" || to == "Investigating";
    return false;  // Closed is final
}

Incident IncidentService::must_get(const std::string& id) {
    auto i = get(id);
    if (!i) throw std::invalid_argument("no such incident");
    return *i;
}

void IncidentService::touch(const std::string& id) {
    store_.db().prepare("UPDATE incidents SET updated=? WHERE id=?").bind(now_ms()).bind(id).run();
}

void IncidentService::link(const std::string& incident_id, const std::string& alert_id) {
    const auto alert = store_.alert(alert_id);
    if (!alert) throw std::invalid_argument("no such alert");
    auto& db = store_.db();
    db.prepare("INSERT OR IGNORE INTO incident_alerts VALUES(?,?)").bind(incident_id).bind(alert_id).run();
    db.prepare("INSERT OR IGNORE INTO incident_events SELECT ?, event_id FROM alert_events WHERE alert_id=?")
        .bind(incident_id).bind(alert_id).run();
    db.prepare("UPDATE incidents SET severity=MAX(severity,?) WHERE id=?")
        .bind(static_cast<int>(alert->severity)).bind(incident_id).run();
    store_.set_alert_status(alert_id, "escalated");
}

Incident IncidentService::create(Session& s, const std::string& title, const std::vector<std::string>& alert_ids) {
    auth_.require(s, Permission::Triage);
    const std::string clean = sanitize(trim(title), 200);
    if (clean.empty()) throw std::invalid_argument("an incident needs a title");
    Transaction tx(store_.db());
    const std::string id = "inc-" + random_hex(6);
    const TimeMs now = now_ms();
    store_.db().prepare("INSERT INTO incidents(id,title,severity,status,created,updated) VALUES(?,?,?,'New',?,?)")
        .bind(id).bind(clean).bind(static_cast<int>(alert_ids.empty() ? Severity::Medium : Severity::Informational))
        .bind(now).bind(now).run();
    for (const auto& a : alert_ids) link(id, a);
    store_.audit(s.username, "incident.create", id, clean);
    auto result = must_get(id);
    tx.commit();
    return result;
}

void IncidentService::add_alert(Session& s, const std::string& incident_id, const std::string& alert_id) {
    auth_.require(s, Permission::Triage);
    Transaction tx(store_.db());
    if (must_get(incident_id).status == "Closed") throw std::invalid_argument("closed incidents cannot be changed");
    link(incident_id, alert_id);
    touch(incident_id);
    store_.audit(s.username, "incident.add_alert", incident_id, alert_id);
    tx.commit();
}

void IncidentService::assign(Session& s, const std::string& id, const std::string& assignee) {
    auth_.require(s, Permission::Triage);
    Transaction tx(store_.db());
    if (must_get(id).status == "Closed") throw std::invalid_argument("closed incidents cannot be changed");
    if (!assignee.empty()) {
        auto q = store_.db().prepare("SELECT 1 FROM users WHERE username=? AND active=1");
        q.bind(assignee);
        if (!q.step()) throw std::invalid_argument("assignee is not an active user");
    }
    store_.db().prepare("UPDATE incidents SET assignee=? WHERE id=?").bind(assignee).bind(id).run();
    touch(id);
    store_.audit(s.username, "incident.assign", id, assignee);
    tx.commit();
}

void IncidentService::set_status(Session& s, const std::string& id, const std::string& status, const std::string& resolution) {
    auth_.require(s, Permission::Triage);
    Transaction tx(store_.db());
    const auto current = must_get(id);
    if (!can_transition(current.status, status))
        throw std::invalid_argument("cannot move from " + current.status + " to " + status);
    if (status == "Resolved" && trim(resolution).empty())
        throw std::invalid_argument("describe the resolution before resolving");
    store_.db().prepare("UPDATE incidents SET status=?, resolution=CASE WHEN ?<>'' THEN ? ELSE resolution END WHERE id=?")
        .bind(status).bind(sanitize(resolution, 2000)).bind(sanitize(resolution, 2000)).bind(id).run();
    touch(id);
    store_.audit(s.username, "incident.status", id, current.status + " -> " + status);
    tx.commit();
}

void IncidentService::set_severity(Session& s, const std::string& id, Severity severity) {
    auth_.require(s, Permission::Triage);
    Transaction tx(store_.db());
    const auto current = must_get(id);
    if (current.status == "Closed") throw std::invalid_argument("closed incidents cannot be changed");
    store_.db().prepare("UPDATE incidents SET severity=? WHERE id=?").bind(static_cast<int>(severity)).bind(id).run();
    touch(id);
    store_.audit(s.username, "incident.severity", id, to_string(current.severity) + " -> " + to_string(severity));
    tx.commit();
}

void IncidentService::add_note(Session& s, const std::string& id, const std::string& body) {
    auth_.require(s, Permission::Triage);
    Transaction tx(store_.db());
    if (must_get(id).status == "Closed") throw std::invalid_argument("closed incidents cannot be changed");
    const std::string text = trim(body);
    if (text.empty() || text.size() > 4000) throw std::invalid_argument("note must be 1-4000 characters");
    store_.db().prepare("INSERT INTO incident_notes(incident_id,author,created,body) VALUES(?,?,?,?)")
        .bind(id).bind(s.username).bind(now_ms()).bind(text).run();
    touch(id);
    store_.audit(s.username, "incident.note", id);
    tx.commit();
}

std::optional<Incident> IncidentService::get(const std::string& id) {
    std::lock_guard lock(store_.db().mutex());
    auto s = store_.db().prepare("SELECT " INCIDENT_COLUMNS " FROM incidents WHERE id=?");
    s.bind(id);
    if (!s.step()) return std::nullopt;
    return read(s);
}

std::vector<Incident> IncidentService::list(int limit) {
    std::lock_guard lock(store_.db().mutex());
    auto s = store_.db().prepare("SELECT " INCIDENT_COLUMNS " FROM incidents ORDER BY updated DESC LIMIT ?");
    s.bind(limit);
    std::vector<Incident> out;
    while (s.step()) out.push_back(read(s));
    return out;
}

std::vector<Alert> IncidentService::alerts(const std::string& id) {
    std::lock_guard lock(store_.db().mutex());
    auto s = store_.db().prepare("SELECT alert_id FROM incident_alerts WHERE incident_id=?");
    s.bind(id);
    std::vector<Alert> out;
    while (s.step())
        if (auto a = store_.alert(s.text(0))) out.push_back(std::move(*a));
    return out;
}

std::vector<Event> IncidentService::evidence(const std::string& id) {
    std::lock_guard lock(store_.db().mutex());
    auto s = store_.db().prepare("SELECT event_id FROM incident_events WHERE incident_id=?");
    s.bind(id);
    std::vector<Event> out;
    while (s.step())
        if (auto e = store_.event(s.text(0))) out.push_back(std::move(*e));
    std::sort(out.begin(), out.end(), [](const Event& a, const Event& b) { return a.timestamp < b.timestamp; });
    return out;
}

std::vector<Note> IncidentService::notes(const std::string& id) {
    std::lock_guard lock(store_.db().mutex());
    auto s = store_.db().prepare("SELECT author,body,created FROM incident_notes WHERE incident_id=? ORDER BY id");
    s.bind(id);
    std::vector<Note> out;
    while (s.step()) out.push_back({s.text(0), s.text(1), s.integer(2)});
    return out;
}

std::vector<TimelineEntry> IncidentService::timeline(const std::string& id) {
    std::vector<TimelineEntry> out;
    for (const auto& e : evidence(id))
        out.push_back({e.timestamp, "event", e.action + " " + e.user + " " + e.src_ip + " on " + e.host});
    for (const auto& a : alerts(id))
        out.push_back({a.created, "alert", "[" + to_string(a.severity) + "] " + a.rule_name + " (" + a.id + ")"});
    for (const auto& n : notes(id)) out.push_back({n.created, "note", n.author + ": " + n.body});
    {
        std::lock_guard lock(store_.db().mutex());
        auto s = store_.db().prepare("SELECT ts,actor,action,detail FROM audit_logs WHERE target=? AND action<>'incident.note' ORDER BY id");
        s.bind(id);
        while (s.step()) out.push_back({s.integer(0), "change", s.text(1) + " " + s.text(2) + " " + s.text(3)});
    }
    std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.ts < b.ts; });
    return out;
}

}  // namespace sentinel
