#pragma once
#include <optional>
#include <string>
#include <vector>

#include "sentinel/security/auth.hpp"

namespace sentinel {

struct Incident {
    std::string id, title, status, assignee, resolution;
    Severity severity = Severity::Medium;
    TimeMs created = 0, updated = 0;
};

struct TimelineEntry {
    TimeMs ts = 0;
    std::string kind, text;  ///< kind: event, alert, note, change
};

struct Note {
    std::string author, body;
    TimeMs created = 0;
};

const std::vector<std::string>& incident_statuses();
bool can_transition(const std::string& from, const std::string& to);

/// Incident lifecycle. Every change needs the Triage permission and is audited.
class IncidentService {
public:
    IncidentService(Store& store, AuthService& auth) : store_(store), auth_(auth) {}
    /// Severity starts at the highest of the alerts; their events become evidence.
    Incident create(Session& s, const std::string& title, const std::vector<std::string>& alert_ids);
    void add_alert(Session& s, const std::string& incident_id, const std::string& alert_id);
    void assign(Session& s, const std::string& id, const std::string& assignee);
    void set_status(Session& s, const std::string& id, const std::string& status, const std::string& resolution = {});
    void set_severity(Session& s, const std::string& id, Severity severity);
    void add_note(Session& s, const std::string& id, const std::string& body);

    std::optional<Incident> get(const std::string& id);
    std::vector<Incident> list(int limit = 500);
    std::vector<Alert> alerts(const std::string& id);
    std::vector<Event> evidence(const std::string& id);
    std::vector<Note> notes(const std::string& id);
    std::vector<TimelineEntry> timeline(const std::string& id);

private:
    Incident must_get(const std::string& id);
    void link(const std::string& incident_id, const std::string& alert_id);
    void touch(const std::string& id);
    Store& store_;
    AuthService& auth_;
};

}  // namespace sentinel
