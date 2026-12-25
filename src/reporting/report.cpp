#include "sentinel/reporting/report.hpp"

#include <algorithm>

namespace sentinel {

std::string csv_field(const std::string& v) {
    std::string out = "\"";
    if (!v.empty() && std::string("=+-@\t\r").find(v.front()) != std::string::npos) out += '\'';
    for (char c : v) {
        if (c == '"') out += '"';
        out += c;
    }
    return out + "\"";
}

namespace {
std::string row(std::initializer_list<std::string> fields) {
    std::string out;
    for (const auto& f : fields) out += (out.empty() ? "" : ",") + csv_field(f);
    return out + "\r\n";
}
}  // namespace

std::string events_csv(const std::vector<Event>& events) {
    std::string out = row({"id", "time", "host", "category", "action", "severity", "user", "src_ip", "dst_ip", "dst_port", "message", "synthetic"});
    for (const auto& e : events)
        out += row({e.id, format_time(e.timestamp), e.host, e.category, e.action, to_string(e.severity), e.user, e.src_ip,
                    e.dst_ip, e.dst_port ? std::to_string(e.dst_port) : "", e.message, e.synthetic ? "yes" : "no"});
    return out;
}

std::string alerts_csv(const std::vector<Alert>& alerts) {
    std::string out = row({"id", "created", "rule", "severity", "score", "status", "source", "events", "mitre", "synthetic"});
    for (const auto& a : alerts)
        out += row({a.id, format_time(a.created), a.rule_name, to_string(a.severity), std::to_string(a.score), a.status,
                    a.source, std::to_string(a.event_count), a.mitre, a.synthetic ? "yes" : "no"});
    return out;
}

std::string incidents_csv(const std::vector<Incident>& incidents) {
    std::string out = row({"id", "created", "title", "severity", "status", "assignee", "resolution"});
    for (const auto& i : incidents)
        out += row({i.id, format_time(i.created), i.title, to_string(i.severity), i.status, i.assignee, i.resolution});
    return out;
}

std::string html_escape(const std::string& v) {
    std::string out;
    for (char c : v) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out += c;
        }
    }
    return out;
}

std::string html_report(Store& store, IncidentService& incidents) {
    const Stats st = store.stats();
    const auto alerts = store.alerts(200);
    const bool synthetic = std::any_of(alerts.begin(), alerts.end(), [](const Alert& a) { return a.synthetic; });
    std::string h = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>SentinelAI security report</title>"
                    "<style>body{font-family:sans-serif}table{border-collapse:collapse;width:100%}"
                    "td,th{border:1px solid #999;padding:4px;text-align:left}</style></head><body>";
    h += "<h1>SentinelAI security report</h1><p>Generated " + format_time(now_ms()) + "</p>";
    if (synthetic) h += "<p><b>This report includes synthetic test data.</b></p>";
    const auto table = [&h](const std::string& title, const std::vector<std::string>& head,
                            const std::vector<std::vector<std::string>>& rows) {
        h += "<h2>" + title + "</h2>";
        if (rows.empty()) {
            h += "<p>None.</p>";
            return;
        }
        h += "<table border=\"1\" cellpadding=\"4\"><tr>";
        for (const auto& c : head) h += "<th>" + html_escape(c) + "</th>";
        h += "</tr>";
        for (const auto& r : rows) {
            h += "<tr>";
            for (const auto& c : r) h += "<td>" + html_escape(c) + "</td>";
            h += "</tr>";
        }
        h += "</table>";
    };
    const auto n = [](std::int64_t v) { return std::to_string(v); };
    table("Overview", {"Measure", "Value"},
          {{"Security events", n(st.events)}, {"Open alerts", n(st.open_alerts)}, {"Open critical", n(st.critical_alerts)},
           {"Open high", n(st.high_alerts)}, {"Active incidents", n(st.active_incidents)},
           {"Resolved or closed incidents", n(st.resolved_incidents)}, {"Unparsed records", n(st.parse_failures)}});
    std::vector<std::vector<std::string>> rows;
    for (const auto& [k, v] : st.by_category) rows.push_back({k, n(v)});
    table("Events by category", {"Category", "Events"}, rows);
    rows.clear();
    for (const auto& [k, v] : st.by_rule) rows.push_back({k, n(v)});
    table("Alerts by detection", {"Detection", "Alerts"}, rows);
    rows.clear();
    for (const auto& a : alerts)
        rows.push_back({format_time(a.created), to_string(a.severity), n(a.score), a.rule_name, a.source, a.status, a.explanation});
    table("Recent alerts", {"Time", "Severity", "Score", "Detection", "Source", "Status", "Explanation"}, rows);
    const auto list = incidents.list(100);
    rows.clear();
    for (const auto& i : list) rows.push_back({i.id, i.title, to_string(i.severity), i.status, i.assignee, i.resolution});
    table("Incidents", {"Id", "Title", "Severity", "Status", "Assignee", "Resolution"}, rows);
    for (const auto& i : list) {
        rows.clear();
        for (const auto& t : incidents.timeline(i.id)) rows.push_back({format_time(t.ts), t.kind, t.text});
        table("Timeline: " + html_escape(i.title), {"Time", "Kind", "Detail"}, rows);
    }
    h += "<p><i>Severity and score are heuristics. An alert is a lead for investigation, not proof of a breach.</i></p></body></html>";
    return h;
}

}  // namespace sentinel
