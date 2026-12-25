#pragma once
#include <string>
#include <vector>

#include "sentinel/investigation/incidents.hpp"

namespace sentinel {

/// Quotes a CSV field and neutralises spreadsheet formula injection.
std::string csv_field(const std::string& v);
std::string events_csv(const std::vector<Event>& events);
std::string alerts_csv(const std::vector<Alert>& alerts);
std::string incidents_csv(const std::vector<Incident>& incidents);
std::string html_escape(const std::string& v);
/// Self-contained HTML security report; the GUI also renders it to PDF.
std::string html_report(Store& store, IncidentService& incidents);

}  // namespace sentinel
