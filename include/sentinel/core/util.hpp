#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sentinel {

/// Milliseconds since the Unix epoch (UTC).
using TimeMs = std::int64_t;

enum class Severity { Informational = 0, Low, Medium, High, Critical };

std::string to_string(Severity s);
Severity severity_from_string(std::string_view s);
/// Score bands: <20 Informational, <40 Low, <60 Medium, <80 High, otherwise Critical.
Severity severity_from_score(int score);

TimeMs now_ms();
std::string format_time(TimeMs t);  ///< Local time, "YYYY-MM-DD HH:MM:SS".
std::optional<TimeMs> parse_iso8601(std::string_view s);
/// Builds a timestamp from local calendar fields.
TimeMs from_local(int year, int month, int day, int hour, int minute, int second);
int local_hour(TimeMs t);
int local_year(TimeMs t);

std::string random_hex(std::size_t bytes);
std::string sha256_hex(std::string_view data);

std::string to_lower(std::string_view s);
std::string trim(std::string_view s);
std::vector<std::string> split(std::string_view s, char sep);
/// Removes control characters and invalid UTF-8, and caps the length. For untrusted text.
std::string sanitize(std::string_view s, std::size_t max_len);

}  // namespace sentinel
