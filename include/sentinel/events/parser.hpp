#pragma once
#include <optional>
#include <string>

#include "sentinel/events/event.hpp"

namespace sentinel {

struct ParseResult {
    std::optional<Event> event;  ///< normalised and validated
    std::string error;           ///< set when the line was rejected
    bool blank = false;          ///< empty line or comment: nothing to report
};

/// Accepts canonical JSON lines, journald JSON, Windows event JSON, and ISO-8601 or
/// RFC 3164 syslog. `origin` identifies where the line came from (used for deduplication).
ParseResult parse_line(const std::string& line, const std::string& source, const std::string& origin,
                       TimeMs now = now_ms());

}  // namespace sentinel
