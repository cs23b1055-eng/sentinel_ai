#include <array>
#include <cstdio>

#include "sentinel/collectors/collector.hpp"

namespace sentinel {

JournalCollector::JournalCollector(const std::string& cursor) {
    status_.name = "systemd-journal";
    // The cursor goes into a command line, so accept only the characters journald emits.
    if (!cursor.empty() && cursor.find_first_not_of("0123456789abcdefABCDEF=;sibmtx") == std::string::npos)
        cursor_ = cursor;
}

std::vector<RawRecord> JournalCollector::poll(std::size_t max) {
    std::vector<RawRecord> out;
    status_.last_poll = now_ms();
#ifdef _WIN32
    (void)max;
    status_.state = "error";
    status_.detail = "the systemd journal is not available on Windows";
#else
    std::string cmd = "journalctl --no-pager --quiet -o json ";
    if (cursor_.empty()) cmd += "-n " + std::to_string(max);
    else cmd += "--after-cursor='" + cursor_ + "' -n +" + std::to_string(max);
    cmd += " 2>/dev/null";
    std::FILE* pipe = ::popen(cmd.c_str(), "r");
    if (!pipe) {
        status_.state = "error";
        status_.detail = "cannot run journalctl";
        return out;
    }
    std::string line;
    std::array<char, 4096> buf{};
    while (std::fgets(buf.data(), buf.size(), pipe)) {
        line += buf.data();
        if (line.empty() || line.back() != '\n') {
            if (line.size() > 256 * 1024) line.clear();  // absurdly large entry
            continue;
        }
        const auto j = nlohmann::json::parse(line, nullptr, false);
        line.clear();
        if (!j.is_object() || !j.contains("__CURSOR") || !j["__CURSOR"].is_string()) continue;
        cursor_ = j["__CURSOR"].get<std::string>();
        nlohmann::json slim;
        for (const char* k : {"__REALTIME_TIMESTAMP", "_HOSTNAME", "SYSLOG_IDENTIFIER", "_COMM", "MESSAGE"})
            if (j.contains(k) && j[k].is_string()) slim[k] = sanitize(j[k].get<std::string>(), 2048);
        out.push_back({slim.dump(), "journal:" + cursor_});
    }
    const int rc = ::pclose(pipe);
    status_.state = rc == 0 ? "ok" : "error";
    status_.detail = rc == 0 ? "" : "journalctl failed (is this user allowed to read the journal?)";
    status_.records += out.size();
#endif
    return out;
}

}  // namespace sentinel
