#include "sentinel/events/parser.hpp"

#include <algorithm>
#include <cstdio>
#include <regex>

namespace sentinel {
namespace {

constexpr std::size_t kMaxLine = 16 * 1024;

// The patterns below are anchored on fixed text and run on bounded input. User names are
// attacker-controlled, so the source address is always taken from the END of sshd messages.
void classify_message(Event& e) {
    static const std::regex ssh_fail(R"(^Failed (?:password|publickey) for (?:invalid user )?(.*) from (\S+) port \d+(?: \S+)?$)");
    static const std::regex ssh_ok(R"(^Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from (\S+) port \d+.*$)");
    static const std::regex ssh_invalid(R"(^Invalid user (.*) from (\S+) port \d+$)");
    static const std::regex sudo_cmd(R"(^\s*(\S+) : .*\bUSER=\S+ ; .*?COMMAND=(.*)$)");
    static const std::regex pkexec_cmd(R"(^(\S+): Executing command \[USER=[^\]]*\].*?\[COMMAND=(.*)\]$)");
    static const std::regex pam_fail(R"(authentication failure;.*?(?:rhost=(\S*))?(?:\s+user=(\S+))?\s*$)");
    static const std::regex ufw(R"(\[UFW (BLOCK|ALLOW)\].*?SRC=(\S+) DST=(\S+).*?(?:DPT=(\d+))?(?:\s|$))");
    static const std::regex ufw_port(R"(\bDPT=(\d{1,5}))");
    static const std::regex dns(R"(^query\[[A-Z]+\] (\S+) from (\S+))");

    const std::string& m = e.message;
    std::smatch x;
    const bool sshd = e.process.rfind("sshd", 0) == 0;
    if (sshd && std::regex_match(m, x, ssh_fail)) {
        e.action = "login_failure";
        e.user = x[1];
        e.src_ip = x[2];
    } else if (sshd && std::regex_match(m, x, ssh_ok)) {
        e.action = "login_success";
        e.user = x[1];
        e.src_ip = x[2];
    } else if (sshd && std::regex_match(m, x, ssh_invalid)) {
        // sshd logs this before "Failed password"; counting both would double every attempt.
        e.action = "invalid_user";
        e.category = "authentication";
        e.user = x[1];
        e.src_ip = x[2];
    } else if (e.process == "sudo" && std::regex_match(m, x, sudo_cmd)) {
        e.action = "process_start";
        e.user = x[1];
        e.command = x[2];
    } else if (e.process == "pkexec" && std::regex_match(m, x, pkexec_cmd)) {
        e.action = "process_start";
        e.user = x[1];
        e.command = x[2];
    } else if (!sshd && std::regex_search(m, x, pam_fail)) {
        e.action = "login_failure";
        if (x[1].matched && is_ip_address(x[1].str())) e.src_ip = x[1];
        e.user = x[2];
    } else if (std::regex_search(m, x, ufw)) {
        e.action = x[1] == "BLOCK" ? "connection_blocked" : "connection";
        e.category = "network";
        e.src_ip = x[2];
        e.dst_ip = x[3];
        std::smatch p;
        if (std::regex_search(m, p, ufw_port)) e.dst_port = std::stoi(p[1]);
    } else if (std::regex_search(m, x, dns)) {
        e.action = "dns_query";
        e.domain = x[1];
        if (is_ip_address(x[2].str())) e.src_ip = x[2];
    } else {
        const std::string low = to_lower(m);
        if (low.find("access denied") != std::string::npos || low.find("permission denied") != std::string::npos)
            e.action = "access_denied";
    }
}

/// Splits "host process[pid]: message".
bool parse_syslog_tail(const std::string& rest, Event& e) {
    const auto sp = rest.find(' ');
    if (sp == std::string::npos) return false;
    e.host = rest.substr(0, sp);
    const auto colon = rest.find(": ", sp + 1);
    if (colon == std::string::npos) return false;
    std::string tag = rest.substr(sp + 1, colon - sp - 1);
    if (const auto br = tag.find('['); br != std::string::npos) tag.erase(br);
    if (tag.empty() || tag.size() > 64) return false;
    e.process = tag;
    e.message = rest.substr(colon + 2);
    classify_message(e);
    return true;
}

bool parse_syslog(const std::string& line, Event& e, TimeMs now) {
    if (const auto sp = line.find(' '); sp != std::string::npos && sp >= 19 && line[4] == '-') {
        const auto ts = parse_iso8601(line.substr(0, sp));
        if (!ts) return false;
        e.timestamp = *ts;
        return parse_syslog_tail(line.substr(sp + 1), e);
    }
    // RFC 3164: "Mmm dd hh:mm:ss ..." carries no year.
    static const std::string months = "JanFebMarAprMayJunJulAugSepOctNovDec";
    char mon[4] = {};
    int day = 0, h = 0, m = 0, s = 0, used = 0;
    if (std::sscanf(line.c_str(), "%3s %d %d:%d:%d %n", mon, &day, &h, &m, &s, &used) != 5 || used == 0)
        return false;
    const auto idx = months.find(mon);
    if (std::string(mon).size() != 3 || idx == std::string::npos || idx % 3 != 0 || day < 1 || day > 31 ||
        h < 0 || h > 23 || m < 0 || m > 59 || s < 0 || s > 60)
        return false;
    const int month = static_cast<int>(idx / 3) + 1;
    e.timestamp = from_local(local_year(now), month, day, h, m, s);
    if (e.timestamp > now + 86400000LL) e.timestamp = from_local(local_year(now) - 1, month, day, h, m, s);
    return parse_syslog_tail(line.substr(static_cast<std::size_t>(used)), e);
}

std::string jstr(const nlohmann::json& j, const char* k) {
    const auto it = j.find(k);
    if (it == j.end()) return "";
    if (it->is_string()) return it->get<std::string>();
    if (it->is_number_integer()) return std::to_string(it->get<long long>());
    return "";
}

Event from_journald(const nlohmann::json& j) {
    Event e;
    const std::string us = jstr(j, "__REALTIME_TIMESTAMP");
    if (us.empty() || us.size() > 18 || us.find_first_not_of("0123456789") != std::string::npos)
        throw std::invalid_argument("bad journal timestamp");
    e.timestamp = std::stoll(us) / 1000;
    e.host = jstr(j, "_HOSTNAME");
    e.process = jstr(j, "SYSLOG_IDENTIFIER");
    if (e.process.empty()) e.process = jstr(j, "_COMM");
    e.message = sanitize(jstr(j, "MESSAGE"), 2048);
    classify_message(e);
    return e;
}

/// Windows Security log fields, as produced by the collector's JSON rendering.
Event from_windows(const nlohmann::json& j) {
    Event e;
    const auto ts = parse_iso8601(jstr(j, "TimeCreated"));
    if (!ts) throw std::invalid_argument("bad TimeCreated");
    e.timestamp = *ts;
    e.host = jstr(j, "Computer");
    const std::string id = jstr(j, "EventID");
    e.user = jstr(j, "TargetUserName");
    e.src_ip = jstr(j, "IpAddress");
    if (e.src_ip == "-") e.src_ip.clear();
    if (id == "4625") e.action = "login_failure";
    else if (id == "4624") e.action = "login_success";
    else if (id == "4656" || id == "5145") e.action = "access_denied";
    else if (id == "4688") {
        e.action = "process_start";
        e.process = jstr(j, "NewProcessName");
        e.command = jstr(j, "CommandLine");
        if (e.user.empty()) e.user = jstr(j, "SubjectUserName");
    }
    e.message = "Windows event " + id;
    return e;
}

}  // namespace

ParseResult parse_line(const std::string& line, const std::string& source, const std::string& origin, TimeMs now) {
    ParseResult r;
    const std::string text = trim(line);
    if (text.empty() || text.front() == '#') {
        r.blank = true;
        return r;
    }
    if (text.size() > kMaxLine) {
        r.error = "line longer than 16 KiB";
        return r;
    }
    try {
        Event e;
        if (text.front() == '{') {
            const auto j = nlohmann::json::parse(text);
            if (j.contains("__REALTIME_TIMESTAMP")) e = from_journald(j);
            else if (j.contains("EventID")) e = from_windows(j);
            else e = event_from_json(j);
            e.id.clear();  // identifiers are always assigned by SentinelAI
        } else if (!parse_syslog(text, e, now)) {
            r.error = "unrecognised log format";
            return r;
        }
        if (e.source.empty()) e.source = source;
        e.raw = text;
        e.fingerprint = sha256_hex(origin + '\n' + text);
        normalize(e);
        if (auto problem = validate(e)) r.error = *problem;
        else r.event = std::move(e);
    } catch (const std::exception& ex) {
        r.error = sanitize(ex.what(), 200);
    }
    return r;
}

}  // namespace sentinel
