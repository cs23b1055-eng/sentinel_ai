#include "sentinel/detection/engine.hpp"

#include <algorithm>
#include <array>
#include <regex>
#include <set>

namespace sentinel {
namespace {

constexpr std::size_t kMaxHitsPerKey = 2000;
constexpr std::size_t kMaxEvidenceEvents = 50;

struct Signature {
    const char* what;
    std::regex pattern;
};

const std::vector<Signature>& suspicious_commands() {
    static const auto make = [](const char* p) { return std::regex(p, std::regex::icase); };
    static const std::vector<Signature> list{
        {"download piped to a shell", make(R"((curl|wget)\b[^|;]*\|\s*(ba|z|da)?sh\b)")},
        {"reverse shell redirection", make(R"(/dev/tcp/)")},
        {"netcat with program execution", make(R"(\b(nc|ncat|netcat)\b.*\s-(e|c)\s)")},
        {"decoded payload piped to a shell", make(R"(base64\s+(-d|--decode)[^|]*\|\s*(ba|z|da)?sh\b)")},
        {"encoded PowerShell command", make(R"(powershell(\.exe)?\b.*\s-(e|enc|encodedcommand)\s)")},
        {"read of password hash file", make(R"(\b(cat|cp|less|more|head|tail|scp)\b.*/etc/shadow\b)")},
        {"shell history removal", make(R"(\bhistory\s+-c\b|rm\s+.*\.bash_history)")},
    };
    return list;
}

std::vector<std::string> auth_steps() {
    return {"Confirm with the account owner whether the attempts were expected.",
            "Review every event from the source address across all hosts.",
            "Check whether any login from this source succeeded, and what that session did.",
            "Consider a password reset and MFA; block the source only after review."};
}

}  // namespace

std::vector<RuleConfig> default_rules() {
    return {
        {"R001", "Multiple failed logins for one account", "Failed logins for a single user name.", true, 5, 300, 35, "T1110.001"},
        {"R002", "Brute-force login from one source", "Many failed logins from a single address.", true, 10, 120, 55, "T1110"},
        {"R003", "High login frequency", "Unusually many successful logins by one account.", true, 20, 600, 30, "T1078"},
        {"R004", "Successful login after repeated failures", "A source that kept failing then succeeded.", true, 5, 600, 65, "T1078"},
        {"R005", "Login outside working hours", "Successful login outside the configured hours.", true, 1, 3600, 25, "T1078"},
        {"R006", "Activity from a listed IP address", "Source or destination matches an IP indicator.", true, 1, 3600, 45, ""},
        {"R007", "Repeated access-denied events", "One actor is repeatedly refused access.", true, 8, 300, 35, "T1083"},
        {"R008", "Unusual connection frequency", "Many connections from one source.", true, 50, 60, 35, "T1046"},
        {"R009", "Suspicious process command line", "Command line matches a known risky pattern.", true, 1, 300, 55, "T1059"},
        {"R010", "Known malicious domain or file hash", "Matches a domain or hash indicator.", true, 1, 3600, 55, "T1071"},
    };
}

DetectionEngine::DetectionEngine(std::vector<RuleConfig> rules, IocMatcher iocs, EngineOptions options)
    : rules_(std::move(rules)), iocs_(std::move(iocs)), options_(options) {}

const RuleConfig* DetectionEngine::rule(const std::string& id) const {
    for (const auto& r : rules_)
        if (r.id == id) return r.enabled ? &r : nullptr;
    return nullptr;
}

DetectionEngine::Window DetectionEngine::record(const RuleConfig& r, const std::string& key, const Event& e,
                                                const std::string& distinct) {
    auto& q = state_[r.id + '|' + key];
    q.push_back({e.timestamp, e.id, e.host, distinct});
    const TimeMs span = static_cast<TimeMs>(r.window_seconds) * 1000;
    while (!q.empty() && (q.front().time < e.timestamp - span || q.size() > kMaxHitsPerKey)) q.pop_front();
    Window w;
    std::set<std::string> hosts;
    for (const auto& h : q) {
        if (h.time > e.timestamp || h.time < e.timestamp - span) continue;  // out-of-order arrivals
        ++w.count;
        if (!h.host.empty()) hosts.insert(h.host);
        w.event_ids.push_back(h.event_id);
    }
    if (w.event_ids.size() > kMaxEvidenceEvents)
        w.event_ids.erase(w.event_ids.begin(), w.event_ids.end() - kMaxEvidenceEvents);
    w.hosts = static_cast<int>(hosts.size());
    return w;
}

void DetectionEngine::prune(TimeMs now) {
    int longest = 0;
    for (const auto& r : rules_) longest = std::max(longest, r.window_seconds);
    const TimeMs cutoff = now - static_cast<TimeMs>(longest) * 1000;
    std::erase_if(state_, [cutoff](const auto& kv) { return kv.second.empty() || kv.second.back().time < cutoff; });
}

std::vector<Detection> DetectionEngine::process(const Event& e) {
    std::vector<Detection> out;
    if (++since_prune_ >= 10000) {
        since_prune_ = 0;
        prune(e.timestamp);
    }

    const auto emit = [&](const RuleConfig& r, const std::string& key, const std::string& source, const Window& w,
                          std::string explanation, std::vector<std::string> evidence,
                          std::vector<std::string> steps) -> Detection& {
        Detection d;
        d.rule_id = r.id;
        d.rule_name = r.name;
        d.group_key = key;
        d.source = source;
        d.timestamp = e.timestamp;
        d.window_seconds = r.window_seconds;
        d.score = {r.base_score, w.count, r.threshold, std::max(1, w.hosts)};
        d.event_ids = w.event_ids;
        d.explanation = std::move(explanation);
        d.evidence = std::move(evidence);
        d.steps = std::move(steps);
        d.mitre = r.mitre;
        d.synthetic = e.synthetic;
        out.push_back(std::move(d));
        return out.back();
    };
    const auto within = [](const RuleConfig& r) { return " within " + std::to_string(r.window_seconds) + " s"; };
    const std::string origin = !e.src_ip.empty() ? e.src_ip : e.host;

    if (e.action == "login_failure") {
        if (const auto* r = rule("R001"); r && !e.user.empty()) {
            const auto w = record(*r, e.user, e);
            if (w.count >= r->threshold)
                emit(*r, e.user, e.src_ip.empty() ? e.user : e.src_ip, w,
                     "Account '" + e.user + "' had repeated failed logins. This can be a mistyped password or a guessing attempt.",
                     {std::to_string(w.count) + " failed logins for '" + e.user + "'" + within(*r)}, auth_steps());
        }
        if (const auto* r = rule("R002"); r && !e.src_ip.empty()) {
            const auto w = record(*r, e.src_ip, e);
            if (w.count >= r->threshold)
                emit(*r, e.src_ip, e.src_ip, w,
                     "The failure rate from " + e.src_ip + " is consistent with automated password guessing.",
                     {std::to_string(w.count) + " failed logins from " + e.src_ip + within(*r)}, auth_steps());
        }
        if (const auto* r = rule("R004"); r && !e.src_ip.empty()) record(*r, e.src_ip, e);
    }

    if (e.action == "login_success") {
        if (const auto* r = rule("R003"); r && !e.user.empty()) {
            const auto w = record(*r, e.user, e);
            if (w.count >= r->threshold)
                emit(*r, e.user, e.user, w, "Account '" + e.user + "' logged in unusually often. Scripts and service accounts can cause this.",
                     {std::to_string(w.count) + " successful logins" + within(*r)}, auth_steps());
        }
        if (const auto* r = rule("R004"); r && !e.src_ip.empty()) {
            const auto it = state_.find(r->id + '|' + e.src_ip);
            if (it != state_.end()) {
                Window w;
                const TimeMs from = e.timestamp - static_cast<TimeMs>(r->window_seconds) * 1000;
                for (const auto& h : it->second)
                    if (h.time >= from && h.time <= e.timestamp) {
                        ++w.count;
                        w.event_ids.push_back(h.event_id);
                    }
                if (w.count >= r->threshold) {
                    const int failures = w.count;
                    if (w.event_ids.size() >= kMaxEvidenceEvents)
                        w.event_ids.erase(w.event_ids.begin(), w.event_ids.end() - (kMaxEvidenceEvents - 1));
                    w.event_ids.push_back(e.id);
                    w.hosts = 1;
                    emit(*r, e.src_ip, e.src_ip, w,
                         "A login as '" + e.user + "' succeeded after repeated failures from the same source. "
                         "This is worth urgent review but does not by itself prove compromise.",
                         {std::to_string(failures) + " failures then a success from " + e.src_ip + within(*r)},
                         auth_steps());
                    state_.erase(it);
                }
            }
        }
        if (const auto* r = rule("R005"); r) {
            const int hour = local_hour(e.timestamp);
            const bool inside = options_.work_start_hour <= options_.work_end_hour
                                    ? hour >= options_.work_start_hour && hour < options_.work_end_hour
                                    : hour >= options_.work_start_hour || hour < options_.work_end_hour;
            if (!inside) {
                const std::string key = e.user + "@" + e.host;
                emit(*r, key, origin, record(*r, key, e),
                     "'" + e.user + "' logged in at an hour outside the configured working window.",
                     {"Login at " + format_time(e.timestamp) + " (working hours " +
                      std::to_string(options_.work_start_hour) + ":00-" + std::to_string(options_.work_end_hour) + ":00)"},
                     {"Confirm the login with the account owner.", "Check for on-call or scheduled activity."});
            }
        }
    }

    if (const auto* r = rule("R006")) {
        for (const std::string* ip : {&e.src_ip, &e.dst_ip}) {
            const Indicator* i = iocs_.match_ip(*ip, e.timestamp);
            if (!i) continue;
            auto& d = emit(*r, *ip, *ip, record(*r, *ip, e),
                           *ip + " is listed as " + i->reputation + " by '" + i->source + "'.",
                           {"Indicator " + i->value + ", confidence " + std::to_string(i->confidence)},
                           {"Verify the indicator is current and from a trusted source.",
                            "Review all traffic to and from the address."});
            d.score.ioc_confidence = i->confidence;
        }
    }

    if (e.action == "access_denied") {
        if (const auto* r = rule("R007")) {
            const std::string key = !e.user.empty() ? e.user : origin;
            const auto w = record(*r, key, e);
            if (!key.empty() && w.count >= r->threshold)
                emit(*r, key, key, w, "'" + key + "' was repeatedly refused access. Misconfiguration is a common cause.",
                     {std::to_string(w.count) + " access-denied events" + within(*r)},
                     {"Identify the resources requested.", "Check recent permission changes."});
        }
    }

    if (e.action == "connection" || e.action == "connection_blocked") {
        if (const auto* r = rule("R008"); r && !e.src_ip.empty()) {
            const auto w = record(*r, e.src_ip, e, e.dst_ip + ":" + std::to_string(e.dst_port));
            if (w.count >= r->threshold) {
                std::set<std::string> targets;
                for (const auto& h : state_[r->id + '|' + e.src_ip]) targets.insert(h.distinct);
                emit(*r, e.src_ip, e.src_ip, w, e.src_ip + " opened connections at a high rate.",
                     {std::to_string(w.count) + " connections to " + std::to_string(targets.size()) +
                      " destination/port pairs" + within(*r)},
                     {"Check whether the source is a known scanner or monitoring system.",
                      "Review which ports and hosts were contacted."});
            }
        }
    }

    if (e.action == "process_start" && !e.command.empty()) {
        if (const auto* r = rule("R009")) {
            const std::string command = e.command.substr(0, 1024);  // bounds regex work
            for (const auto& sig : suspicious_commands()) {
                if (!std::regex_search(command, sig.pattern)) continue;
                const std::string key = e.host + "|" + e.user + "|" + sig.what;
                emit(*r, key, origin, record(*r, key, e),
                     std::string("A command matched the pattern '") + sig.what +
                         "'. Administrators sometimes run similar commands legitimately.",
                     {"Command: " + sanitize(command, 300)},
                     {"Confirm who ran the command and why.", "Inspect the parent process and files it created."});
                break;
            }
        }
    }

    if (const auto* r = rule("R010")) {
        const Indicator* i = iocs_.match_domain(e.domain, e.timestamp);
        if (!i) i = iocs_.match_hash(e.file_hash, e.timestamp);
        if (i) {
            const std::string key = i->value + "|" + origin;
            auto& d = emit(*r, key, origin, record(*r, key, e),
                           "An observed " + i->type + " is listed as " + i->reputation + " by '" + i->source + "'.",
                           {"Indicator " + i->value + ", confidence " + std::to_string(i->confidence)},
                           {"Identify the process responsible.", "Check other hosts for the same indicator."});
            d.score.ioc_confidence = i->confidence;
        }
    }
    return out;
}

}  // namespace sentinel
