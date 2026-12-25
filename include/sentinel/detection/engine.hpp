#pragma once
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>

#include "sentinel/events/event.hpp"
#include "sentinel/intelligence/ioc.hpp"

namespace sentinel {

struct RuleConfig {
    std::string id;
    std::string name;
    std::string description;
    bool enabled = true;
    int threshold = 1;
    int window_seconds = 300;
    int base_score = 30;
    std::string mitre;
};

struct ScoreInput {
    int base = 0;
    int count = 1;
    int threshold = 1;
    int affected_assets = 1;
    int ioc_confidence = -1;  ///< -1 when no indicator is involved
    int correlated_rules = 0;  ///< other rules that fired on the same source
    int prior_alerts = 0;      ///< earlier alerts for the same source
};
/// Transparent additive heuristic, clamped to 0-100. See docs/DETECTION_RULES.md.
int compute_score(const ScoreInput& in);

/// A rule firing. Persistence merges repeated firings into a single alert.
struct Detection {
    std::string rule_id;
    std::string rule_name;
    std::string group_key;  ///< what the rule is counting, e.g. a source address
    std::string source;     ///< source address, user or host for display
    TimeMs timestamp = 0;
    int window_seconds = 300;
    ScoreInput score;
    std::vector<std::string> event_ids;
    std::string explanation;
    std::vector<std::string> evidence;
    std::vector<std::string> steps;
    std::string mitre;
    bool synthetic = false;
};

struct EngineOptions {
    int work_start_hour = 7;  ///< local time, inclusive
    int work_end_hour = 20;   ///< local time, exclusive
};

std::vector<RuleConfig> default_rules();

class DetectionEngine {
public:
    DetectionEngine(std::vector<RuleConfig> rules, IocMatcher iocs, EngineOptions options = {});
    /// Events should arrive in roughly chronological order; windows use event time.
    std::vector<Detection> process(const Event& e);
    void set_rules(std::vector<RuleConfig> rules) { rules_ = std::move(rules); }
    void set_iocs(IocMatcher iocs) { iocs_ = std::move(iocs); }
    void set_options(EngineOptions o) { options_ = o; }

private:
    struct Hit {
        TimeMs time;
        std::string event_id;
        std::string host;
        std::string distinct;  ///< secondary value, e.g. destination for connection counting
    };
    struct Window {
        int count = 0;
        int hosts = 0;
        std::vector<std::string> event_ids;
    };
    const RuleConfig* rule(const std::string& id) const;
    Window record(const RuleConfig& r, const std::string& key, const Event& e, const std::string& distinct = {});
    void prune(TimeMs now);

    std::vector<RuleConfig> rules_;
    IocMatcher iocs_;
    EngineOptions options_;
    std::unordered_map<std::string, std::deque<Hit>> state_;
    std::size_t since_prune_ = 0;
};

}  // namespace sentinel
