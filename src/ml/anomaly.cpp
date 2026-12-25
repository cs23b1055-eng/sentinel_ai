#include <algorithm>
#include <cmath>
#include <map>
#include <set>

#include "sentinel/collectors/collector.hpp"
#include "sentinel/ml/anomaly.hpp"

namespace sentinel {

const std::vector<std::string>& feature_names() {
    static const std::vector<std::string> names{"failed_logins",   "successful_logins", "events",
                                                "distinct_users",  "distinct_dst_ports", "connections",
                                                "access_denied",   "process_starts",    "off_hours_fraction"};
    return names;
}

std::vector<FeatureVector> extract_features(const std::vector<Event>& events) {
    constexpr TimeMs kHour = 3600000;
    struct Acc {
        std::vector<double> v = std::vector<double>(9, 0);
        std::set<std::string> users;
        std::set<int> ports;
        std::vector<std::string> ids;
        int off = 0;
        bool synthetic = false;
    };
    std::map<std::pair<std::string, TimeMs>, Acc> groups;
    for (const auto& e : events) {
        const std::string& entity = !e.src_ip.empty() ? e.src_ip : !e.user.empty() ? e.user : e.host;
        if (entity.empty()) continue;
        Acc& a = groups[{entity, e.timestamp / kHour * kHour}];
        if (e.action == "login_failure") ++a.v[0];
        if (e.action == "login_success") ++a.v[1];
        ++a.v[2];
        if (!e.user.empty()) a.users.insert(e.user);
        if (e.dst_port) a.ports.insert(e.dst_port);
        if (e.action == "connection" || e.action == "connection_blocked") ++a.v[5];
        if (e.action == "access_denied") ++a.v[6];
        if (e.action == "process_start") ++a.v[7];
        const int hour = local_hour(e.timestamp);
        if (hour < 7 || hour >= 20) ++a.off;
        if (a.ids.size() < 50) a.ids.push_back(e.id);
        a.synthetic |= e.synthetic;
    }
    std::vector<FeatureVector> out;
    for (auto& [key, a] : groups) {
        a.v[3] = static_cast<double>(a.users.size());
        a.v[4] = static_cast<double>(a.ports.size());
        a.v[8] = a.off / a.v[2];
        out.push_back({key.first, key.second, std::move(a.v), std::move(a.ids), a.synthetic});
    }
    return out;
}

Evaluation evaluate(const std::vector<double>& scores, const std::vector<bool>& labels, double threshold) {
    Evaluation e;
    for (std::size_t i = 0; i < scores.size() && i < labels.size(); ++i) {
        const bool flagged = scores[i] >= threshold;
        if (flagged && labels[i]) ++e.true_positive;
        else if (flagged) ++e.false_positive;
        else if (labels[i]) ++e.false_negative;
        else ++e.true_negative;
    }
    const auto ratio = [](int a, int b) { return b ? static_cast<double>(a) / b : 0.0; };
    e.precision = ratio(e.true_positive, e.true_positive + e.false_positive);
    e.recall = ratio(e.true_positive, e.true_positive + e.false_negative);
    e.f1 = e.precision + e.recall > 0 ? 2 * e.precision * e.recall / (e.precision + e.recall) : 0;
    e.false_positive_rate = ratio(e.false_positive, e.false_positive + e.true_negative);
    return e;
}

nlohmann::json to_json(const Evaluation& e) {
    return {{"true_positive", e.true_positive}, {"false_positive", e.false_positive},
            {"true_negative", e.true_negative}, {"false_negative", e.false_negative},
            {"precision", e.precision},         {"recall", e.recall},
            {"f1", e.f1},                       {"false_positive_rate", e.false_positive_rate}};
}

namespace {
// Counts are heavy tailed; log scaling keeps one large count from dominating the splits.
std::vector<double> scaled(const std::vector<double>& v) {
    std::vector<double> out = v;
    for (std::size_t i = 0; i + 1 < out.size(); ++i) out[i] = std::log1p(out[i]);
    return out;
}
}  // namespace

AnomalyModel AnomalyModel::train(const std::vector<FeatureVector>& rows, double contamination, unsigned seed) {
    if (rows.size() < 20)
        throw std::invalid_argument("need at least 20 source-hours of baseline data, have " + std::to_string(rows.size()));
    Matrix m;
    for (const auto& r : rows) m.push_back(scaled(r.values));
    AnomalyModel model;
    model.forest.fit(m, 100, 256, seed);
    std::vector<double> scores;
    for (const auto& r : m) scores.push_back(model.forest.score(r));
    std::sort(scores.begin(), scores.end());
    const auto idx = static_cast<std::size_t>(std::clamp(1.0 - contamination, 0.0, 1.0) * static_cast<double>(scores.size() - 1));
    model.threshold = std::max(0.55, scores[idx]);
    model.training_rows = static_cast<int>(rows.size());
    model.training_max.assign(feature_names().size(), 0);
    for (const auto& r : rows)
        for (std::size_t i = 0; i < r.values.size(); ++i) model.training_max[i] = std::max(model.training_max[i], r.values[i]);
    return model;
}

std::vector<std::string> AnomalyModel::out_of_range(const FeatureVector& row) const {
    std::vector<std::string> out;
    // The last feature is a fraction, not a count.
    for (std::size_t i = 0; i + 1 < row.values.size() && i < training_max.size(); ++i)
        if (row.values[i] > 3 * training_max[i] + 5) out.push_back(feature_names()[i]);
    return out;
}

std::vector<Detection> AnomalyModel::detect(const std::vector<FeatureVector>& rows, std::int64_t version) const {
    std::vector<Detection> out;
    for (const auto& r : rows) {
        const double s = forest.score(scaled(r.values));
        const auto extreme = out_of_range(r);
        if (s < threshold && extreme.empty()) continue;
        Detection d;
        d.rule_id = "ML001";
        d.rule_name = "Unusual behaviour (anomaly model)";
        d.group_key = r.entity + "|" + std::to_string(r.bucket);
        d.source = r.entity;
        d.timestamp = r.bucket;
        d.window_seconds = 3600;
        // Deliberately capped below High: an outlier is not evidence of an attack.
        d.score = {static_cast<int>(std::clamp(25 + (s - threshold) * 150, extreme.empty() ? 25.0 : 45.0, 59.0))};
        d.event_ids = r.event_ids;
        d.synthetic = r.synthetic;
        d.explanation = "The activity of " + r.entity + " in this hour differs from the training baseline. "
                        "This is a statistical outlier, not a confirmed attack.";
        d.evidence.push_back("Model version " + std::to_string(version) + ", score " + std::to_string(s).substr(0, 5) +
                             ", threshold " + std::to_string(threshold).substr(0, 5));
        std::string values;
        for (std::size_t i = 0; i < r.values.size(); ++i)
            values += (i ? ", " : "") + feature_names()[i] + "=" + std::to_string(r.values[i]).substr(0, 5);
        d.evidence.push_back(values);
        for (const auto& name : extreme)
            d.evidence.push_back(name + " is more than three times the largest value seen in training");
        d.steps = {"Compare with this source's usual behaviour.", "Mark the alert as a false positive if it is expected."};
        out.push_back(std::move(d));
    }
    return out;
}

std::string AnomalyModel::serialize() const {
    return nlohmann::json{{"format", 1}, {"features", feature_names()}, {"threshold", threshold},
                          {"training_rows", training_rows}, {"training_max", training_max}, {"forest", forest.to_json()}}
        .dump();
}

AnomalyModel AnomalyModel::deserialize(const std::string& text) {
    const auto j = nlohmann::json::parse(text);
    if (j.at("format").get<int>() != 1 || j.at("features").get<std::vector<std::string>>() != feature_names())
        throw std::invalid_argument("model was trained with a different feature set; retrain it");
    AnomalyModel m;
    m.threshold = j.at("threshold").get<double>();
    m.training_rows = j.at("training_rows").get<int>();
    m.training_max = j.at("training_max").get<std::vector<double>>();
    m.forest = IsolationForest::from_json(j.at("forest"));
    return m;
}

Evaluation evaluate_on_synthetic(unsigned seed) {
    // Baseline and test sets use different seeds, and attack data is never used for training.
    std::vector<Event> train;
    const TimeMs day = 86400000;
    const TimeMs noon = now_ms() / day * day - day / 2;
    for (unsigned i = 0; i < 48; ++i)
        for (auto& e : generate_scenario(Scenario::Normal, 80, seed + i, noon - static_cast<TimeMs>(i) * 3600000))
            train.push_back(std::move(e));
    const auto model = AnomalyModel::train(extract_features(train), 0.02, seed);

    std::vector<Event> test;
    for (unsigned i = 0; i < 12; ++i)
        for (auto& e : generate_scenario(Scenario::Normal, 80, seed + 1000 + i, noon - static_cast<TimeMs>(i) * 3600000))
            test.push_back(std::move(e));
    for (auto sc : {Scenario::BruteForce, Scenario::PortScan, Scenario::Compromise})
        for (auto& e : generate_scenario(sc, 60, seed + 2000, noon)) test.push_back(std::move(e));

    std::vector<double> scores;
    std::vector<bool> labels;
    for (const auto& r : extract_features(test)) {
        scores.push_back(model.out_of_range(r).empty() ? model.forest.score(scaled(r.values)) : 1.0);
        labels.push_back(r.entity.rfind("10.", 0) != 0);  // attack sources use documentation ranges
    }
    return evaluate(scores, labels, model.threshold);
}

}  // namespace sentinel
