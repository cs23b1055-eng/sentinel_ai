#include "sentinel/core/service.hpp"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>

#include "sentinel/events/parser.hpp"

namespace sentinel {

IngestResult& IngestResult::operator+=(const IngestResult& o) {
    stored += o.stored;
    duplicates += o.duplicates;
    rejected += o.rejected;
    alerts += o.alerts;
    return *this;
}

SentinelService::SentinelService(const std::string& db_path)
    : db_(db_path), store_(db_), auth_(store_), incidents_(store_, auth_) {
    store_.seed_rules(default_rules());
    reload_engine();
    load_collectors();
}

SentinelService::~SentinelService() { stop(); }

void SentinelService::reload_engine() {
    const Settings cfg = settings();
    const EngineOptions options{cfg.work_start_hour, cfg.work_end_hour};
    auto rules = store_.rules();
    IocMatcher iocs(store_.indicators());
    if (!engine_) engine_ = std::make_unique<DetectionEngine>(std::move(rules), std::move(iocs), options);
    else {  // keep window state across configuration changes
        engine_->set_rules(std::move(rules));
        engine_->set_iocs(std::move(iocs));
        engine_->set_options(options);
    }
}

std::size_t SentinelService::record_detection(const Detection& d) {
    const auto [alert, escalated] = store_.upsert_alert(d);
    if (!escalated) return 0;
    const Settings cfg = settings();
    if (cfg.notifications && alert.severity >= cfg.notify_min)
        store_.add_notification(alert.severity, alert.rule_name + " - " + alert.source, alert.id);
    return 1;
}

IngestResult SentinelService::ingest_events(std::vector<Event> events) {
    IngestResult result;
    std::stable_sort(events.begin(), events.end(), [](const Event& a, const Event& b) { return a.timestamp < b.timestamp; });
    // Small transactions: much faster than one per event, while readers never wait long.
    constexpr std::size_t kBatch = 500;
    for (std::size_t start = 0; start < events.size(); start += kBatch) {
    std::lock_guard lock(pipeline_);
    Transaction tx(db_);
    for (std::size_t i = start; i < std::min(start + kBatch, events.size()); ++i) {
        Event& e = events[i];
        normalize(e);
        if (const auto problem = validate(e)) {
            ++result.rejected;
            store_.add_diagnostic(e.source, *problem, e.raw);
            continue;
        }
        if (!store_.insert_event(e)) {
            ++result.duplicates;
            continue;
        }
        ++result.stored;
        for (const auto& d : engine_->process(e)) {
            result.alerts += record_detection(d);
            if (d.rule_id == "R006" || d.rule_id == "R010")
                store_.touch_indicator(d.group_key.substr(0, d.group_key.find('|')), d.timestamp);
        }
    }
    tx.commit();
    }
    return result;
}

IngestResult SentinelService::ingest_records(const std::string& source, const std::vector<RawRecord>& records) {
    std::vector<Event> events;
    IngestResult result;
    const TimeMs now = now_ms();
    for (const auto& r : records) {
        auto parsed = parse_line(r.line, source, r.origin, now);
        if (parsed.blank) continue;
        if (parsed.event) events.push_back(std::move(*parsed.event));
        else {
            ++result.rejected;
            store_.add_diagnostic(source, parsed.error, r.line);
        }
    }
    result += ingest_events(std::move(events));
    return result;
}

IngestResult SentinelService::import_file(Session& s, const std::string& path) {
    auth_.require(s, Permission::Ingest);
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) throw std::invalid_argument("not a readable file: " + path);
    std::ifstream probe(path);
    if (!probe) throw std::invalid_argument("cannot open: " + path);
    FileCollector reader(path);
    const std::string name = std::filesystem::path(path).filename().string();
    IngestResult total;
    for (auto batch = reader.poll(500); !batch.empty(); batch = reader.poll(500)) total += ingest_records(name, batch);
    total += ingest_records(name, reader.take_remainder());
    store_.audit(s.username, "events.import", path, std::to_string(total.stored) + " stored");
    return total;
}

IngestResult SentinelService::simulate(Session& s, const std::string& scenario, std::size_t count, unsigned seed) {
    auth_.require(s, Permission::Ingest);
    if (count > 100000) throw std::invalid_argument("at most 100000 synthetic events at a time");
    auto result = ingest_events(generate_scenario(scenario_from_string(scenario), count, seed));
    store_.audit(s.username, "events.simulate", scenario, std::to_string(result.stored) + " stored");
    return result;
}

std::vector<CollectorConfig> SentinelService::collector_configs() {
    std::vector<CollectorConfig> out;
    const auto j = nlohmann::json::parse(store_.setting("collectors", "[]"), nullptr, false);
    if (j.is_array())
        for (const auto& c : j)
            if (c.is_object()) out.push_back({c.value("type", ""), c.value("target", "")});
    return out;
}

void SentinelService::load_collectors() {
    std::lock_guard lock(pipeline_);
    collectors_.clear();
    for (const auto& c : collector_configs()) {
        const std::string checkpoint = store_.setting("checkpoint:" + c.type + ":" + c.target);
        std::unique_ptr<ICollector> impl;
        if (c.type == "file") impl = std::make_unique<FileCollector>(c.target, checkpoint);
        else if (c.type == "journal") impl = std::make_unique<JournalCollector>(checkpoint);
#ifdef _WIN32
        else if (c.type == "windows") impl = std::make_unique<WindowsEventCollector>(c.target, checkpoint);
#endif
        if (impl) collectors_.push_back({c, std::move(impl)});
    }
}

void SentinelService::add_collector(Session& s, const CollectorConfig& c) {
    auth_.require(s, Permission::ManageSettings);
    if (c.type != "file" && c.type != "journal" && c.type != "windows") throw std::invalid_argument("unknown collector type");
    if (c.type == "file" && trim(c.target).empty()) throw std::invalid_argument("a file collector needs a path");
    auto list = collector_configs();
    for (const auto& existing : list)
        if (existing.type == c.type && existing.target == c.target) throw std::invalid_argument("that collector exists");
    list.push_back(c);
    nlohmann::json j = nlohmann::json::array();
    for (const auto& x : list) j.push_back({{"type", x.type}, {"target", x.target}});
    store_.set_setting("collectors", j.dump());
    store_.audit(s.username, "collector.add", c.type, c.target);
    load_collectors();
}

void SentinelService::remove_collector(Session& s, const std::string& type, const std::string& target) {
    auth_.require(s, Permission::ManageSettings);
    nlohmann::json j = nlohmann::json::array();
    for (const auto& x : collector_configs())
        if (x.type != type || x.target != target) j.push_back({{"type", x.type}, {"target", x.target}});
    store_.set_setting("collectors", j.dump());
    store_.audit(s.username, "collector.remove", type, target);
    load_collectors();
}

std::vector<CollectorStatus> SentinelService::collector_statuses() {
    std::lock_guard lock(pipeline_);
    std::vector<CollectorStatus> out;
    for (const auto& r : collectors_) out.push_back(r.collector->status());
    return out;
}

IngestResult SentinelService::poll_collectors(std::size_t max) {
    struct Batch {
        std::string name, key, checkpoint;
        std::vector<RawRecord> records;
    };
    std::vector<Batch> batches;
    {
        std::lock_guard lock(pipeline_);
        for (auto& r : collectors_) {
            auto records = r.collector->poll(max);
            const auto st = r.collector->status();
            if (!records.empty())
                batches.push_back({st.name, "checkpoint:" + r.config.type + ":" + r.config.target,
                                   r.collector->checkpoint(), std::move(records)});
        }
    }
    IngestResult total;
    for (const auto& b : batches) {
        total += ingest_records(b.name, b.records);
        store_.set_setting(b.key, b.checkpoint);  // only after the records are safely stored
    }
    return total;
}

void SentinelService::start(int interval_ms) {
    if (running_.exchange(true)) return;
    worker_ = std::thread([this, interval_ms] {
        while (running_) {
            try {
                poll_collectors();
            } catch (const std::exception& e) {
                spdlog::error("collector polling failed: {}", e.what());
                load_collectors();  // rewind to the last saved checkpoints
            }
            std::unique_lock lock(wake_mutex_);
            wake_.wait_for(lock, std::chrono::milliseconds(interval_ms), [this] { return !running_.load(); });
        }
    });
}

void SentinelService::stop() {
    {
        std::lock_guard lock(wake_mutex_);
        running_ = false;
    }
    wake_.notify_all();
    if (worker_.joinable()) worker_.join();
}

Settings SentinelService::settings() {
    Settings v;
    const auto j = nlohmann::json::parse(store_.setting("settings", "{}"), nullptr, false);
    if (!j.is_object()) return v;
    try {
        v.work_start_hour = j.value("work_start_hour", v.work_start_hour);
        v.work_end_hour = j.value("work_end_hour", v.work_end_hour);
        v.retention_days = j.value("retention_days", v.retention_days);
        v.notify_min = severity_from_string(j.value("notify_min", to_string(v.notify_min)));
        v.notifications = j.value("notifications", v.notifications);
        v.ai.provider = j.value("ai_provider", v.ai.provider);
        v.ai.endpoint = j.value("ai_endpoint", v.ai.endpoint);
        v.ai.model = j.value("ai_model", v.ai.model);
        v.ai.allow_external = j.value("ai_allow_external", v.ai.allow_external);
    } catch (const nlohmann::json::exception& e) {
        spdlog::warn("ignoring damaged settings: {}", e.what());
    }
    return v;
}

void SentinelService::save_settings(Session& s, const Settings& v) {
    auth_.require(s, Permission::ManageSettings);
    if (v.work_start_hour < 0 || v.work_start_hour > 23 || v.work_end_hour < 0 || v.work_end_hour > 24 ||
        v.retention_days < 1 || v.retention_days > 3650)
        throw std::invalid_argument("working hours or retention period out of range");
    const nlohmann::json j{{"work_start_hour", v.work_start_hour}, {"work_end_hour", v.work_end_hour},
                           {"retention_days", v.retention_days},   {"notify_min", to_string(v.notify_min)},
                           {"notifications", v.notifications},     {"ai_provider", v.ai.provider},
                           {"ai_endpoint", v.ai.endpoint},         {"ai_model", v.ai.model},
                           {"ai_allow_external", v.ai.allow_external}};
    store_.set_setting("settings", j.dump());
    store_.audit(s.username, "settings.save", "application",
                 "ai=" + v.ai.provider + " external=" + (v.ai.allow_external ? "allowed" : "blocked"));
    std::lock_guard lock(pipeline_);
    reload_engine();
}

void SentinelService::save_rule(Session& s, const RuleConfig& r) {
    auth_.require(s, Permission::ManageRules);
    store_.save_rule(r);
    store_.audit(s.username, "rule.save", r.id,
                 "enabled=" + std::to_string(r.enabled) + " threshold=" + std::to_string(r.threshold) +
                     " window=" + std::to_string(r.window_seconds));
    std::lock_guard lock(pipeline_);
    reload_engine();
}

void SentinelService::load_rules_file(Session& s, const std::string& path) {
    auth_.require(s, Permission::ManageRules);
    std::ifstream in(path);
    if (!in) throw std::invalid_argument("cannot open: " + path);
    const auto j = nlohmann::json::parse(in);
    auto rules = store_.rules();
    for (const auto& item : j.at("rules")) {
        const std::string id = item.at("id").get<std::string>();
        const auto it = std::find_if(rules.begin(), rules.end(), [&](const RuleConfig& r) { return r.id == id; });
        if (it == rules.end()) throw std::invalid_argument("unknown rule id: " + sanitize(id, 20));
        it->enabled = item.value("enabled", it->enabled);
        it->threshold = item.value("threshold", it->threshold);
        it->window_seconds = item.value("window_seconds", it->window_seconds);
        it->base_score = item.value("base_score", it->base_score);
        save_rule(s, *it);
    }
}

int SentinelService::import_indicators(Session& s, const std::string& text, std::vector<std::string>& errors) {
    auth_.require(s, Permission::ManageIntel);
    const auto list = parse_indicator_csv(text, errors);
    {
        Transaction tx(db_);
        for (const auto& i : list) store_.upsert_indicator(i);
        store_.audit(s.username, "intel.import", "indicators", std::to_string(list.size()));
        tx.commit();
    }
    std::lock_guard lock(pipeline_);
    reload_engine();
    return static_cast<int>(list.size());
}

int SentinelService::import_feed(Session& s, const std::string& text, const std::string& source,
                                 std::vector<std::string>& errors) {
    auth_.require(s, Permission::ManageIntel);
    const auto list = parse_feed(text, source, errors);
    std::map<std::string, Indicator> existing;
    for (const auto& i : store_.indicators()) existing.emplace(i.value, i);
    int added = 0;
    {
        Transaction tx(db_);
        for (const auto& i : list) {
            // A feed must not override what an analyst decided, such as marking a value benign.
            const auto it = existing.find(i.value);
            if (it != existing.end() && it->second.source != i.source) continue;
            store_.upsert_indicator(i);
            ++added;
        }
        store_.audit(s.username, "intel.feed", source, std::to_string(added));
        tx.commit();
    }
    std::lock_guard lock(pipeline_);
    reload_engine();
    return added;
}

void SentinelService::add_indicator(Session& s, const Indicator& i) {
    auth_.require(s, Permission::ManageIntel);
    store_.upsert_indicator(i);
    store_.audit(s.username, "intel.add", i.value, i.type);
    std::lock_guard lock(pipeline_);
    reload_engine();
}

void SentinelService::remove_indicator(Session& s, const std::string& value) {
    auth_.require(s, Permission::ManageIntel);
    store_.delete_indicator(value);
    store_.audit(s.username, "intel.remove", value);
    std::lock_guard lock(pipeline_);
    reload_engine();
}

void SentinelService::set_alert_status(Session& s, const std::string& id, const std::string& status) {
    auth_.require(s, Permission::Triage);
    if (!store_.alert(id)) throw std::invalid_argument("no such alert");
    store_.set_alert_status(id, status);
    store_.audit(s.username, "alert.status", id, status);
}

ModelRecord SentinelService::train_model(Session& s) {
    auth_.require(s, Permission::ManageRules);
    auto events = store_.events_between(0, now_ms() + 86400000, 200000);
    std::set<std::string> alerted;
    {
        std::lock_guard lock(db_.mutex());
        // Events behind alerts the analyst rejected as false positives are normal behaviour.
        auto q = db_.prepare("SELECT e.event_id FROM alert_events e JOIN alerts a ON a.id=e.alert_id WHERE a.status<>'false_positive'");
        while (q.step()) alerted.insert(q.text(0));
    }
    std::erase_if(events, [&](const Event& e) { return alerted.count(e.id) > 0; });
    const auto model = AnomalyModel::train(extract_features(events));
    const Evaluation eval = evaluate_on_synthetic();
    ModelRecord r;
    r.created = now_ms();
    r.algorithm = "isolation_forest";
    r.training_rows = model.training_rows;
    r.threshold = model.threshold;
    r.model = model.serialize();
    r.metrics = nlohmann::json{{"pipeline_check_on_synthetic_data", to_json(eval)}}.dump();
    r.active = true;
    r.id = store_.add_model(r);
    store_.audit(s.username, "model.train", std::to_string(r.id), std::to_string(r.training_rows) + " rows");
    return r;
}

void SentinelService::set_model_active(Session& s, std::int64_t id, bool active) {
    auth_.require(s, Permission::ManageRules);
    store_.set_model_active(id, active);
    store_.audit(s.username, active ? "model.enable" : "model.disable", std::to_string(id));
}

std::size_t SentinelService::run_anomaly_detection(Session& s) {
    auth_.require(s, Permission::Triage);
    const auto record = store_.active_model();
    if (!record) throw std::runtime_error("no active model: train one first");
    const auto model = AnomalyModel::deserialize(record->model);
    const auto events = store_.events_between(now_ms() - 24LL * 3600000, now_ms() + 3600000, 200000);
    std::size_t raised = 0;
    std::lock_guard lock(pipeline_);
    Transaction tx(db_);
    for (const auto& d : model.detect(extract_features(events), record->id)) raised += record_detection(d);
    tx.commit();
    store_.audit(s.username, "model.run", std::to_string(record->id), std::to_string(raised) + " new alerts");
    return raised;
}

std::string SentinelService::explain_with_tree(Session& s) {
    auth_.require(s, Permission::Triage);
    const auto events = store_.events_between(0, now_ms() + 86400000, 200000);
    std::set<std::string> positive;
    {
        std::lock_guard lock(db_.mutex());
        auto q = db_.prepare("SELECT e.event_id FROM alert_events e JOIN alerts a ON a.id=e.alert_id WHERE a.status='escalated'");
        while (q.step()) positive.insert(q.text(0));
    }
    Matrix rows;
    std::vector<bool> labels;
    for (const auto& f : extract_features(events)) {
        rows.push_back(f.values);
        labels.push_back(std::any_of(f.event_ids.begin(), f.event_ids.end(),
                                     [&](const std::string& id) { return positive.count(id) > 0; }));
    }
    const auto count = std::count(labels.begin(), labels.end(), true);
    if (count < 2 || labels.size() - static_cast<std::size_t>(count) < 2)
        throw std::runtime_error("need at least 2 escalated and 2 other source-hours; add alerts to incidents first");
    DecisionTree tree;
    tree.fit(rows, labels, 4, 1);
    return "Decision tree over " + std::to_string(rows.size()) + " source-hours (" + std::to_string(count) +
           " from escalated alerts).\nIt describes your triage decisions so far; it has not been validated on unseen data.\n\n" +
           tree.describe(feature_names());
}

std::string SentinelService::cluster_sources(Session& s, int k) {
    auth_.require(s, Permission::View);
    const auto features = extract_features(store_.events_between(0, now_ms() + 86400000, 200000));
    if (features.size() < static_cast<std::size_t>(k)) throw std::runtime_error("not enough data to cluster");
    Matrix rows;
    for (const auto& f : features) rows.push_back(f.values);
    const auto result = kmeans(rows, k);
    std::string out = "K-means groups of source-hours with similar behaviour (averages per group)\n";
    for (int c = 0; c < k; ++c) {
        std::vector<double> mean(feature_names().size(), 0);
        std::set<std::string> members;
        int n = 0;
        for (std::size_t i = 0; i < rows.size(); ++i) {
            if (result.assignment[i] != c) continue;
            ++n;
            members.insert(features[i].entity);
            for (std::size_t f = 0; f < mean.size(); ++f) mean[f] += rows[i][f];
        }
        out += "\nGroup " + std::to_string(c + 1) + ": " + std::to_string(n) + " source-hours\n  sources:";
        int shown = 0;
        for (const auto& m : members)
            if (shown++ < 8) out += " " + m;
        out += "\n ";
        for (std::size_t f = 0; n && f < mean.size(); ++f)
            out += " " + feature_names()[f] + "=" + std::to_string(mean[f] / n).substr(0, 5);
        out += "\n";
    }
    return out;
}

void SentinelService::backup(Session& s, const std::string& path) {
    auth_.require(s, Permission::ManageSettings);
    db_.backup_to(path);
    store_.audit(s.username, "database.backup", path);
}

int SentinelService::apply_retention(Session& s) {
    auth_.require(s, Permission::ManageSettings);
    const int removed = store_.apply_retention(settings().retention_days);
    store_.audit(s.username, "database.retention", "security_events", std::to_string(removed) + " removed");
    return removed;
}

}  // namespace sentinel
