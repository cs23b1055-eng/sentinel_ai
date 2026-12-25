#pragma once
#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "sentinel/ai/assistant.hpp"
#include "sentinel/collectors/collector.hpp"
#include "sentinel/ml/anomaly.hpp"
#include "sentinel/reporting/report.hpp"

namespace sentinel {

struct IngestResult {
    std::size_t stored = 0, duplicates = 0, rejected = 0, alerts = 0;
    IngestResult& operator+=(const IngestResult& o);
};

struct Settings {
    int work_start_hour = 7, work_end_hour = 20;
    int retention_days = 90;
    Severity notify_min = Severity::High;
    bool notifications = true;
    AiConfig ai;
};

struct CollectorConfig {
    std::string type;  ///< file, journal, windows
    std::string target;
};

/// The application engine: owns storage, detection, collection and access control.
/// Used by both the desktop application and the command-line tool.
class SentinelService {
public:
    explicit SentinelService(const std::string& db_path);
    ~SentinelService();

    Store& store() { return store_; }
    AuthService& auth() { return auth_; }
    IncidentService& incidents() { return incidents_; }

    IngestResult ingest_events(std::vector<Event> events);
    IngestResult ingest_records(const std::string& source, const std::vector<RawRecord>& records);
    IngestResult import_file(Session& s, const std::string& path);  ///< reads a whole log file once
    IngestResult simulate(Session& s, const std::string& scenario, std::size_t count, unsigned seed);

    std::vector<CollectorConfig> collector_configs();
    void add_collector(Session& s, const CollectorConfig& c);
    void remove_collector(Session& s, const std::string& type, const std::string& target);
    std::vector<CollectorStatus> collector_statuses();
    IngestResult poll_collectors(std::size_t max_per_collector = 2000);
    void start(int interval_ms = 2000);  ///< background polling thread
    void stop();

    Settings settings();
    void save_settings(Session& s, const Settings& v);
    void save_rule(Session& s, const RuleConfig& r);
    int import_indicators(Session& s, const std::string& csv_text, std::vector<std::string>& errors);
    int import_feed(Session& s, const std::string& text, const std::string& source, std::vector<std::string>& errors);
    void add_indicator(Session& s, const Indicator& i);
    void remove_indicator(Session& s, const std::string& value);
    void set_alert_status(Session& s, const std::string& alert_id, const std::string& status);
    /// Trains on stored events, leaving out any event already linked to an alert.
    ModelRecord train_model(Session& s);
    void set_model_active(Session& s, std::int64_t id, bool active);
    std::size_t run_anomaly_detection(Session& s);
    /// Learns which behaviour the analyst escalated, as readable rules. Needs both escalated
    /// alerts (positive) and other source-hours (negative).
    std::string explain_with_tree(Session& s);
    std::string cluster_sources(Session& s, int k = 3);  ///< K-means summary of source-hours
    void backup(Session& s, const std::string& path);
    int apply_retention(Session& s);
    void load_rules_file(Session& s, const std::string& path);

private:
    void reload_engine();
    std::size_t record_detection(const Detection& d);
    void load_collectors();

    Database db_;
    Store store_;
    AuthService auth_;
    IncidentService incidents_;
    std::mutex pipeline_;  ///< guards engine_ and collectors_
    std::unique_ptr<DetectionEngine> engine_;
    struct Running {
        CollectorConfig config;
        std::unique_ptr<ICollector> collector;
    };
    std::vector<Running> collectors_;
    std::thread worker_;
    std::condition_variable wake_;
    std::mutex wake_mutex_;
    std::atomic<bool> running_{false};
};

}  // namespace sentinel
