// The acceptance scenarios A-F from the project brief (D is also covered end to end in test_ui).
#include "../test_support.hpp"

using namespace sentinel;
using namespace testing_support;

TEST(Scenario, A_HundredAuthenticationEventsWithSomeInvalid) {
    SentinelService s(":memory:");
    std::vector<RawRecord> records;
    for (int i = 0; i < 100; ++i) {
        char line[200];
        std::snprintf(line, sizeof line, "2025-03-04T10:%02d:%02dZ web01 sshd[1]: Accepted password for user%d from 10.0.0.%d port 1 ssh2", i / 60, i % 60, i % 5, i % 5 + 1);
        records.push_back({line, "f:" + std::to_string(i)});
    }
    records.push_back({"garbage", "f:x"});
    records.push_back({"{broken", "f:y"});
    const auto r = s.ingest_records("auth", records);
    EXPECT_EQ(r.stored, 100u);
    EXPECT_EQ(r.rejected, 2u);
    const auto st = s.store().stats();
    EXPECT_EQ(st.events, 100);
    EXPECT_EQ(st.parse_failures, 2);
    EXPECT_EQ(st.by_category.at("authentication"), 100);
    EXPECT_EQ(s.ingest_records("auth", records).duplicates, 100u);
}

TEST(Scenario, B_BruteForceRaisesOneInvestigableAlert) {
    SentinelService s(":memory:");
    std::vector<Event> events;
    for (int i = 0; i < 40; ++i) events.push_back(make_event("login_failure", i * 2));
    s.ingest_events(events);
    std::vector<Alert> brute;
    for (const auto& a : s.store().alerts())
        if (a.rule_id == "R002") brute.push_back(a);
    ASSERT_EQ(brute.size(), 1u) << "repeated firings must merge";
    EXPECT_EQ(brute[0].event_count, 40);
    EXPECT_GE(brute[0].severity, Severity::High);
    EXPECT_FALSE(brute[0].steps.empty());
    EXPECT_EQ(s.store().alert_events(brute[0].id).size(), 40u);
    EXPECT_FALSE(s.store().notifications().empty());
}

TEST(Scenario, C_AnomalyModelTrainsRunsAndAcceptsFalsePositives) {
    SentinelService s(":memory:");
    auto admin_session = admin(s);
    EXPECT_THROW(s.run_anomaly_detection(admin_session), std::runtime_error);
    s.ingest_events(generate_scenario(Scenario::Baseline, 2000, 5, now_ms() - 3600000));
    const auto model = s.train_model(admin_session);
    EXPECT_GE(model.training_rows, 20);
    EXPECT_NE(model.metrics.find("precision"), std::string::npos);
    s.ingest_events(generate_scenario(Scenario::PortScan, 300, 9));
    EXPECT_GE(s.run_anomaly_detection(admin_session), 1u);
    bool found = false;
    for (const auto& a : s.store().alerts())
        if (a.rule_id == "ML001" && a.source == "192.0.2.66") {
            found = true;
            EXPECT_LT(a.severity, Severity::High) << "anomalies are not confirmed attacks";
            EXPECT_NE(a.evidence.front().find("Model version"), std::string::npos);
            s.set_alert_status(admin_session, a.id, "false_positive");
        }
    EXPECT_TRUE(found);
    s.set_model_active(admin_session, model.id, false);
    EXPECT_THROW(s.run_anomaly_detection(admin_session), std::runtime_error);
}

TEST(Scenario, E_IncidentLifecycle) {
    SentinelService s(":memory:");
    auto me = admin(s);
    s.simulate(me, "compromise", 0, 1);
    const auto alerts = s.store().alerts();
    ASSERT_FALSE(alerts.empty());
    auto& inc = s.incidents();
    const auto i = inc.create(me, "Possible account compromise", {alerts.front().id});
    EXPECT_EQ(i.status, "New");
    EXPECT_EQ(i.severity, alerts.front().severity);
    EXPECT_FALSE(inc.evidence(i.id).empty());
    EXPECT_THROW(inc.set_status(me, i.id, "Closed"), std::invalid_argument);
    inc.assign(me, i.id, "admin");
    EXPECT_THROW(inc.assign(me, i.id, "nobody"), std::invalid_argument);
    inc.set_status(me, i.id, "Investigating");
    inc.add_note(me, i.id, "Account owner did not log in.");
    inc.set_status(me, i.id, "Contained");
    EXPECT_THROW(inc.set_status(me, i.id, "Resolved", "  "), std::invalid_argument);
    inc.set_status(me, i.id, "Resolved", "Password reset.");
    inc.set_status(me, i.id, "Closed");
    EXPECT_THROW(inc.add_note(me, i.id, "late"), std::invalid_argument);
    EXPECT_EQ(inc.notes(i.id).size(), 1u);
    bool note = false, change = false, event = false;
    for (const auto& t : inc.timeline(i.id)) {
        note |= t.kind == "note";
        change |= t.text.find("Contained -> Resolved") != std::string::npos;
        event |= t.kind == "event";
    }
    EXPECT_TRUE(note && change && event);
    const auto report = html_report(s.store(), inc);
    EXPECT_NE(report.find("Possible account compromise"), std::string::npos);
    EXPECT_NE(report.find("synthetic test data"), std::string::npos);
}

TEST(Scenario, F_RecordsSurviveRestartAndBackup) {
    TempDir dir;
    const auto db = dir.file("s.db");
    std::string incident;
    {
        SentinelService s(db);
        auto me = admin(s);
        s.simulate(me, "mixed", 50, 2);
        incident = s.incidents().create(me, "keep me", {}).id;
        s.backup(me, dir.file("copy.db"));
        EXPECT_THROW(s.backup(me, dir.file("copy.db")), DbError);
    }
    for (const auto& path : {db, dir.file("copy.db")}) {
        SentinelService s(path);
        EXPECT_TRUE(s.store().db().integrity_ok());
        EXPECT_TRUE(s.store().verify_audit_chain());
        EXPECT_GT(s.store().stats().events, 50);
        EXPECT_TRUE(s.incidents().get(incident));
        EXPECT_TRUE(s.auth().login("admin", "correct-horse-battery"));
    }
}

TEST(Integration, CollectorsResumeAndSurviveFailures) {
    TempDir dir;
    const auto db = dir.file("s.db"), log = dir.file("auth.log");
    write(log, "2025-03-04T10:00:00Z h sshd[1]: Failed password for a from 10.0.0.9 port 1 ssh2\n");
    {
        SentinelService s(db);
        auto me = admin(s);
        s.add_collector(me, {"file", log});
        s.add_collector(me, {"file", dir.file("missing.log")});
        EXPECT_EQ(s.poll_collectors().stored, 1u);
        EXPECT_EQ(s.collector_statuses()[1].state, "error");
    }
    write(log, "2025-03-04T10:00:01Z h sshd[1]: Failed password for a from 10.0.0.9 port 2 ssh2\n", true);
    SentinelService s(db);
    const auto r = s.poll_collectors();
    EXPECT_EQ(r.stored, 1u);
    EXPECT_EQ(r.duplicates, 0u);
}

TEST(Integration, ConcurrentIngestAndReads) {
    SentinelService s(":memory:");
    std::atomic<bool> done{false};
    std::thread reader([&] {
        while (!done) {
            s.store().stats();
            s.store().alerts();
        }
    });
    std::vector<std::thread> writers;
    for (unsigned t = 0; t < 4; ++t)
        writers.emplace_back([&s, t] { s.ingest_events(generate_scenario(Scenario::Normal, 600, t + 1)); });
    for (auto& w : writers) w.join();
    done = true;
    reader.join();
    EXPECT_EQ(s.store().stats().events, 2400);
}

TEST(Integration, BackgroundPollingStartsAndStops) {
    TempDir dir;
    SentinelService s(dir.file("s.db"));
    auto me = admin(s);
    write(dir.file("a.log"), "2025-03-04T10:00:00Z h sshd[1]: Failed password for a from 10.0.0.9 port 1 ssh2\n");
    s.add_collector(me, {"file", dir.file("a.log")});
    s.start(20);
    for (int i = 0; i < 200 && s.store().stats().events == 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    s.stop();
    EXPECT_EQ(s.store().stats().events, 1);
}

TEST(Integration, ShippedSampleFilesLoadCleanly) {
    SentinelService s(":memory:");
    auto me = admin(s);
    const std::string root = SENTINEL_SOURCE_DIR;
    std::ifstream in(root + "/data/sample_iocs/sample_iocs.csv");
    std::vector<std::string> errors;
    EXPECT_GT(s.import_indicators(me, std::string(std::istreambuf_iterator<char>(in), {}), errors), 0);
    EXPECT_TRUE(errors.empty());
    const auto r = s.import_file(me, root + "/data/sample_logs/auth_sample.log");
    EXPECT_GT(r.stored, 0u);
    EXPECT_EQ(r.rejected, 0u);
    EXPECT_GT(r.alerts, 0u);
    s.load_rules_file(me, root + "/config/detection_rules/default.json");
    EXPECT_EQ(s.store().rules().size(), 10u);
}

#ifndef _WIN32
TEST(Integration, JournalCollectorReadsAndResumesByCursor) {
    TempDir dir;
    // A stand-in journalctl, so the test never reads the machine's real journal.
    write(dir.file("journalctl"),
          "#!/bin/sh\ncase \"$*\" in *--after-cursor*) exit 0;; esac\n"
          "echo '{\"__CURSOR\":\"s=ab;i=1\",\"__REALTIME_TIMESTAMP\":\"1741082400000000\",\"_HOSTNAME\":\"h\","
          "\"SYSLOG_IDENTIFIER\":\"sshd\",\"MESSAGE\":\"Failed password for a from 10.0.0.9 port 1 ssh2\"}'\n");
    std::filesystem::permissions(dir.file("journalctl"), std::filesystem::perms::owner_all);
    const std::string old_path = std::getenv("PATH");
    setenv("PATH", (dir.path.string() + ":" + old_path).c_str(), 1);
    JournalCollector c;
    const auto first = c.poll(10);
    const auto second = c.poll(10);
    JournalCollector hostile("x'; touch pwned; '");
    setenv("PATH", old_path.c_str(), 1);
    ASSERT_EQ(first.size(), 1u);
    EXPECT_EQ(c.checkpoint(), "s=ab;i=1");
    EXPECT_TRUE(second.empty());
    EXPECT_EQ(c.status().state, "ok");
    EXPECT_EQ(hostile.checkpoint(), "") << "unsafe cursors are discarded";
    SentinelService s(":memory:");
    EXPECT_EQ(s.ingest_records("journal", first).stored, 1u);
}
#endif
