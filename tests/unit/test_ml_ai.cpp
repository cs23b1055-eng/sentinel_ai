#include <random>

#include "../test_support.hpp"

using namespace sentinel;
using namespace testing_support;

TEST(IsolationForest, IsolatesOutliersAndRoundTrips) {
    std::mt19937 rng(1);
    std::normal_distribution<double> n(0, 1);
    Matrix rows;
    for (int i = 0; i < 500; ++i) rows.push_back({n(rng), n(rng)});
    IsolationForest f;
    f.fit(rows);
    EXPECT_GT(f.score({9, 9}), 0.65);
    EXPECT_LT(f.score({0, 0}), 0.5);
    const auto copy = IsolationForest::from_json(f.to_json());
    EXPECT_DOUBLE_EQ(copy.score({3, 1}), f.score({3, 1}));
    EXPECT_THROW(f.score({1}), std::invalid_argument);
}

TEST(IsolationForest, RejectsBadInputAndCorruptModels) {
    IsolationForest f;
    EXPECT_THROW(f.fit({}), std::invalid_argument);
    EXPECT_THROW(f.fit({{1.0}, {std::nan("")}}), std::invalid_argument);
    const auto cycle = nlohmann::json::parse(R"({"sample_size":4,"features":1,"trees":[[[0,1.0,0,0,4]]]})");
    EXPECT_THROW(IsolationForest::from_json(cycle), std::invalid_argument);
}

TEST(KMeans, SeparatesTwoClusters) {
    Matrix rows;
    for (int i = 0; i < 20; ++i) rows.push_back({i % 2 ? 100.0 + i : 1.0 + i * 0.1, 0});
    const auto r = kmeans(rows, 2);
    for (std::size_t i = 2; i < rows.size(); ++i) EXPECT_EQ(r.assignment[i], r.assignment[i % 2]);
    EXPECT_NE(r.assignment[0], r.assignment[1]);
    EXPECT_THROW(kmeans(rows, 0), std::invalid_argument);
}

TEST(Anomaly, FeaturesAndMetrics) {
    const auto f = extract_features({make_event("login_failure", 0), make_event("login_failure", 1), make_event("login_success", 2)});
    ASSERT_EQ(f.size(), 1u);
    EXPECT_EQ(f[0].values[0], 2);
    EXPECT_EQ(f[0].values[1], 1);
    ASSERT_EQ(f[0].values.size(), feature_names().size());
    const auto e = evaluate({0.9, 0.9, 0.1, 0.1}, {true, false, true, false}, 0.5);
    EXPECT_DOUBLE_EQ(e.precision, 0.5);
    EXPECT_DOUBLE_EQ(e.recall, 0.5);
    EXPECT_DOUBLE_EQ(e.false_positive_rate, 0.5);
    EXPECT_THROW(AnomalyModel::train(f), std::invalid_argument);
}

TEST(Anomaly, SyntheticPipelineFindsInjectedAttacks) {
    const auto e = evaluate_on_synthetic();
    EXPECT_GE(e.recall, 0.6);
    EXPECT_LE(e.false_positive_rate, 0.15);
}

namespace {
Alert sample_alert() {
    Alert a;
    a.id = "alr-1";
    a.rule_name = "Brute force";
    a.explanation = "Many failures.";
    a.steps = {"Check the account."};
    return a;
}
}  // namespace

TEST(Ai, ObservationsWithoutRealEvidenceAreRemoved) {
    const auto ev = build_evidence(sample_alert(), {make_event("login_failure", 0)});
    const std::string id = ev.ids.front();
    const auto a = parse_analysis("Here you go: {\"summary\":\"s\",\"observations\":[{\"text\":\"real\",\"evidence_ids\":[\"" + id +
                                      "\"]},{\"text\":\"invented\",\"evidence_ids\":[\"evt-999\"]}],\"hypotheses\":[],\"recommendations\":[\"r\"],\"limitations\":\"l\"}",
                                  ev);
    ASSERT_EQ(a.observations.size(), 1u);
    EXPECT_EQ(a.rejected_observations, 1);
    EXPECT_NE(render_text(a).find("AI-GENERATED"), std::string::npos);
    EXPECT_THROW(parse_analysis("I cannot help", ev), std::runtime_error);
    EXPECT_THROW(parse_analysis("{\"summary\":3}", ev), std::runtime_error);
}

TEST(Ai, ProviderRequestsAndResponses) {
    AiConfig cfg{"anthropic", "", "", true};
    const auto r = build_request(cfg, "sys", "user", "test-key");
    EXPECT_EQ(r.url, "https://api.anthropic.com/v1/messages");
    EXPECT_EQ(r.headers.at("x-api-key"), "test-key");
    const auto body = nlohmann::json::parse(r.body);
    EXPECT_EQ(body["model"], "claude-opus-5-5");
    EXPECT_EQ(body["output_config"]["format"]["type"], "json_schema");
    EXPECT_EQ(response_text(cfg, 200, R"({"stop_reason":"end_turn","content":[{"type":"thinking","thinking":""},{"type":"text","text":"{}"}]})"), "{}");
    EXPECT_THROW(response_text(cfg, 200, R"({"stop_reason":"refusal","content":[]})"), std::runtime_error);
    EXPECT_THROW(response_text(cfg, 200, R"({"stop_reason":"max_tokens","content":[]})"), std::runtime_error);
    EXPECT_THROW(response_text(cfg, 500, "oops"), std::runtime_error);
    EXPECT_THROW(response_text({"ollama"}, 200, "{}"), std::runtime_error);
    EXPECT_THROW(build_request({"offline"}, "s", "u", ""), std::runtime_error);
}

TEST(Ai, OfflineExplainerCitesOnlyStoredEvents) {
    const std::vector<Event> events{make_event("login_failure", 0), make_event("login_failure", 5)};
    const auto a = offline_analysis(sample_alert(), events);
    EXPECT_FALSE(a.ai_generated);
    ASSERT_FALSE(a.observations.empty());
    for (const auto& o : a.observations)
        for (const auto& id : o.evidence_ids) EXPECT_TRUE(id == events[0].id || id == events[1].id);
}

TEST(DecisionTree, LearnsAReadableRule) {
    DecisionTree t;
    t.fit({{0, 1}, {1, 1}, {2, 1}, {20, 1}, {25, 1}, {30, 1}}, {false, false, false, true, true, true});
    EXPECT_EQ(t.probability({40, 1}), 1.0);
    EXPECT_EQ(t.probability({1, 1}), 0.0);
    EXPECT_NE(t.describe({"failed_logins", "events"}).find("if failed_logins <= 11.00"), std::string::npos);
    EXPECT_THROW(t.fit({{1}}, {}), std::invalid_argument);
    EXPECT_THROW(DecisionTree().probability({1}), std::logic_error);
}
