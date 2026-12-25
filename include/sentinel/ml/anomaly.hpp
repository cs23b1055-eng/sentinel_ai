#pragma once
#include <nlohmann/json.hpp>

#include <string>
#include <vector>

#include "sentinel/detection/engine.hpp"

namespace sentinel {

using Matrix = std::vector<std::vector<double>>;

/// Isolation Forest (Liu, Ting and Zhou, 2008). Scores are in (0,1); higher is more isolated.
class IsolationForest {
public:
    void fit(const Matrix& rows, int trees = 100, int sample_size = 256, unsigned seed = 42);
    double score(const std::vector<double>& row) const;
    bool fitted() const { return !trees_.empty(); }
    nlohmann::json to_json() const;
    static IsolationForest from_json(const nlohmann::json& j);  ///< throws on malformed input

private:
    struct Node {
        int feature = -1;  ///< -1 marks a leaf
        double split = 0;
        int left = -1, right = -1;
        int size = 0;
    };
    std::vector<std::vector<Node>> trees_;
    int sample_size_ = 0;
    std::size_t features_ = 0;
};

struct KMeansResult {
    Matrix centroids;  ///< in standardised space
    std::vector<int> assignment;
    double inertia = 0;
};
/// Lloyd's algorithm with k-means++ seeding, on z-scored copies of the rows.
KMeansResult kmeans(const Matrix& rows, int k, unsigned seed = 42, int iterations = 50);

/// Small CART classifier (Gini impurity). Its splits read as plain rules.
class DecisionTree {
public:
    void fit(const Matrix& rows, const std::vector<bool>& labels, int max_depth = 4, int min_leaf = 2);
    /// Fraction of positive training rows in the leaf the row falls into.
    double probability(const std::vector<double>& row) const;
    std::string describe(const std::vector<std::string>& names) const;
    bool fitted() const { return !nodes_.empty(); }

private:
    struct Node {
        int feature = -1;
        double split = 0, positive = 0;
        int left = -1, right = -1, size = 0;
    };
    std::vector<Node> nodes_;
};

/// Behaviour of one source (address, else user, else host) over one hour.
struct FeatureVector {
    std::string entity;
    TimeMs bucket = 0;
    std::vector<double> values;
    std::vector<std::string> event_ids;
    bool synthetic = false;
};
const std::vector<std::string>& feature_names();
std::vector<FeatureVector> extract_features(const std::vector<Event>& events);

struct Evaluation {
    int true_positive = 0, false_positive = 0, true_negative = 0, false_negative = 0;
    double precision = 0, recall = 0, f1 = 0, false_positive_rate = 0;
};
Evaluation evaluate(const std::vector<double>& scores, const std::vector<bool>& labels, double threshold);
nlohmann::json to_json(const Evaluation& e);

struct AnomalyModel {
    IsolationForest forest;
    double threshold = 0.6;
    int training_rows = 0;
    std::vector<double> training_max;  ///< largest raw value of each feature seen in training

    /// Names the features far above anything seen in training. Isolation trees only split
    /// inside the training range, so on their own they understate such values.
    std::vector<std::string> out_of_range(const FeatureVector& row) const;

    /// Threshold is the score above which `contamination` of the training rows fall (floor 0.55).
    static AnomalyModel train(const std::vector<FeatureVector>& rows, double contamination = 0.02, unsigned seed = 42);
    std::vector<Detection> detect(const std::vector<FeatureVector>& rows, std::int64_t version) const;
    std::string serialize() const;
    static AnomalyModel deserialize(const std::string& text);
};

/// Trains on one synthetic data set and scores a differently seeded one with labelled attacks.
/// This checks the pipeline; it says nothing about accuracy on real traffic.
Evaluation evaluate_on_synthetic(unsigned seed = 7);

}  // namespace sentinel
