#include <algorithm>
#include <cmath>
#include <limits>
#include <numeric>
#include <random>
#include <stdexcept>

#include "sentinel/ml/anomaly.hpp"

namespace sentinel {
namespace {

/// Average path length of an unsuccessful binary-search-tree lookup.
double c_factor(int n) {
    if (n <= 1) return 0;
    if (n == 2) return 1;
    const double harmonic = std::log(n - 1.0) + 0.5772156649015329;
    return 2.0 * harmonic - 2.0 * (n - 1.0) / n;
}

void check_rows(const Matrix& rows) {
    if (rows.empty() || rows.front().empty()) throw std::invalid_argument("no training data");
    for (const auto& r : rows) {
        if (r.size() != rows.front().size()) throw std::invalid_argument("rows have different widths");
        for (double v : r)
            if (!std::isfinite(v)) throw std::invalid_argument("feature values must be finite");
    }
}

}  // namespace

void IsolationForest::fit(const Matrix& rows, int trees, int sample_size, unsigned seed) {
    check_rows(rows);
    if (trees < 1 || sample_size < 2 || rows.size() < 2) throw std::invalid_argument("need at least 2 rows");
    std::mt19937 rng(seed);
    features_ = rows.front().size();
    sample_size_ = static_cast<int>(std::min<std::size_t>(rows.size(), static_cast<std::size_t>(sample_size)));
    const int limit = static_cast<int>(std::ceil(std::log2(sample_size_)));
    std::vector<int> all(rows.size());
    std::iota(all.begin(), all.end(), 0);
    trees_.clear();

    for (int t = 0; t < trees; ++t) {
        std::shuffle(all.begin(), all.end(), rng);
        std::vector<Node> nodes;
        const auto build = [&](auto&& self, std::vector<int> ids, int depth) -> int {
            const int index = static_cast<int>(nodes.size());
            nodes.push_back({});
            nodes[static_cast<std::size_t>(index)].size = static_cast<int>(ids.size());
            if (depth >= limit || ids.size() <= 1) return index;
            std::vector<int> varying;
            std::vector<std::pair<double, double>> range(features_);
            for (std::size_t f = 0; f < features_; ++f) {
                double lo = std::numeric_limits<double>::max(), hi = std::numeric_limits<double>::lowest();
                for (int i : ids) {
                    lo = std::min(lo, rows[static_cast<std::size_t>(i)][f]);
                    hi = std::max(hi, rows[static_cast<std::size_t>(i)][f]);
                }
                range[f] = {lo, hi};
                if (hi > lo) varying.push_back(static_cast<int>(f));
            }
            if (varying.empty()) return index;
            const int feature = varying[std::uniform_int_distribution<std::size_t>(0, varying.size() - 1)(rng)];
            const auto [lo, hi] = range[static_cast<std::size_t>(feature)];
            const double split = std::uniform_real_distribution<double>(lo, hi)(rng);
            std::vector<int> left, right;
            for (int i : ids)
                (rows[static_cast<std::size_t>(i)][static_cast<std::size_t>(feature)] <= split ? left : right).push_back(i);
            if (left.empty() || right.empty()) return index;
            const int l = self(self, std::move(left), depth + 1);
            const int r = self(self, std::move(right), depth + 1);
            Node& node = nodes[static_cast<std::size_t>(index)];
            node.feature = feature;
            node.split = split;
            node.left = l;
            node.right = r;
            return index;
        };
        build(build, std::vector<int>(all.begin(), all.begin() + sample_size_), 0);
        trees_.push_back(std::move(nodes));
    }
}

double IsolationForest::score(const std::vector<double>& row) const {
    if (trees_.empty()) throw std::logic_error("model is not fitted");
    if (row.size() != features_) throw std::invalid_argument("feature count does not match the model");
    double total = 0;
    for (const auto& tree : trees_) {
        std::size_t i = 0;
        int depth = 0;
        while (tree[i].feature >= 0) {
            i = static_cast<std::size_t>(row[static_cast<std::size_t>(tree[i].feature)] <= tree[i].split ? tree[i].left
                                                                                                        : tree[i].right);
            ++depth;
        }
        total += depth + c_factor(tree[i].size);
    }
    const double norm = c_factor(sample_size_);
    return norm > 0 ? std::pow(2.0, -(total / static_cast<double>(trees_.size())) / norm) : 0.5;
}

nlohmann::json IsolationForest::to_json() const {
    nlohmann::json trees = nlohmann::json::array();
    for (const auto& tree : trees_) {
        nlohmann::json nodes = nlohmann::json::array();
        for (const auto& n : tree) nodes.push_back({n.feature, n.split, n.left, n.right, n.size});
        trees.push_back(std::move(nodes));
    }
    return {{"sample_size", sample_size_}, {"features", features_}, {"trees", std::move(trees)}};
}

IsolationForest IsolationForest::from_json(const nlohmann::json& j) {
    IsolationForest f;
    f.sample_size_ = j.at("sample_size").get<int>();
    f.features_ = j.at("features").get<std::size_t>();
    for (const auto& tree : j.at("trees")) {
        std::vector<Node> nodes;
        for (const auto& n : tree)
            nodes.push_back({n.at(0).get<int>(), n.at(1).get<double>(), n.at(2).get<int>(), n.at(3).get<int>(), n.at(4).get<int>()});
        const int count = static_cast<int>(nodes.size());
        if (count == 0) throw std::invalid_argument("empty tree");
        for (int i = 0; i < count; ++i) {
            const Node& n = nodes[static_cast<std::size_t>(i)];
            // Children must come after their parent, which rules out cycles.
            if (n.feature >= 0 && (n.feature >= static_cast<int>(f.features_) || n.left <= i || n.right <= i ||
                                   n.left >= count || n.right >= count))
                throw std::invalid_argument("corrupt tree");
        }
        f.trees_.push_back(std::move(nodes));
    }
    return f;
}

KMeansResult kmeans(const Matrix& rows, int k, unsigned seed, int iterations) {
    check_rows(rows);
    if (k < 1 || static_cast<std::size_t>(k) > rows.size()) throw std::invalid_argument("k out of range");
    const std::size_t n = rows.size(), width = rows.front().size();
    Matrix z = rows;
    for (std::size_t f = 0; f < width; ++f) {
        double mean = 0, var = 0;
        for (const auto& r : rows) mean += r[f] / static_cast<double>(n);
        for (const auto& r : rows) var += (r[f] - mean) * (r[f] - mean) / static_cast<double>(n);
        const double sd = var > 0 ? std::sqrt(var) : 1.0;
        for (auto& r : z) r[f] = (r[f] - mean) / sd;
    }
    const auto dist = [width](const std::vector<double>& a, const std::vector<double>& b) {
        double d = 0;
        for (std::size_t f = 0; f < width; ++f) d += (a[f] - b[f]) * (a[f] - b[f]);
        return d;
    };
    std::mt19937 rng(seed);
    KMeansResult out;
    out.centroids.push_back(z[std::uniform_int_distribution<std::size_t>(0, n - 1)(rng)]);
    while (out.centroids.size() < static_cast<std::size_t>(k)) {
        std::vector<double> weight(n);
        for (std::size_t i = 0; i < n; ++i) {
            double best = std::numeric_limits<double>::max();
            for (const auto& c : out.centroids) best = std::min(best, dist(z[i], c));
            weight[i] = best;
        }
        const bool any = std::any_of(weight.begin(), weight.end(), [](double w) { return w > 0; });
        const std::size_t next = any ? std::discrete_distribution<std::size_t>(weight.begin(), weight.end())(rng) : 0;
        out.centroids.push_back(z[next]);
    }
    out.assignment.assign(n, -1);
    for (int it = 0; it < iterations; ++it) {
        bool moved = false;
        out.inertia = 0;
        for (std::size_t i = 0; i < n; ++i) {
            int best = 0;
            double bd = std::numeric_limits<double>::max();
            for (int c = 0; c < k; ++c) {
                const double d = dist(z[i], out.centroids[static_cast<std::size_t>(c)]);
                if (d < bd) { bd = d; best = c; }
            }
            moved |= out.assignment[i] != best;
            out.assignment[i] = best;
            out.inertia += bd;
        }
        if (!moved) break;
        for (int c = 0; c < k; ++c) {
            std::vector<double> sum(width, 0);
            int count = 0;
            for (std::size_t i = 0; i < n; ++i)
                if (out.assignment[i] == c) {
                    ++count;
                    for (std::size_t f = 0; f < width; ++f) sum[f] += z[i][f];
                }
            if (!count) continue;
            for (double& v : sum) v /= count;
            out.centroids[static_cast<std::size_t>(c)] = std::move(sum);
        }
    }
    return out;
}

}  // namespace sentinel
