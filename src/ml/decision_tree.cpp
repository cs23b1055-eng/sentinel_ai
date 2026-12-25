#include <algorithm>
#include <cstdio>
#include <numeric>
#include <stdexcept>

#include "sentinel/ml/anomaly.hpp"

namespace sentinel {

void DecisionTree::fit(const Matrix& rows, const std::vector<bool>& labels, int max_depth, int min_leaf) {
    if (rows.empty() || rows.size() != labels.size() || rows.front().empty())
        throw std::invalid_argument("rows and labels must be non-empty and the same length");
    nodes_.clear();
    const std::size_t width = rows.front().size();
    for (const auto& r : rows)
        if (r.size() != width) throw std::invalid_argument("rows have different widths");
    const auto gini = [](double positives, double n) {
        const double p = positives / n;
        return 2 * p * (1 - p);
    };
    const auto build = [&](auto&& self, std::vector<std::size_t> ids, int depth) -> int {
        const int index = static_cast<int>(nodes_.size());
        nodes_.push_back({});
        double positives = 0;
        for (auto i : ids) positives += labels[i];
        const double n = static_cast<double>(ids.size());
        nodes_.back().positive = positives / n;
        nodes_.back().size = static_cast<int>(ids.size());
        if (depth >= max_depth || positives == 0 || positives == n) return index;
        double best = gini(positives, n) - 1e-9, split = 0;
        int feature = -1;
        for (std::size_t f = 0; f < width; ++f) {
            std::sort(ids.begin(), ids.end(), [&](auto a, auto b) { return rows[a][f] < rows[b][f]; });
            double left_positives = 0;
            for (std::size_t k = 0; k + 1 < ids.size(); ++k) {
                left_positives += labels[ids[k]];
                const double nl = static_cast<double>(k + 1), nr = n - nl;
                if (rows[ids[k]][f] == rows[ids[k + 1]][f] || nl < min_leaf || nr < min_leaf) continue;
                const double score = (nl * gini(left_positives, nl) + nr * gini(positives - left_positives, nr)) / n;
                if (score < best) {
                    best = score;
                    feature = static_cast<int>(f);
                    split = (rows[ids[k]][f] + rows[ids[k + 1]][f]) / 2;
                }
            }
        }
        if (feature < 0) return index;
        std::vector<std::size_t> left, right;
        for (auto i : ids) (rows[i][static_cast<std::size_t>(feature)] <= split ? left : right).push_back(i);
        const int l = self(self, std::move(left), depth + 1);
        const int r = self(self, std::move(right), depth + 1);
        Node& node = nodes_[static_cast<std::size_t>(index)];
        node.feature = feature;
        node.split = split;
        node.left = l;
        node.right = r;
        return index;
    };
    std::vector<std::size_t> all(rows.size());
    std::iota(all.begin(), all.end(), 0);
    build(build, std::move(all), 0);
}

double DecisionTree::probability(const std::vector<double>& row) const {
    if (nodes_.empty()) throw std::logic_error("tree is not fitted");
    std::size_t i = 0;
    while (nodes_[i].feature >= 0)
        i = static_cast<std::size_t>(row.at(static_cast<std::size_t>(nodes_[i].feature)) <= nodes_[i].split ? nodes_[i].left
                                                                                                           : nodes_[i].right);
    return nodes_[i].positive;
}

std::string DecisionTree::describe(const std::vector<std::string>& names) const {
    std::string out;
    const auto walk = [&](auto&& self, std::size_t i, int depth) -> void {
        const Node& n = nodes_[i];
        const std::string pad(static_cast<std::size_t>(depth) * 2, ' ');
        char text[96];
        if (n.feature < 0) {
            std::snprintf(text, sizeof text, "-> %.0f%% suspicious (%d rows)\n", n.positive * 100, n.size);
            out += pad + text;
            return;
        }
        std::snprintf(text, sizeof text, " <= %.2f\n", n.split);
        const std::string name = names.at(static_cast<std::size_t>(n.feature));
        out += pad + "if " + name + text;
        self(self, static_cast<std::size_t>(n.left), depth + 1);
        out += pad + "else\n";
        self(self, static_cast<std::size_t>(n.right), depth + 1);
    };
    if (!nodes_.empty()) walk(walk, 0, 0);
    return out;
}

}  // namespace sentinel
