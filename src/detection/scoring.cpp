#include <algorithm>
#include <cmath>

#include "sentinel/detection/engine.hpp"

namespace sentinel {

int compute_score(const ScoreInput& in) {
    double score = in.base;
    if (in.threshold > 0 && in.count > in.threshold)
        score += std::min(15.0, 5.0 * std::log2(static_cast<double>(in.count) / in.threshold));
    score += std::min(10, 5 * std::max(0, in.affected_assets - 1));
    if (in.ioc_confidence >= 0) score += in.ioc_confidence / 5.0;
    score += std::min(10, 5 * in.correlated_rules);
    if (in.prior_alerts > 0) score += 5;
    return std::clamp(static_cast<int>(std::lround(score)), 0, 100);
}

}  // namespace sentinel
