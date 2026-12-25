#include "dynamic_trust_calc.hpp"
#include <algorithm>
#include <cmath>

namespace sentinel::modules::ztna {

namespace {
constexpr size_t kMaxDeviceProfiles = 4096;
} // namespace

uint32_t DynamicTrustCalculator::evaluate_trust(const std::string& device_id, float observed_risk) {
    if (device_id.empty()) {
        return 0;
    }

    std::lock_guard<std::mutex> lock(trust_mutex_);
    if (profiles_.size() >= kMaxDeviceProfiles && profiles_.find(device_id) == profiles_.end()) {
        // Evict the oldest entry to keep memory strictly bounded.
        auto oldest = profiles_.begin();
        for (auto it = profiles_.begin(); it != profiles_.end(); ++it) {
            if (it->second.last_updated < oldest->second.last_updated) {
                oldest = it;
            }
        }
        profiles_.erase(oldest);
    }

    auto now = std::chrono::system_clock::now();
    auto& p = profiles_[device_id];
    p.device_id = device_id;
    p.last_updated = now;

    // Fail closed on NaN/Inf observed risk rather than allowing trust recovery.
    if (!std::isfinite(observed_risk)) {
        p.anomaly_count += 3;
        p.trust_score = 0;
        return p.trust_score;
    }

    // Decay trust score based on observed risk factor.
    if (observed_risk > 0.80f) {
        p.anomaly_count += 3;
        p.trust_score = (p.trust_score >= 40) ? (p.trust_score - 40) : 0;
    } else if (observed_risk > 0.50f) {
        p.anomaly_count += 1;
        p.trust_score = (p.trust_score >= 15) ? (p.trust_score - 15) : 0;
    } else {
        // Slow recovery of trust on clean telemetry.
        if (p.trust_score < 100) {
            p.trust_score += 1;
        }
    }

    return p.trust_score;
}

uint32_t DynamicTrustCalculator::get_score(const std::string& device_id) {
    std::lock_guard<std::mutex> lock(trust_mutex_);
    auto it = profiles_.find(device_id);
    if (it != profiles_.end()) {
        return it->second.trust_score;
    }
    return 100; // Default new device baseline
}

} // namespace sentinel::modules::ztna