#include "sentinel/plugin.hpp"

#include <cmath>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <string>
#include <unordered_map>

namespace {

constexpr size_t kMaxTrackedEntities = 4096;

struct WelfordStats {
    size_t count{0};
    double mean{0.0};
    double m2{0.0};

    void update(double x) {
        ++count;
        const double delta = x - mean;
        mean += delta / static_cast<double>(count);
        const double delta2 = x - mean;
        m2 += delta * delta2;
    }

    double z_score(double x) const {
        if (count < 5) return 0.0;
        const double var = m2 / static_cast<double>(count - 1);
        const double sd = std::sqrt(var > 1e-9 ? var : 1e-9);
        return (x - mean) / sd;
    }
};

bool extract_json_float(const std::string& json, const std::string& key, float& out) {
    const std::string needle = "\"" + key + "\"";
    const size_t kpos = json.find(needle);
    if (kpos == std::string::npos) return false;
    const size_t colon = json.find(':', kpos + needle.size());
    if (colon == std::string::npos) return false;
    const size_t start = json.find_first_of("-0123456789.", colon + 1);
    if (start == std::string::npos) return false;
    char* endp = nullptr;
    const float val = std::strtof(json.c_str() + start, &endp);
    if (endp == json.c_str() + start || !std::isfinite(val)) return false;
    out = val;
    return true;
}

} // namespace

class UEBAAnalyticsPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "UEBA_User_Behavior_Analytics"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::ProtocolInspector;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        stats_by_source_.clear();
        threshold_ = 0.60f;
        z_threshold_ = 3.0f;

        float cfg_thr = 0.60f;
        if (extract_json_float(config_json, "threshold", cfg_thr) && cfg_thr >= 0.0f && cfg_thr <= 1.0f) {
            threshold_ = cfg_thr;
        }
        float cfg_z = 3.0f;
        if (extract_json_float(config_json, "z_threshold", cfg_z) && cfg_z >= 1.0f && cfg_z <= 12.0f) {
            z_threshold_ = cfg_z;
        }
        std::cout << "[UEBA Analytics] Active (threshold=" << threshold_
                  << ", z_threshold=" << z_threshold_ << ", Welford online baseline)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (!std::isfinite(event.anomaly_score)) {
            event.anomaly_score = 0.95f;
            event.level = blackbox::ThreatLevel::Critical;
            if (event.description.find("UEBA Alert: Non-Finite") == std::string::npos) {
                event.description += " [UEBA Alert: Non-Finite Score]";
            }
            return;
        }

        double z = 0.0;
        if (!event.source_ip.empty()) {
            std::lock_guard<std::mutex> lock(mutex_);
            if (stats_by_source_.size() >= kMaxTrackedEntities &&
                stats_by_source_.find(event.source_ip) == stats_by_source_.end()) {
                stats_by_source_.clear();
            }
            auto& st = stats_by_source_[event.source_ip];
            z = st.z_score(static_cast<double>(event.anomaly_score));
            st.update(static_cast<double>(event.anomaly_score));
        }

        if (event.anomaly_score > threshold_ || z >= static_cast<double>(z_threshold_)) {
            if (z >= static_cast<double>(z_threshold_)) {
                event.anomaly_score = std::max(event.anomaly_score, 0.85f);
                event.level = blackbox::ThreatLevel::Critical;
                if (event.description.find("UEBA Baseline Drift") == std::string::npos) {
                    event.description += " [UEBA Baseline Drift]";
                }
            }
            std::cout << "[UEBA Analytics] Behavioral anomaly flagged for " << event.source_ip
                      << " (score=" << event.anomaly_score << ", z=" << z << ")." << std::endl;
        }
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        stats_by_source_.clear();
        std::cout << "[UEBA Analytics] Shut down." << std::endl;
    }

private:
    std::mutex mutex_;
    float threshold_{0.60f};
    float z_threshold_{3.0f};
    std::unordered_map<std::string, WelfordStats> stats_by_source_;
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new UEBAAnalyticsPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}