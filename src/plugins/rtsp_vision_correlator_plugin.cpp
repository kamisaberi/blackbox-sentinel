#include "sentinel/plugin.hpp"

#include <cmath>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <string>
#include <unordered_map>

namespace {

constexpr size_t kMaxTrackedSources = 4096;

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

bool has_perimeter_indicator(const std::string& d) {
    return d.find("INTRUSION") != std::string::npos ||
           d.find("BREACH") != std::string::npos ||
           d.find("RESTRICTED_ZONE") != std::string::npos ||
           d.find("UNAUTHORIZED") != std::string::npos ||
           d.find("WEAPON") != std::string::npos;
}

} // namespace

class RTSPVisionCorrelatorPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "RTSP_Vision_Perimeter_Correlator"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::PhysicalSecurity;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        threshold_ = 0.75f;
        hits_by_ip_.clear();
        float cfg_thr = 0.75f;
        if (extract_json_float(config_json, "threshold", cfg_thr) && cfg_thr >= 0.0f && cfg_thr <= 1.0f) {
            threshold_ = cfg_thr;
        }
        std::cout << "[Vision Correlator] Active (thr=" << threshold_
                  << "; wire-rate frame guard delegated to vision-guard)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.type != blackbox::EventType::VisionCamera) return;

        bool non_finite = !std::isfinite(event.anomaly_score);
        for (float v : event.features) {
            if (!std::isfinite(v)) {
                non_finite = true;
                break;
            }
        }

        const bool zone_hit = has_perimeter_indicator(event.description);
        if (!non_finite && !zone_hit && event.anomaly_score <= threshold_) return;

        uint64_t hits = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (hits_by_ip_.size() >= kMaxTrackedSources &&
                hits_by_ip_.find(event.source_ip) == hits_by_ip_.end()) {
                hits_by_ip_.clear();
            }
            hits = ++hits_by_ip_[event.source_ip];
        }

        event.anomaly_score = std::max(event.anomaly_score, 0.92f);
        event.level = blackbox::ThreatLevel::Critical;
        if (event.description.find("Vision Alert") == std::string::npos) {
            event.description += non_finite
                                     ? " [Vision Alert: Non-Finite Detection Score]"
                                     : " [Vision Alert: Perimeter Breach Correlated]";
        }
        std::cout << "[Vision Alert] Event #" << event.event_id
                  << " src=" << event.source_ip << " hits=" << hits << std::endl;
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        hits_by_ip_.clear();
        std::cout << "[Vision Correlator] Shut down." << std::endl;
    }

private:
    std::mutex mutex_;
    float threshold_{0.75f};
    std::unordered_map<std::string, uint64_t> hits_by_ip_;
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new RTSPVisionCorrelatorPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}