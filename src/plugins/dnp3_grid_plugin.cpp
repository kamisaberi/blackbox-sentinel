#include "sentinel/plugin.hpp"

#include <cmath>
#include <cstdint>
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

bool has_grid_cmd_indicator(const std::string& d) {
    return d.find("DIRECT_OPERATE") != std::string::npos ||
           d.find("COLD_RESTART") != std::string::npos ||
           d.find("BREAKER_TRIP") != std::string::npos ||
           d.find("COT=6") != std::string::npos ||
           d.find("SINGLE_CMD") != std::string::npos;
}

} // namespace

class DNP3GridInspectorPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "DNP3_IEC104_Grid_Inspector"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::ProtocolInspector;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        threshold_ = 0.80f;
        hits_by_ip_.clear();
        float cfg_thr = 0.80f;
        if (extract_json_float(config_json, "threshold", cfg_thr) && cfg_thr >= 0.0f && cfg_thr <= 1.0f) {
            threshold_ = cfg_thr;
        }
        std::cout << "[Grid Inspector] Active (Ports 20000/2404, thr=" << threshold_
                  << "; wire-rate dissection delegated to ics-guard)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.port != 20000 && event.port != 2404) return;

        bool non_finite = !std::isfinite(event.anomaly_score);
        for (float v : event.features) {
            if (!std::isfinite(v)) {
                non_finite = true;
                break;
            }
        }

        const bool cmd_hit = has_grid_cmd_indicator(event.description);
        if (!non_finite && !cmd_hit && event.anomaly_score <= threshold_) return;

        uint64_t hits = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (hits_by_ip_.size() >= kMaxTrackedSources &&
                hits_by_ip_.find(event.source_ip) == hits_by_ip_.end()) {
                hits_by_ip_.clear();
            }
            hits = ++hits_by_ip_[event.source_ip];
        }

        event.anomaly_score = 0.99f;
        event.level = blackbox::ThreatLevel::Critical;
        if (event.description.find("Grid Alert") == std::string::npos) {
            event.description += non_finite
                                     ? " [Grid Alert: Non-Finite Telemetry]"
                                     : " [Grid Alert: High-Risk Substation Command]";
        }
        std::cout << "[Grid Alert] Event #" << event.event_id
                  << " port=" << event.port << " src=" << event.source_ip
                  << " hits=" << hits << std::endl;
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        hits_by_ip_.clear();
        std::cout << "[Grid Inspector] Shut down." << std::endl;
    }

private:
    std::mutex mutex_;
    float threshold_{0.80f};
    std::unordered_map<std::string, uint64_t> hits_by_ip_;
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new DNP3GridInspectorPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}