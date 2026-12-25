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

bool is_tactical_event(const std::string& d) {
    return d.find("Link16") != std::string::npos ||
           d.find("STANAG") != std::string::npos ||
           d.find("4586") != std::string::npos ||
           d.find("J-Series") != std::string::npos;
}

bool has_link16_threat(const std::string& d) {
    return d.find("REPLAY") != std::string::npos ||
           d.find("SPOOF") != std::string::npos ||
           d.find("AUTH_FAIL") != std::string::npos ||
           d.find("J_SERIES_ERR") != std::string::npos;
}

} // namespace

class STANAGLink16Plugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "STANAG4586_Link16_DataLink_Inspector"; }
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
        std::cout << "[STANAG/Link16] Active (thr=" << threshold_
                  << "; wire-rate dissection delegated to ccsds-guard)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (!is_tactical_event(event.description)) return;

        bool non_finite = !std::isfinite(event.anomaly_score);
        for (float v : event.features) {
            if (!std::isfinite(v)) {
                non_finite = true;
                break;
            }
        }

        const bool risk = has_link16_threat(event.description);
        if (!non_finite && !risk && event.anomaly_score <= threshold_) return;

        uint64_t hits = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (hits_by_ip_.size() >= kMaxTrackedSources &&
                hits_by_ip_.find(event.source_ip) == hits_by_ip_.end()) {
                hits_by_ip_.clear();
            }
            hits = ++hits_by_ip_[event.source_ip];
        }

        event.anomaly_score = std::max(event.anomaly_score, 0.96f);
        event.level = blackbox::ThreatLevel::Critical;
        if (event.description.find("Link16 Alert") == std::string::npos) {
            event.description += non_finite
                                     ? " [Link16 Alert: Non-Finite Telemetry]"
                                     : " [Link16 Alert: Tactical Integrity Violation]";
        }
        std::cout << "[Link16 Alert] Event #" << event.event_id
                  << " src=" << event.source_ip << " hits=" << hits << std::endl;
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        hits_by_ip_.clear();
        std::cout << "[STANAG/Link16] Shut down." << std::endl;
    }

private:
    std::mutex mutex_;
    float threshold_{0.80f};
    std::unordered_map<std::string, uint64_t> hits_by_ip_;
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new STANAGLink16Plugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}