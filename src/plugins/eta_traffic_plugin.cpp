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

bool extract_json_uint16(const std::string& json, const std::string& key, uint16_t& out) {
    const std::string needle = "\"" + key + "\"";
    const size_t kpos = json.find(needle);
    if (kpos == std::string::npos) return false;
    const size_t colon = json.find(':', kpos + needle.size());
    if (colon == std::string::npos) return false;
    const size_t start = json.find_first_of("0123456789", colon + 1);
    if (start == std::string::npos) return false;
    char* endp = nullptr;
    const unsigned long val = std::strtoul(json.c_str() + start, &endp, 10);
    if (endp == json.c_str() + start || val == 0 || val > 65535UL) return false;
    out = static_cast<uint16_t>(val);
    return true;
}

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

bool has_eta_risk(const std::string& d) {
    return d.find("TLS1.0") != std::string::npos ||
           d.find("SSL3") != std::string::npos ||
           d.find("SELF_SIGNED") != std::string::npos ||
           d.find("JA3_C2") != std::string::npos ||
           d.find("BEACON") != std::string::npos;
}

} // namespace

class ETATrafficPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "Encrypted_Traffic_Analysis_ETA"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::ProtocolInspector;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        target_port_ = 443;
        threshold_ = 0.80f;
        hits_by_ip_.clear();

        uint16_t cfg_port = 443;
        if (extract_json_uint16(config_json, "port", cfg_port)) target_port_ = cfg_port;
        float cfg_thr = 0.80f;
        if (extract_json_float(config_json, "threshold", cfg_thr) && cfg_thr >= 0.0f && cfg_thr <= 1.0f) {
            threshold_ = cfg_thr;
        }
        std::cout << "[ETA Analysis] Active (Port " << target_port_
                  << ", thr=" << threshold_
                  << "; wire-rate dissection delegated to net-guard)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.port != target_port_ &&
            event.description.find("ja3=") == std::string::npos &&
            event.description.find("sni=") == std::string::npos) {
            return;
        }

        bool non_finite = !std::isfinite(event.anomaly_score);
        for (float v : event.features) {
            if (!std::isfinite(v)) {
                non_finite = true;
                break;
            }
        }

        const bool risk = has_eta_risk(event.description);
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

        event.anomaly_score = std::max(event.anomaly_score, 0.90f);
        event.level = blackbox::ThreatLevel::Critical;
        if (event.description.find("ETA Alert") == std::string::npos) {
            event.description += non_finite
                                     ? " [ETA Alert: Non-Finite Flow Metrics]"
                                     : " [ETA Alert: Suspicious Encrypted Flow]";
        }
        std::cout << "[ETA Alert] Event #" << event.event_id
                  << " src=" << event.source_ip << " hits=" << hits << std::endl;
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        hits_by_ip_.clear();
        std::cout << "[ETA Analysis] Shut down." << std::endl;
    }

private:
    std::mutex mutex_;
    uint16_t target_port_{443};
    float threshold_{0.80f};
    std::unordered_map<std::string, uint64_t> hits_by_ip_;
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new ETATrafficPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}