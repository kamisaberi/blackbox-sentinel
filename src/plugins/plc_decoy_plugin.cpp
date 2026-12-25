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

bool contains_s7_command_indicator(const std::string& desc) {
    return desc.find("CPU_STOP") != std::string::npos ||
           desc.find("WRITE_VAR") != std::string::npos ||
           desc.find("PLC_RESET") != std::string::npos ||
           desc.find("S7COMM") != std::string::npos ||
           desc.find("COTP") != std::string::npos;
}

} // namespace

class PLCDecoyPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "Fake_SCADA_PLC_Decoy_Module"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::DeceptionTrap;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        decoy_port_ = 102;
        threshold_ = 0.70f;
        hits_by_ip_.clear();

        uint16_t cfg_port = 102;
        if (extract_json_uint16(config_json, "port", cfg_port)) {
            decoy_port_ = cfg_port;
        }
        float cfg_thr = 0.70f;
        if (extract_json_float(config_json, "threshold", cfg_thr) && cfg_thr >= 0.0f && cfg_thr <= 1.0f) {
            threshold_ = cfg_thr;
        }
        std::cout << "[PLC Decoy Trap] Active (Port " << decoy_port_
                  << ", threshold=" << threshold_ << ")." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        bool non_finite = !std::isfinite(event.anomaly_score);
        for (float v : event.features) {
            if (!std::isfinite(v)) {
                non_finite = true;
                break;
            }
        }

        const bool port_trigger = (event.port == decoy_port_) &&
                                  (non_finite || event.anomaly_score > threshold_ ||
                                   contains_s7_command_indicator(event.description));
        if (!port_trigger) return;

        uint64_t hits = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (hits_by_ip_.size() >= kMaxTrackedSources &&
                hits_by_ip_.find(event.source_ip) == hits_by_ip_.end()) {
                hits_by_ip_.clear();
            }
            hits = ++hits_by_ip_[event.source_ip];
        }

        event.anomaly_score = 1.00f;
        event.level = blackbox::ThreatLevel::Critical;
        if (event.description.find("PLC Decoy Hit") == std::string::npos) {
            event.description += " [PLC Decoy Hit #" + std::to_string(hits) + "]";
        }
        std::cout << "[PLC Decoy Trap] Source " << event.source_ip
                  << " engaged decoy S7 PLC (hits=" << hits << ")." << std::endl;
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        hits_by_ip_.clear();
        std::cout << "[PLC Decoy Trap] Shut down." << std::endl;
    }

private:
    std::mutex mutex_;
    uint16_t decoy_port_{102};
    float threshold_{0.70f};
    std::unordered_map<std::string, uint64_t> hits_by_ip_;
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new PLCDecoyPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}