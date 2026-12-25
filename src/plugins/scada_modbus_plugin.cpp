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

bool has_modbus_write_indicator(const std::string& d) {
    return d.find("FC=0x05") != std::string::npos ||
           d.find("FC=0x06") != std::string::npos ||
           d.find("FC=0x0F") != std::string::npos ||
           d.find("FC=0x10") != std::string::npos ||
           d.find("WRITE_COIL") != std::string::npos ||
           d.find("WRITE_REG") != std::string::npos;
}

} // namespace

class SCADAModbusInspectorPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "SCADA_Modbus_TCP_Inspector"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::ProtocolInspector;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        target_port_ = 502;
        threshold_ = 0.80f;
        hits_by_ip_.clear();

        uint16_t cfg_port = 502;
        if (extract_json_uint16(config_json, "port", cfg_port)) target_port_ = cfg_port;
        float cfg_thr = 0.80f;
        if (extract_json_float(config_json, "threshold", cfg_thr) && cfg_thr >= 0.0f && cfg_thr <= 1.0f) {
            threshold_ = cfg_thr;
        }
        std::cout << "[SCADA Modbus] Active (Port " << target_port_
                  << ", thr=" << threshold_
                  << "; wire-rate dissection delegated to ics-guard)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.type != blackbox::EventType::NetworkPacket || event.port != target_port_) {
            return;
        }

        bool non_finite = !std::isfinite(event.anomaly_score);
        for (float v : event.features) {
            if (!std::isfinite(v)) {
                non_finite = true;
                break;
            }
        }

        const bool feature_write = (event.features.size() > 2 && event.features[2] > threshold_);
        const bool text_write = has_modbus_write_indicator(event.description);
        if (!non_finite && !feature_write && !text_write && event.anomaly_score <= threshold_) {
            return;
        }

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
        if (event.description.find("Modbus Alert") == std::string::npos) {
            event.description += non_finite
                                     ? " [Modbus Alert: Non-Finite Telemetry]"
                                     : " [Modbus Alert: Unauthorized Write Indicator]";
        }
        std::cout << "[SCADA Alert] Event #" << event.event_id
                  << " src=" << event.source_ip << " hits=" << hits << std::endl;
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        hits_by_ip_.clear();
        std::cout << "[SCADA Modbus] Shut down." << std::endl;
    }

private:
    std::mutex mutex_;
    uint16_t target_port_{502};
    float threshold_{0.80f};
    std::unordered_map<std::string, uint64_t> hits_by_ip_;
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() {
        return new SCADAModbusInspectorPlugin();
    }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* plugin) {
        delete plugin;
    }
}