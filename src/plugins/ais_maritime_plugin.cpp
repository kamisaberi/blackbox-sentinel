#include "sentinel/plugin.hpp"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>

namespace {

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

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

// Validates !AIVDM / !AIVDO XOR checksum between '!' and '*HH'.
// Returns: 1 = valid, 0 = no sentence framing, -1 = malformed/mismatch.
int validate_ais_sentence(const std::string& text) {
    size_t start = text.find("!AIVDM");
    if (start == std::string::npos) {
        start = text.find("!AIVDO");
    }
    if (start == std::string::npos) return 0;
    const size_t star = text.find('*', start + 1);
    if (star == std::string::npos || star + 2 >= text.size()) return -1;

    uint8_t xor_sum = 0;
    for (size_t i = start + 1; i < star; ++i) {
        xor_sum ^= static_cast<uint8_t>(text[i]);
    }
    const int hi = hex_nibble(text[star + 1]);
    const int lo = hex_nibble(text[star + 2]);
    if (hi < 0 || lo < 0) return -1;
    return (xor_sum == static_cast<uint8_t>((hi << 4) | lo)) ? 1 : -1;
}

} // namespace

class AISMaritimePlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "AIS_Maritime_Telemetry_Inspector"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::ProtocolInspector;
    }

    bool initialize(const std::string& config_json) override {
        target_port_ = 10110;
        threshold_ = 0.80f;

        uint16_t cfg_port = 10110;
        if (extract_json_uint16(config_json, "port", cfg_port)) {
            target_port_ = cfg_port;
        }
        float cfg_thr = 0.80f;
        if (extract_json_float(config_json, "threshold", cfg_thr) && cfg_thr >= 0.0f && cfg_thr <= 1.0f) {
            threshold_ = cfg_thr;
        }
        std::cout << "[AIS Maritime] Active (Port " << target_port_
                  << ", !AIVDM/!AIVDO checksum + finite-telemetry guard)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        const bool is_ais = (event.port == target_port_) ||
                            (event.description.find("AIS") != std::string::npos) ||
                            (event.description.find("!AIVDM") != std::string::npos) ||
                            (event.description.find("!AIVDO") != std::string::npos);
        if (!is_ais) return;

        for (float v : event.features) {
            if (!std::isfinite(v)) {
                event.anomaly_score = std::max(event.anomaly_score, 0.94f);
                event.level = blackbox::ThreatLevel::Critical;
                if (event.description.find("AIS Alert: Non-Finite") == std::string::npos) {
                    event.description += " [AIS Alert: Non-Finite Telemetry]";
                }
                return;
            }
        }

        const int rc = validate_ais_sentence(event.description);
        if (rc < 0) {
            event.anomaly_score = std::max(event.anomaly_score, 0.93f);
            event.level = blackbox::ThreatLevel::Critical;
            if (event.description.find("AIS Alert: Checksum") == std::string::npos) {
                event.description += " [AIS Alert: Invalid !AIVDM/!AIVDO Checksum]";
            }
            return;
        }

        if (event.anomaly_score > threshold_) {
            event.level = blackbox::ThreatLevel::Critical;
            std::cout << "[AIS Maritime Alert] Spoofing/dark-fleet score=" << event.anomaly_score
                      << " from " << event.source_ip << std::endl;
        }
    }

    void shutdown() override {
        std::cout << "[AIS Maritime] Shut down." << std::endl;
    }

private:
    uint16_t target_port_{10110};
    float threshold_{0.80f};
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new AISMaritimePlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}