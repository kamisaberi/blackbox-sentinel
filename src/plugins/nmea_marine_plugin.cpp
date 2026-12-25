#include "sentinel/plugin.hpp"

#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>

namespace {

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

// Validates NMEA-0183 XOR checksum between '$'/'!' and '*HH'.
// Returns: 1 = valid checksum, 0 = missing framing, -1 = invalid/mismatch.
int validate_nmea_sentence(const std::string& text) {
    const size_t start = text.find_first_of("$!");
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
    const uint8_t expected = static_cast<uint8_t>((hi << 4) | lo);
    return (xor_sum == expected) ? 1 : -1;
}

bool is_nmea_event(const blackbox::SecurityEvent& ev) {
    const std::string& d = ev.description;
    return d.find("NMEA") != std::string::npos ||
           d.find("$GP") != std::string::npos ||
           d.find("$GN") != std::string::npos ||
           d.find("$HE") != std::string::npos ||
           d.find("$SD") != std::string::npos ||
           d.find("!AI") != std::string::npos;
}

} // namespace

class NMEAMarinePlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "NMEA2000_Marine_Sensor_Inspector"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::ProtocolInspector;
    }

    bool initialize([[maybe_unused]] const std::string& config_json) override {
        std::cout << "[NMEA Marine] Active (NMEA-0183 XOR checksum + finite-telemetry guard)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (!is_nmea_event(event)) return;

        for (float v : event.features) {
            if (!std::isfinite(v)) {
                event.anomaly_score = std::max(event.anomaly_score, 0.94f);
                event.level = blackbox::ThreatLevel::Critical;
                if (event.description.find("NMEA Alert: Non-Finite") == std::string::npos) {
                    event.description += " [NMEA Alert: Non-Finite Sensor Value]";
                }
                return;
            }
        }

        const int rc = validate_nmea_sentence(event.description);
        if (rc < 0) {
            event.anomaly_score = std::max(event.anomaly_score, 0.92f);
            event.level = blackbox::ThreatLevel::Critical;
            if (event.description.find("NMEA Alert: Checksum") == std::string::npos) {
                event.description += " [NMEA Alert: Invalid Frame or Checksum Mismatch]";
            }
        }
    }

    void shutdown() override {
        std::cout << "[NMEA Marine] Shut down." << std::endl;
    }
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new NMEAMarinePlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}