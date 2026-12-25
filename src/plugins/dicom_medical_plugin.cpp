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

bool contains_phi_indicator(const std::string& text) {
    return text.find("PatientName") != std::string::npos ||
           text.find("PatientID") != std::string::npos ||
           text.find("(0010,0010)") != std::string::npos ||
           text.find("(0010,0020)") != std::string::npos ||
           text.find("(0010,0030)") != std::string::npos;
}

} // namespace

class DICOMMedicalPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "DICOM_Medical_Imaging_Inspector"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::ProtocolInspector;
    }

    bool initialize(const std::string& config_json) override {
        target_port_ = 104;
        uint16_t cfg_port = 104;
        if (extract_json_uint16(config_json, "port", cfg_port)) {
            target_port_ = cfg_port;
        }
        std::cout << "[DICOM Medical] Active (Port " << target_port_
                  << ", PHI tag + null-byte + finite-telemetry validator)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        const bool is_dicom = (event.port == target_port_) ||
                              (event.description.find("DICOM") != std::string::npos) ||
                              (event.description.find("DICM") != std::string::npos);
        if (!is_dicom) return;

        if (event.description.find('\0') != std::string::npos) {
            event.anomaly_score = std::max(event.anomaly_score, 0.94f);
            event.level = blackbox::ThreatLevel::Critical;
            return;
        }

        for (float v : event.features) {
            if (!std::isfinite(v)) {
                event.anomaly_score = std::max(event.anomaly_score, 0.93f);
                event.level = blackbox::ThreatLevel::Critical;
                if (event.description.find("DICOM Alert: Non-Finite") == std::string::npos) {
                    event.description += " [DICOM Alert: Non-Finite Telemetry]";
                }
                return;
            }
        }

        if (contains_phi_indicator(event.description)) {
            event.anomaly_score = std::max(event.anomaly_score, 0.95f);
            event.level = blackbox::ThreatLevel::Critical;
            if (event.description.find("DICOM Alert: Unmasked PHI") == std::string::npos) {
                event.description += " [DICOM Alert: Unmasked PHI Indicator]";
            }
        }
    }

    void shutdown() override {
        std::cout << "[DICOM Medical] Shut down." << std::endl;
    }

private:
    uint16_t target_port_{104};
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new DICOMMedicalPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}