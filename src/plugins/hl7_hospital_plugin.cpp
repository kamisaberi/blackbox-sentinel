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

bool has_valid_msh_header(const std::string& text) {
    const size_t msh = text.find("MSH|");
    if (msh == std::string::npos) return false;
    if (msh + 9 > text.size()) return false;
    // Standard HL7 v2 encoding characters right after MSH| are ^~\& followed by |
    return text.compare(msh + 4, 4, "^~\\&") == 0 && text[msh + 8] == '|';
}

} // namespace

class HL7HospitalPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "HL7_FHIR_Hospital_Inspector"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::ProtocolInspector;
    }

    bool initialize(const std::string& config_json) override {
        target_port_ = 2575;
        uint16_t cfg_port = 2575;
        if (extract_json_uint16(config_json, "port", cfg_port)) {
            target_port_ = cfg_port;
        }
        std::cout << "[HL7 Hospital] Active (Port " << target_port_
                  << ", MSH header + control-byte + finite-telemetry validator)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        const bool is_hl7 = (event.port == target_port_) ||
                            (event.description.find("MSH|") != std::string::npos);
        if (!is_hl7) return;

        if (event.description.find('\0') != std::string::npos) {
            event.anomaly_score = std::max(event.anomaly_score, 0.93f);
            event.level = blackbox::ThreatLevel::Critical;
            return;
        }

        for (float v : event.features) {
            if (!std::isfinite(v)) {
                event.anomaly_score = std::max(event.anomaly_score, 0.92f);
                event.level = blackbox::ThreatLevel::Critical;
                if (event.description.find("HL7 Alert: Non-Finite") == std::string::npos) {
                    event.description += " [HL7 Alert: Non-Finite Telemetry]";
                }
                return;
            }
        }

        if (event.description.find("MSH|") != std::string::npos &&
            !has_valid_msh_header(event.description)) {
            event.anomaly_score = std::max(event.anomaly_score, 0.90f);
            event.level = blackbox::ThreatLevel::Critical;
            if (event.description.find("HL7 Alert: Malformed MSH") == std::string::npos) {
                event.description += " [HL7 Alert: Malformed MSH Header]";
            }
        }
    }

    void shutdown() override {
        std::cout << "[HL7 Hospital] Shut down." << std::endl;
    }

private:
    uint16_t target_port_{2575};
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new HL7HospitalPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}