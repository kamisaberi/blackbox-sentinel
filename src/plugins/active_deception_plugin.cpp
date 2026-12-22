#include "sentinel/plugin.hpp"
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>

namespace {
    // Zero-heap byte-level Shannon entropy in bits/byte [0.0, 8.0]
    double compute_shannon_entropy_bits(std::string_view data) noexcept {
        if (data.empty()) return 0.0;
        std::array<uint32_t, 256> freq{};
        for (unsigned char c : data) {
            freq[c]++;
        }
        const double inv_n = 1.0 / static_cast<double>(data.size());
        double h = 0.0;
        for (uint32_t cnt : freq) {
            if (cnt == 0) continue;
            const double p = static_cast<double>(cnt) * inv_n;
            h -= p * std::log2(p);
        }
        return (h <= 1e-12) ? 0.0 : h;
    }

    // Zero-heap helper extracting optional JSON string value
    bool extract_json_string(const std::string& doc, const std::string& key, std::string& out) {
        const std::string needle = "\"" + key + "\"";
        size_t pos = doc.find(needle);
        if (pos == std::string::npos) return false;
        pos = doc.find(':', pos + needle.size());
        if (pos == std::string::npos) return false;
        const size_t q1 = doc.find('"', pos + 1);
        if (q1 == std::string::npos) return false;
        const size_t q2 = doc.find('"', q1 + 1);
        if (q2 == std::string::npos) return false;
        out = doc.substr(q1 + 1, q2 - q1 - 1);
        return true;
    }

    bool extract_json_double(const std::string& doc, const std::string& key, double& out) {
        const std::string needle = "\"" + key + "\"";
        size_t pos = doc.find(needle);
        if (pos == std::string::npos) return false;
        pos = doc.find(':', pos + needle.size());
        if (pos == std::string::npos) return false;
        try {
            const double v = std::stod(doc.substr(pos + 1));
            if (std::isfinite(v) && v > 0.0 && v <= 8.0) {
                out = v;
                return true;
            }
        } catch (...) {}
        return false;
    }

    void elevate_score(blackbox::SecurityEvent& event, float score, blackbox::ThreatLevel lvl) {
        if (score > event.anomaly_score) event.anomaly_score = score;
        if (static_cast<int>(lvl) > static_cast<int>(event.level)) event.level = lvl;
    }
} // namespace

class ActiveDeceptionTrapPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "Active_Deception_Honeypot_Trap"; }
    const char* get_version() const override { return "1.1.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::DeceptionTrap;
    }

    bool initialize(const std::string& config_json) override {
        std::string cfg_ip;
        if (extract_json_string(config_json, "decoy_ip", cfg_ip) && !cfg_ip.empty()) {
            decoy_ip_ = cfg_ip;
        }
        double cfg_h = ood_entropy_bits_;
        if (extract_json_double(config_json, "ood_entropy_bits", cfg_h)) {
            ood_entropy_bits_ = cfg_h;
        }

        std::cout << "[Sentinel Commercial Plugin] Active Deception & Shannon OOD Trap Active "
                  << "(Decoy Ports: 2222, 23, 8080 | Decoy IP: " << decoy_ip_
                  << " | OOD H_thresh: " << ood_entropy_bits_ << " bits)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        // 1. Direct decoy honeypot port probe (2222, 23, 8080)
        if (event.port == 2222 || event.port == 23 || event.port == 8080) {
            std::cout << "[Deception Alert] Attacker probed Decoy Trap Port (" << event.port
                      << ") from IP: " << event.source_ip << "! Triggering active decoy/drop." << std::endl;
            elevate_score(event, 1.00f, blackbox::ThreatLevel::Critical);
            event.description += " [DECOY_TRAP_PORT:" + std::to_string(event.port) + "]";
            return;
        }

        // 2. Package C6: Shannon-entropy OOD uncertainty triage for dynamic decoy redirection
        if (event.description.size() >= 32) {
            const double h_bits = compute_shannon_entropy_bits(event.description);
            if (h_bits >= ood_entropy_bits_) {
                elevate_score(event, 0.92f, blackbox::ThreatLevel::High);
                event.description += " [DECOY_REDIRECT:" + decoy_ip_ + ":OOD_ENTROPY]";
            }
        }
    }

    void shutdown() override {
        std::cout << "[Sentinel Commercial Plugin] Active Deception Trap Shut Down." << std::endl;
    }

private:
    std::string decoy_ip_{"10.50.0.250"};
    double ood_entropy_bits_{5.8}; // Threshold catching high-entropy obfuscated/encoded OOD payloads
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() {
        return new ActiveDeceptionTrapPlugin();
    }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* plugin) {
        delete plugin;
    }
}