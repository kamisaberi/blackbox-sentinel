#include "sentinel/plugin.hpp"

#include <array>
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

double shannon_entropy_bits(const std::string& s) {
    if (s.empty()) return 0.0;
    std::array<size_t, 256> freq{};
    for (unsigned char c : s) {
        ++freq[c];
    }
    const double n = static_cast<double>(s.size());
    double h = 0.0;
    for (size_t cnt : freq) {
        if (cnt == 0) continue;
        const double p = static_cast<double>(cnt) / n;
        h -= p * std::log2(p);
    }
    return h;
}

std::string extract_qname(const std::string& desc) {
    const size_t pos = desc.find("qname=");
    if (pos == std::string::npos) return {};
    const size_t start = pos + 6;
    const size_t end = desc.find_first_of(" \t\r\n,;", start);
    return desc.substr(start, end == std::string::npos ? std::string::npos : end - start);
}

} // namespace

class DNSTunnelingPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "DNS_Tunneling_DGA_Detector"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::ProtocolInspector;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        target_port_ = 53;
        threshold_ = 0.70f;
        entropy_threshold_ = 3.8f;
        hits_by_ip_.clear();

        uint16_t cfg_port = 53;
        if (extract_json_uint16(config_json, "port", cfg_port)) target_port_ = cfg_port;
        float cfg_thr = 0.70f;
        if (extract_json_float(config_json, "threshold", cfg_thr) && cfg_thr >= 0.0f && cfg_thr <= 1.0f) {
            threshold_ = cfg_thr;
        }
        float cfg_ent = 3.8f;
        if (extract_json_float(config_json, "entropy_threshold", cfg_ent) && cfg_ent >= 1.0f && cfg_ent <= 8.0f) {
            entropy_threshold_ = cfg_ent;
        }
        std::cout << "[DNS Tunneling] Active (Port " << target_port_
                  << ", thr=" << threshold_
                  << ", entropy_bits=" << entropy_threshold_
                  << "; wire-rate dissection delegated to net-guard)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.port != target_port_) return;

        bool non_finite = !std::isfinite(event.anomaly_score);
        for (float v : event.features) {
            if (!std::isfinite(v)) {
                non_finite = true;
                break;
            }
        }

        const std::string qname = extract_qname(event.description);
        const double ent = shannon_entropy_bits(qname);
        const bool high_entropy_label = (qname.size() >= 20 && ent >= static_cast<double>(entropy_threshold_));

        if (!non_finite && !high_entropy_label && event.anomaly_score <= threshold_) {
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

        event.anomaly_score = std::max(event.anomaly_score, 0.95f);
        event.level = blackbox::ThreatLevel::Critical;
        if (event.description.find("DNS Tunneling Alert") == std::string::npos) {
            event.description += non_finite
                                     ? " [DNS Tunneling Alert: Non-Finite Telemetry]"
                                     : " [DNS Tunneling Alert: High-Entropy Query]";
        }
        std::cout << "[DNS Tunneling] Event #" << event.event_id
                  << " src=" << event.source_ip
                  << " entropy=" << ent
                  << " hits=" << hits << std::endl;
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        hits_by_ip_.clear();
        std::cout << "[DNS Tunneling] Shut down." << std::endl;
    }

private:
    std::mutex mutex_;
    uint16_t target_port_{53};
    float threshold_{0.70f};
    float entropy_threshold_{3.8f};
    std::unordered_map<std::string, uint64_t> hits_by_ip_;
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new DNSTunnelingPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}