#include "sentinel/plugin.hpp"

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

bool contains_trap_uri(const std::string& desc) {
    return desc.find("/admin") != std::string::npos ||
           desc.find("/wp-admin") != std::string::npos ||
           desc.find("/manager/html") != std::string::npos ||
           desc.find("/actuator") != std::string::npos ||
           desc.find("/phpmyadmin") != std::string::npos ||
           desc.find("/../") != std::string::npos ||
           desc.find("%2e%2e") != std::string::npos;
}

} // namespace

class AdminPortalTrapPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "Decoy_Admin_Portal_Trap"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::DeceptionTrap;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        trap_port_ = 8080;
        hits_by_ip_.clear();
        uint16_t cfg_port = 8080;
        if (extract_json_uint16(config_json, "port", cfg_port)) {
            trap_port_ = cfg_port;
        }
        std::cout << "[Portal Trap] Active (Port " << trap_port_
                  << " + admin/traversal URI matcher)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        const bool port_hit = (event.port == trap_port_);
        const bool uri_hit = contains_trap_uri(event.description);
        if (!port_hit && !uri_hit) return;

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
        if (event.description.find("Portal Trap Hit") == std::string::npos) {
            event.description += " [Portal Trap Hit #" + std::to_string(hits) + "]";
        }
        std::cout << "[Portal Trap] Source " << event.source_ip
                  << " triggered decoy (hits=" << hits
                  << ", port=" << event.port << ")." << std::endl;
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        hits_by_ip_.clear();
        std::cout << "[Portal Trap] Shut down." << std::endl;
    }

private:
    std::mutex mutex_;
    uint16_t trap_port_{8080};
    std::unordered_map<std::string, uint64_t> hits_by_ip_;
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new AdminPortalTrapPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}