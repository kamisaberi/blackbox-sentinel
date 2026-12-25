#include "sentinel/plugin.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <unordered_map>

namespace {

constexpr size_t kMaxIdentityEntries = 4096;

bool extract_json_string(const std::string& json, const std::string& key, std::string& out) {
    const std::string needle = "\"" + key + "\"";
    const size_t kpos = json.find(needle);
    if (kpos == std::string::npos) return false;
    const size_t colon = json.find(':', kpos + needle.size());
    if (colon == std::string::npos) return false;
    const size_t q1 = json.find('"', colon + 1);
    if (q1 == std::string::npos) return false;
    const size_t q2 = json.find('"', q1 + 1);
    if (q2 == std::string::npos) return false;
    out = json.substr(q1 + 1, q2 - q1 - 1);
    return true;
}

bool is_safe_path_str(const std::string& p) {
    if (p.empty() || p.find('\0') != std::string::npos) return false;
    for (const auto& part : std::filesystem::path(p)) {
        if (part == "..") return false;
    }
    return true;
}

} // namespace

class ADCorrelatorPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "ActiveDirectory_LDAP_Correlator"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::SOCBridge;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        ip_to_user_.clear();

        std::string map_path;
        if (!extract_json_string(config_json, "identity_map_file", map_path)) {
            std::cerr << "[AD Correlator] Unconfigured (no identity_map_file or LDAP DC); "
                      << "no fabricated usernames will be attached." << std::endl;
            return true;
        }
        if (!is_safe_path_str(map_path)) {
            std::cerr << "[AD Correlator] Invalid identity_map_file rejected." << std::endl;
            return false;
        }

        std::ifstream f(map_path);
        if (!f.is_open()) {
            std::cerr << "[AD Correlator] Cannot open identity_map_file: " << map_path << std::endl;
            return false;
        }

        std::string line;
        while (ip_to_user_.size() < kMaxIdentityEntries && std::getline(f, line)) {
            if (line.empty() || line[0] == '#') continue;
            const size_t eq = line.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 >= line.size()) continue;
            ip_to_user_[line.substr(0, eq)] = line.substr(eq + 1);
        }

        std::cout << "[AD Correlator] Loaded " << ip_to_user_.size()
                  << " verified IP-to-identity mapping(s) from " << map_path << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.source_ip.empty()) return;

        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = ip_to_user_.find(event.source_ip);
        if (it == ip_to_user_.end()) return;

        const std::string tag = " [AD User: " + it->second + "]";
        if (event.description.find(tag) == std::string::npos) {
            event.description += tag;
        }
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        ip_to_user_.clear();
        std::cout << "[AD Correlator] Shut down." << std::endl;
    }

private:
    std::mutex mutex_;
    std::unordered_map<std::string, std::string> ip_to_user_;
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new ADCorrelatorPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}