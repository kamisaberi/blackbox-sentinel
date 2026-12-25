#include "sentinel/plugin.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace {

bool extract_json_int(const std::string& json, const std::string& key, int& out) {
    const std::string needle = "\"" + key + "\"";
    const size_t kpos = json.find(needle);
    if (kpos == std::string::npos) return false;
    const size_t colon = json.find(':', kpos + needle.size());
    if (colon == std::string::npos) return false;
    size_t start = json.find_first_of("-0123456789", colon + 1);
    if (start == std::string::npos) return false;
    char* endp = nullptr;
    const long val = std::strtol(json.c_str() + start, &endp, 10);
    if (endp == json.c_str() + start) return false;
    out = static_cast<int>(val);
    return true;
}

} // namespace

class GPIOSirenPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "GPIO_Hardware_Siren_Relay"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::PhysicalSecurity;
    }

    bool initialize(const std::string& config_json) override {
        gpio_pin_ = 18;
        int cfg_pin = 18;
        if (extract_json_int(config_json, "pin", cfg_pin)) {
            if (cfg_pin < 0 || cfg_pin > 1024) {
                std::cerr << "[GPIO Siren] Invalid pin number rejected: " << cfg_pin << std::endl;
                return false;
            }
            gpio_pin_ = cfg_pin;
        }
        std::error_code ec;
        has_sysfs_ = std::filesystem::exists("/sys/class/gpio", ec) && !ec;
        if (has_sysfs_) {
            std::cout << "[GPIO Siren] Sysfs GPIO available (Pin " << gpio_pin_ << ")." << std::endl;
        } else {
            std::cerr << "[GPIO Siren] No /sys/class/gpio attached; Pin " << gpio_pin_
                      << " physical actuation unavailable on this host." << std::endl;
        }
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.level < blackbox::ThreatLevel::Critical) {
            return;
        }
        if (!has_sysfs_) {
            std::cerr << "[GPIO Siren] Event #" << event.event_id
                      << ": hardware pin " << gpio_pin_ << " unavailable; alarm NOT physically actuated." << std::endl;
            return;
        }

        const std::filesystem::path sysfs_base("/sys/class/gpio");
        const std::filesystem::path pin_dir = sysfs_base / ("gpio" + std::to_string(gpio_pin_));
        std::error_code ec;
        if (!std::filesystem::exists(pin_dir, ec) || ec) {
            std::ofstream exp(sysfs_base / "export");
            if (!exp.is_open()) {
                std::cerr << "[GPIO Siren] Export failed on pin " << gpio_pin_ << " (permissions)." << std::endl;
                return;
            }
            exp << gpio_pin_;
            exp.flush();
        }

        std::ofstream dir(pin_dir / "direction");
        if (!dir.is_open()) {
            std::cerr << "[GPIO Siren] Direction unavailable on pin " << gpio_pin_ << "." << std::endl;
            return;
        }
        dir << "out";
        dir.flush();

        std::ofstream val(pin_dir / "value");
        if (!val.is_open()) {
            std::cerr << "[GPIO Siren] Value write unavailable on pin " << gpio_pin_ << "." << std::endl;
            return;
        }
        val << "1";
        val.flush();
        std::cout << "[GPIO Siren] Pin " << gpio_pin_ << " -> HIGH for Event #" << event.event_id << std::endl;
    }

    void shutdown() override {
        std::cout << "[GPIO Siren] Shut down." << std::endl;
    }

private:
    int gpio_pin_{18};
    bool has_sysfs_{false};
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new GPIOSirenPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}