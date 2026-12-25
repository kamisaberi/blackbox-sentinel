#include "sentinel/plugin.hpp"

#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <unistd.h>

namespace {

constexpr size_t kMaxMapsBytes = 262144;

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

bool extract_json_long(const std::string& json, const std::string& key, long& out) {
    const std::string needle = "\"" + key + "\"";
    const size_t kpos = json.find(needle);
    if (kpos == std::string::npos) return false;
    const size_t colon = json.find(':', kpos + needle.size());
    if (colon == std::string::npos) return false;
    const size_t start = json.find_first_of("-0123456789", colon + 1);
    if (start == std::string::npos) return false;
    char* endp = nullptr;
    const long val = std::strtol(json.c_str() + start, &endp, 10);
    if (endp == json.c_str() + start) return false;
    out = val;
    return true;
}

bool is_safe_path_str(const std::string& p) {
    if (p.empty() || p.find('\0') != std::string::npos) return false;
    for (const auto& part : std::filesystem::path(p)) {
        if (part == "..") return false;
    }
    return true;
}

bool write_file_0600(const std::filesystem::path& path, const std::string& content) {
    const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) return false;
    size_t written = 0;
    bool ok = true;
    while (written < content.size()) {
        const ssize_t n = ::write(fd, content.data() + written, content.size() - written);
        if (n > 0) {
            written += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            ok = false;
            break;
        }
    }
    ::close(fd);
    return ok;
}

} // namespace

class MemoryDumpPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "Volatile_Memory_Dump_Trigger"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::Forensics;
    }

    bool initialize(const std::string& config_json) override {
        target_pid_ = 0;
        output_dir_ = "/var/log/sentinel/memmaps";

        std::string cfg_dir;
        if (extract_json_string(config_json, "output_dir", cfg_dir)) {
            if (!is_safe_path_str(cfg_dir)) {
                std::cerr << "[Memory Dumper] Invalid output_dir rejected." << std::endl;
                return false;
            }
            output_dir_ = cfg_dir;
        }

        long cfg_pid = 0;
        if (extract_json_long(config_json, "target_pid", cfg_pid)) {
            if (cfg_pid < 0) {
                std::cerr << "[Memory Dumper] Invalid target_pid rejected: " << cfg_pid << std::endl;
                return false;
            }
            target_pid_ = cfg_pid;
        }

        std::error_code ec;
        std::filesystem::create_directories(output_dir_, ec);
        if (ec || !probe_writable(output_dir_)) {
            output_dir_ = "/tmp/sentinel_memmaps";
            ec.clear();
            std::filesystem::create_directories(output_dir_, ec);
        }

        std::cout << "[Memory Dumper] Active (mode=proc_maps_metadata_snapshot, dir="
                  << output_dir_ << "; raw physical RAM acquisition requires LiME/CRIU)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.level < blackbox::ThreatLevel::Critical) return;

        const std::string maps_path = (target_pid_ > 0)
                                          ? ("/proc/" + std::to_string(target_pid_) + "/maps")
                                          : "/proc/self/maps";
        std::ifstream f(maps_path);
        if (!f.is_open()) {
            std::cerr << "[Memory Dumper] Unable to read " << maps_path
                      << " for Event #" << event.event_id << std::endl;
            return;
        }

        std::string data;
        std::string line;
        while (data.size() < kMaxMapsBytes && std::getline(f, line)) {
            data.append(line);
            data.push_back('\n');
        }

        const std::filesystem::path out_file =
            output_dir_ / ("proc_maps_event_" + std::to_string(event.event_id) + ".txt");
        if (write_file_0600(out_file, data)) {
            std::cout << "[Memory Dumper] Saved /proc maps metadata snapshot ("
                      << data.size() << " B) -> " << out_file << std::endl;
        } else {
            std::cerr << "[Memory Dumper] Failed saving snapshot: " << out_file << std::endl;
        }
    }

    void shutdown() override {
        std::cout << "[Memory Dumper] Shut down." << std::endl;
    }

private:
    static bool probe_writable(const std::filesystem::path& dir) {
        const std::filesystem::path p = dir / (".probe_" + std::to_string(::getpid()));
        const int fd = ::open(p.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (fd < 0) return false;
        ::close(fd);
        std::error_code ec;
        std::filesystem::remove(p, ec);
        return true;
    }

    std::filesystem::path output_dir_{"/var/log/sentinel/memmaps"};
    long target_pid_{0};
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new MemoryDumpPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}