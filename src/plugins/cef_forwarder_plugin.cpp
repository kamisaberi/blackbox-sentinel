#include "sentinel/plugin.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <netinet/in.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

namespace {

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

bool is_safe_path_str(const std::string& p) {
    if (p.empty() || p.find('\0') != std::string::npos) return false;
    for (const auto& part : std::filesystem::path(p)) {
        if (part == "..") return false;
    }
    return true;
}

std::string cef_escape_ext(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        if (c == '\\' || c == '=') {
            out.push_back('\\');
            out.push_back(c);
        } else if (c == '\r' || c == '\n') {
            out.push_back(' ');
        } else {
            out.push_back(c);
        }
    }
    return out;
}

bool append_line_0600(const std::filesystem::path& path, const std::string& line) {
    const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_APPEND, 0600);
    if (fd < 0) return false;
    size_t written = 0;
    bool ok = true;
    while (written < line.size()) {
        const ssize_t n = ::write(fd, line.data() + written, line.size() - written);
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

class CEFForwarderPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    ~CEFForwarderPlugin() override {
        close_udp();
    }

    const char* get_name() const override { return "Splunk_QRadar_CEF_Forwarder"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::SOCBridge;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        close_udp();
        output_file_.clear();

        std::string cfg_file;
        if (extract_json_string(config_json, "output_file", cfg_file)) {
            if (!is_safe_path_str(cfg_file)) {
                std::cerr << "[CEF Forwarder] Invalid output_file rejected." << std::endl;
                return false;
            }
            output_file_ = cfg_file;
        }

        std::string udp_host;
        uint16_t udp_port = 514;
        if (extract_json_string(config_json, "udp_host", udp_host)) {
            (void)extract_json_uint16(config_json, "udp_port", udp_port);
            std::memset(&udp_addr_, 0, sizeof(udp_addr_));
            udp_addr_.sin_family = AF_INET;
            udp_addr_.sin_port = htons(udp_port);
            if (::inet_pton(AF_INET, udp_host.c_str(), &udp_addr_.sin_addr) != 1) {
                std::cerr << "[CEF Forwarder] Invalid udp_host IPv4 address: " << udp_host << std::endl;
                return false;
            }
            udp_fd_ = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (udp_fd_ < 0) {
                std::cerr << "[CEF Forwarder] Failed to create UDP syslog socket." << std::endl;
                return false;
            }
        }

        if (output_file_.empty() && udp_fd_ < 0) {
            std::cerr << "[CEF Forwarder] Unconfigured (no output_file or udp_host supplied); "
                      << "alerts will not claim remote SIEM delivery." << std::endl;
        } else {
            std::cout << "[CEF Forwarder] Active (file="
                      << (output_file_.empty() ? "none" : output_file_.string())
                      << ", udp=" << (udp_fd_ >= 0 ? "enabled" : "none") << ")." << std::endl;
        }
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.level < blackbox::ThreatLevel::High) return;

        std::ostringstream ss;
        ss << "CEF:0|Blackbox|Sentinel|1.0|" << static_cast<int>(event.type)
           << "|ThreatDetected|" << static_cast<int>(event.level)
           << "|eventId=" << event.event_id
           << " src=" << cef_escape_ext(event.source_ip)
           << " dst=" << cef_escape_ext(event.destination_ip)
           << " dpt=" << event.port
           << " msg=" << cef_escape_ext(event.description) << "\n";
        const std::string line = ss.str();

        std::lock_guard<std::mutex> lock(mutex_);
        if (output_file_.empty() && udp_fd_ < 0) {
            std::cerr << "[CEF Forwarder] Event #" << event.event_id
                      << " formatted but not forwarded (no sink configured)." << std::endl;
            return;
        }
        if (!output_file_.empty()) {
            if (!append_line_0600(output_file_, line)) {
                std::cerr << "[CEF Forwarder] Failed appending CEF record to " << output_file_ << std::endl;
            }
        }
        if (udp_fd_ >= 0) {
            const ssize_t sent = ::sendto(udp_fd_, line.data(), line.size(), MSG_NOSIGNAL,
                                          reinterpret_cast<const struct sockaddr*>(&udp_addr_),
                                          sizeof(udp_addr_));
            if (sent < 0) {
                std::cerr << "[CEF Forwarder] UDP syslog send failed for Event #" << event.event_id << std::endl;
            }
        }
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        close_udp();
        output_file_.clear();
        std::cout << "[CEF Forwarder] Shut down." << std::endl;
    }

private:
    void close_udp() {
        if (udp_fd_ >= 0) {
            ::close(udp_fd_);
            udp_fd_ = -1;
        }
    }

    std::mutex mutex_;
    std::filesystem::path output_file_;
    int udp_fd_{-1};
    struct sockaddr_in udp_addr_{};
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new CEFForwarderPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}