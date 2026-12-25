#include "sentinel/plugin.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <spawn.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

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

bool is_safe_path_str(const std::string& p) {
    if (p.empty() || p.find('\0') != std::string::npos) return false;
    for (const auto& part : std::filesystem::path(p)) {
        if (part == "..") return false;
    }
    return true;
}

bool is_safe_http_url(const std::string& url) {
    const bool ok_scheme = (url.rfind("http://", 0) == 0) || (url.rfind("https://", 0) == 0);
    if (!ok_scheme || url.size() > 1024) return false;
    for (unsigned char c : url) {
        if (c <= 0x20 || c == 0x7F || c == '"' || c == '\'') return false;
    }
    return true;
}

bool is_valid_ip(const std::string& ip) {
    struct in_addr v4{};
    struct in6_addr v6{};
    return ::inet_pton(AF_INET, ip.c_str(), &v4) == 1 ||
           ::inet_pton(AF_INET6, ip.c_str(), &v6) == 1;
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

class FirewallSyncPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "PaloAlto_Fortinet_Firewall_Sync"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::SOCBridge;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        api_url_.clear();
        blocklist_file_.clear();

        std::string cfg_url;
        if (extract_json_string(config_json, "api_url", cfg_url)) {
            if (!is_safe_http_url(cfg_url)) {
                std::cerr << "[Firewall Sync] Rejected invalid api_url." << std::endl;
                return false;
            }
            api_url_ = cfg_url;
        }

        std::string cfg_file;
        if (extract_json_string(config_json, "blocklist_file", cfg_file)) {
            if (!is_safe_path_str(cfg_file)) {
                std::cerr << "[Firewall Sync] Rejected invalid blocklist_file." << std::endl;
                return false;
            }
            blocklist_file_ = cfg_file;
        }

        if (api_url_.empty() && blocklist_file_.empty()) {
            std::cerr << "[Firewall Sync] Unconfigured (no api_url or blocklist_file); "
                      << "remote firewall pushes will not be fabricated." << std::endl;
        } else {
            std::cout << "[Firewall Sync] Active (api="
                      << (api_url_.empty() ? "none" : "configured")
                      << ", blocklist=" << (blocklist_file_.empty() ? "none" : blocklist_file_.string())
                      << ")." << std::endl;
        }
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.action_taken != blackbox::ActionType::EBPFBlockIP) return;
        if (!is_valid_ip(event.source_ip)) {
            std::cerr << "[Firewall Sync] Ignored invalid source IP: " << event.source_ip << std::endl;
            return;
        }

        std::string url_copy;
        std::filesystem::path file_copy;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            url_copy = api_url_;
            file_copy = blocklist_file_;
        }

        if (url_copy.empty() && file_copy.empty()) {
            std::cerr << "[Firewall Sync] Block IP " << event.source_ip
                      << " skipped (no api_url or blocklist_file configured)." << std::endl;
            return;
        }

        if (!file_copy.empty()) {
            (void)append_line_0600(file_copy, event.source_ip + "\n");
        }

        if (!url_copy.empty()) {
            const std::string body = "{\"action\":\"block\",\"ip\":\"" + event.source_ip +
                                     "\",\"event_id\":" + std::to_string(event.event_id) + "}";
            char tmpl[] = "/tmp/sentinel_fw_XXXXXX";
            const int tfd = ::mkstemp(tmpl);
            if (tfd >= 0) {
                size_t written = 0;
                bool ok = true;
                while (written < body.size()) {
                    const ssize_t n = ::write(tfd, body.data() + written, body.size() - written);
                    if (n > 0) {
                        written += static_cast<size_t>(n);
                    } else if (n < 0 && errno == EINTR) {
                        continue;
                    } else {
                        ok = false;
                        break;
                    }
                }
                ::close(tfd);
                if (ok) {
                    posix_spawn_file_actions_t fa;
                    if (posix_spawn_file_actions_init(&fa) == 0) {
                        (void)posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
                        (void)posix_spawn_file_actions_adddup2(&fa, STDOUT_FILENO, STDERR_FILENO);

                        std::string at_file = std::string("@") + tmpl;
                        char cmd_name[] = "curl";
                        char flag_s[] = "-s";
                        char flag_f[] = "-f";
                        char flag_max[] = "--max-time";
                        char val_max[] = "3";
                        char flag_x[] = "-X";
                        char method_post[] = "POST";
                        char flag_h[] = "-H";
                        char hdr_ct[] = "Content-Type: application/json";
                        char flag_d[] = "--data-binary";
                        char sep[] = "--";
                        char* argv[] = {
                            cmd_name, flag_s, flag_f, flag_max, val_max, flag_x, method_post,
                            flag_h, hdr_ct, flag_d, const_cast<char*>(at_file.c_str()),
                            sep, const_cast<char*>(url_copy.c_str()), nullptr};

                        pid_t pid = -1;
                        const int rc = posix_spawnp(&pid, "curl", &fa, nullptr, argv, environ);
                        posix_spawn_file_actions_destroy(&fa);
                        if (rc == 0 && pid > 0) {
                            int status = 0;
                            pid_t w = -1;
                            do {
                                w = ::waitpid(pid, &status, 0);
                            } while (w < 0 && errno == EINTR);
                            if (w != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                                std::cerr << "[Firewall Sync] REST push failed for IP " << event.source_ip << std::endl;
                            }
                        }
                    }
                }
                ::unlink(tmpl);
            }
        }
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        api_url_.clear();
        blocklist_file_.clear();
        std::cout << "[Firewall Sync] Shut down." << std::endl;
    }

private:
    std::mutex mutex_;
    std::string api_url_;
    std::filesystem::path blocklist_file_;
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new FirewallSyncPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}