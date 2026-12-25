#include "sentinel/plugin.hpp"

#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <spawn.h>
#include <sstream>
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

bool is_safe_http_url(const std::string& url) {
    const bool ok_scheme = (url.rfind("http://", 0) == 0) || (url.rfind("https://", 0) == 0);
    if (!ok_scheme || url.size() > 1024) return false;
    for (unsigned char c : url) {
        if (c <= 0x20 || c == 0x7F || c == '"' || c == '\'') return false;
    }
    return true;
}

std::string json_escape(const std::string& in) {
    std::ostringstream ss;
    for (unsigned char c : in) {
        switch (c) {
            case '"':  ss << "\\\""; break;
            case '\\': ss << "\\\\"; break;
            case '\n': ss << "\\n";  break;
            case '\r': ss << "\\r";  break;
            case '\t': ss << "\\t";  break;
            default:
                if (c < 0x20) {
                    ss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c) << std::dec;
                } else {
                    ss << static_cast<char>(c);
                }
        }
    }
    return ss.str();
}

} // namespace

class WebhookDispatcherPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "Webhook_PagerDuty_Dispatcher"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::SOCBridge;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        webhook_url_.clear();

        std::string cfg_url;
        if (extract_json_string(config_json, "webhook_url", cfg_url)) {
            if (!is_safe_http_url(cfg_url)) {
                std::cerr << "[Webhook Dispatcher] Rejected invalid webhook_url." << std::endl;
                return false;
            }
            webhook_url_ = cfg_url;
            std::cout << "[Webhook Dispatcher] Active (target configured, shell-free posix_spawnp)." << std::endl;
        } else {
            std::cerr << "[Webhook Dispatcher] Unconfigured (no webhook_url supplied); "
                      << "alerts will not claim remote delivery." << std::endl;
        }
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.level < blackbox::ThreatLevel::High) return;

        std::string url_copy;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            url_copy = webhook_url_;
        }
        if (url_copy.empty()) {
            std::cerr << "[Webhook Dispatcher] Event #" << event.event_id
                      << " skipped (no webhook_url configured)." << std::endl;
            return;
        }

        std::ostringstream payload;
        payload << "{"
                << "\"event_id\":" << event.event_id << ","
                << "\"severity\":" << static_cast<int>(event.level) << ","
                << "\"source_ip\":\"" << json_escape(event.source_ip) << "\","
                << "\"port\":" << event.port << ","
                << "\"anomaly_score\":" << std::fixed << std::setprecision(4) << event.anomaly_score << ","
                << "\"description\":\"" << json_escape(event.description) << "\""
                << "}";
        const std::string body = payload.str();

        char tmpl[] = "/tmp/sentinel_wh_XXXXXX";
        const int tfd = ::mkstemp(tmpl);
        if (tfd < 0) return;

        size_t written = 0;
        bool write_ok = true;
        while (written < body.size()) {
            const ssize_t n = ::write(tfd, body.data() + written, body.size() - written);
            if (n > 0) {
                written += static_cast<size_t>(n);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                write_ok = false;
                break;
            }
        }
        ::close(tfd);

        if (write_ok) {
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
                    if (w == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
                        std::cout << "[Webhook Dispatcher] Delivered Event #" << event.event_id << std::endl;
                    } else {
                        std::cerr << "[Webhook Dispatcher] Delivery failed for Event #" << event.event_id << std::endl;
                    }
                }
            }
        }
        ::unlink(tmpl);
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        webhook_url_.clear();
        std::cout << "[Webhook Dispatcher] Shut down." << std::endl;
    }

private:
    std::mutex mutex_;
    std::string webhook_url_;
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new WebhookDispatcherPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}