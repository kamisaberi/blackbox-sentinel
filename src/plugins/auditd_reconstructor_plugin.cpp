#include "sentinel/plugin.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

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

bool extract_kv(const std::string& line, const std::string& key, std::string& out) {
    const size_t pos = line.find(key);
    if (pos == std::string::npos) return false;
    const size_t val_start = pos + key.size();
    const size_t val_end = line.find_first_of(" \t\r\n", val_start);
    out = line.substr(val_start, val_end == std::string::npos ? std::string::npos : val_end - val_start);
    return !out.empty();
}

} // namespace

class AuditdReconstructorPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "Linux_Auditd_Event_Reconstructor"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::Forensics;
    }

    bool initialize(const std::string& config_json) override {
        audit_log_path_ = "/var/log/audit/audit.log";
        std::string cfg_path;
        if (extract_json_string(config_json, "audit_log_path", cfg_path)) {
            if (!is_safe_path_str(cfg_path)) {
                std::cerr << "[Auditd Reconstructor] Invalid audit_log_path rejected." << std::endl;
                return false;
            }
            audit_log_path_ = cfg_path;
        }
        std::error_code ec;
        has_log_file_ = std::filesystem::exists(audit_log_path_, ec) && !ec;
        if (has_log_file_) {
            std::cout << "[Auditd Reconstructor] Active (source=" << audit_log_path_ << ")." << std::endl;
        } else {
            std::cerr << "[Auditd Reconstructor] Audit log not present (" << audit_log_path_
                      << "); parsing only inline event tokens." << std::endl;
        }
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.type != blackbox::EventType::SystemLog) return;

        std::string pid;
        std::string ppid;
        std::string comm;
        const bool has_pid = extract_kv(event.description, "pid=", pid);
        const bool has_ppid = extract_kv(event.description, "ppid=", ppid);
        (void)extract_kv(event.description, "comm=", comm);

        if (has_pid || has_ppid) {
            std::cout << "[Auditd Reconstructor] Event #" << event.event_id
                      << " lineage: ppid=" << (has_ppid ? ppid : "unknown")
                      << " -> pid=" << (has_pid ? pid : "unknown")
                      << " comm=" << (comm.empty() ? "unknown" : comm) << std::endl;
            return;
        }

        if (has_log_file_) {
            std::ifstream f(audit_log_path_);
            if (f.is_open()) {
                std::string line;
                std::string last_syscall;
                size_t scanned = 0;
                while (scanned < 500 && std::getline(f, line)) {
                    ++scanned;
                    if (line.find("type=SYSCALL") != std::string::npos) {
                        last_syscall = line;
                    }
                }
                if (!last_syscall.empty() &&
                    (extract_kv(last_syscall, "pid=", pid) || extract_kv(last_syscall, "ppid=", ppid))) {
                    (void)extract_kv(last_syscall, "comm=", comm);
                    std::cout << "[Auditd Reconstructor] Latest audit record: ppid="
                              << (ppid.empty() ? "unknown" : ppid)
                              << " -> pid=" << (pid.empty() ? "unknown" : pid)
                              << " comm=" << (comm.empty() ? "unknown" : comm) << std::endl;
                    return;
                }
            }
        }

        std::cerr << "[Auditd Reconstructor] Event #" << event.event_id
                  << ": no process parentage tokens or readable audit.log records available." << std::endl;
    }

    void shutdown() override {
        std::cout << "[Auditd Reconstructor] Shut down." << std::endl;
    }

private:
    std::filesystem::path audit_log_path_{"/var/log/audit/audit.log"};
    bool has_log_file_{false};
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new AuditdReconstructorPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}