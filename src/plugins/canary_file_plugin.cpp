#include "sentinel/plugin.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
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

bool compute_file_sha256(const std::filesystem::path& path, std::array<uint8_t, 32>& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f.is_open()) return false;

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return false;

    bool ok = (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1);
    char buf[4096];
    while (ok && f.good()) {
        f.read(buf, sizeof(buf));
        const std::streamsize got = f.gcount();
        if (got > 0) {
            ok = (EVP_DigestUpdate(ctx, buf, static_cast<size_t>(got)) == 1);
        }
    }
    unsigned int md_len = 0;
    if (ok) {
        ok = (EVP_DigestFinal_ex(ctx, out.data(), &md_len) == 1 && md_len == out.size());
    }
    EVP_MD_CTX_free(ctx);
    return ok;
}

} // namespace

class CanaryFilePlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "Canary_File_HoneyToken_Monitor"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::DeceptionTrap;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        has_baseline_ = false;
        canary_path_.clear();
        baseline_sha256_.fill(0);

        std::string cfg_path;
        if (extract_json_string(config_json, "canary_path", cfg_path)) {
            if (!is_safe_path_str(cfg_path)) {
                std::cerr << "[Canary Monitor] Invalid canary_path rejected." << std::endl;
                return false;
            }
            canary_path_ = cfg_path;
            if (!compute_file_sha256(canary_path_, baseline_sha256_)) {
                std::cerr << "[Canary Monitor] Cannot hash configured canary_path: " << canary_path_ << std::endl;
                return false;
            }
            has_baseline_ = true;
            std::cout << "[Canary Monitor] Active with SHA-256 baseline on: " << canary_path_ << std::endl;
        } else {
            std::cout << "[Canary Monitor] Active (token-match mode; no canary_path configured)." << std::endl;
        }
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.description.find("canary_token") != std::string::npos) {
            event.anomaly_score = std::max(event.anomaly_score, 0.99f);
            event.level = blackbox::ThreatLevel::Critical;
            std::cout << "[Canary Alert] HoneyToken token matched on Event #" << event.event_id << std::endl;
        }

        std::lock_guard<std::mutex> lock(mutex_);
        if (!has_baseline_) return;

        std::error_code ec;
        if (!std::filesystem::exists(canary_path_, ec) || ec) {
            event.anomaly_score = std::max(event.anomaly_score, 0.99f);
            event.level = blackbox::ThreatLevel::Critical;
            if (event.description.find("Canary Missing") == std::string::npos) {
                event.description += " [Canary Missing]";
            }
            std::cerr << "[Canary Alert] Baseline canary deleted: " << canary_path_ << std::endl;
            return;
        }

        std::array<uint8_t, 32> live_sha{};
        if (!compute_file_sha256(canary_path_, live_sha) ||
            CRYPTO_memcmp(live_sha.data(), baseline_sha256_.data(), live_sha.size()) != 0) {
            event.anomaly_score = std::max(event.anomaly_score, 0.99f);
            event.level = blackbox::ThreatLevel::Critical;
            if (event.description.find("Canary Tampered") == std::string::npos) {
                event.description += " [Canary Tampered]";
            }
            std::cerr << "[Canary Alert] Baseline canary modified: " << canary_path_ << std::endl;
        }
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        OPENSSL_cleanse(baseline_sha256_.data(), baseline_sha256_.size());
        has_baseline_ = false;
        std::cout << "[Canary Monitor] Shut down." << std::endl;
    }

private:
    std::mutex mutex_;
    std::filesystem::path canary_path_;
    std::array<uint8_t, 32> baseline_sha256_{};
    bool has_baseline_{false};
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new CanaryFilePlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}