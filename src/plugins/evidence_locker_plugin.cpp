#include "sentinel/plugin.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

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

std::string json_escape(const std::string& in) {
    std::ostringstream ss;
    for (unsigned char c : in) {
        switch (c) {
            case '"':  ss << "\\\""; break;
            case '\\': ss << "\\\\"; break;
            case '\b': ss << "\\b";  break;
            case '\f': ss << "\\f";  break;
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

std::string to_hex(const uint8_t* data, size_t len) {
    std::ostringstream ss;
    ss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) {
        ss << std::setw(2) << static_cast<unsigned int>(data[i]);
    }
    return ss.str();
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

bool sha256_hex(const std::string& data, std::string& out_hex) {
    std::array<uint8_t, 32> digest{};
    unsigned int md_len = 0;
    if (EVP_Digest(data.data(), data.size(), digest.data(), &md_len, EVP_sha256(), nullptr) != 1 ||
        md_len != digest.size()) {
        return false;
    }
    out_hex = to_hex(digest.data(), digest.size());
    return true;
}

} // namespace

class EvidenceLockerPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    ~EvidenceLockerPlugin() override {
        release_key();
    }

    const char* get_name() const override { return "Cryptographic_Evidence_Locker"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::Forensics;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        release_key();
        prev_hash_ = std::string(64, '0');

        std::string cfg_dir;
        if (extract_json_string(config_json, "vault_dir", cfg_dir)) {
            if (!is_safe_path_str(cfg_dir)) {
                std::cerr << "[Evidence Locker] Invalid vault_dir rejected." << std::endl;
                return false;
            }
            vault_dir_ = cfg_dir;
        } else {
            vault_dir_ = "/var/log/sentinel/evidence";
        }

        std::error_code ec;
        std::filesystem::create_directories(vault_dir_, ec);
        if (ec || !write_probe(vault_dir_)) {
            vault_dir_ = "/tmp/sentinel_evidence";
            ec.clear();
            std::filesystem::create_directories(vault_dir_, ec);
        }

        std::string key_path;
        if (extract_json_string(config_json, "ed25519_key_path", key_path)) {
            if (!is_safe_path_str(key_path)) {
                std::cerr << "[Evidence Locker] Invalid ed25519_key_path rejected." << std::endl;
                return false;
            }
            FILE* fp = std::fopen(key_path.c_str(), "rb");
            if (!fp) {
                std::cerr << "[Evidence Locker] Unable to open Ed25519 key file: " << key_path << std::endl;
                return false;
            }
            EVP_PKEY* pkey = PEM_read_PrivateKey(fp, nullptr, nullptr, nullptr);
            std::fclose(fp);
            if (!pkey || EVP_PKEY_base_id(pkey) != EVP_PKEY_ED25519) {
                if (pkey) EVP_PKEY_free(pkey);
                std::cerr << "[Evidence Locker] Key file is not a valid Ed25519 private key." << std::endl;
                return false;
            }
            signing_key_ = pkey;
        }

        std::cout << "[Evidence Locker] Active (dir=" << vault_dir_
                  << ", sha256_chain=enabled, ed25519="
                  << (signing_key_ ? "loaded" : "unsigned_no_key_configured") << ")." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        if (event.level < blackbox::ThreatLevel::Critical) {
            return;
        }

        std::lock_guard<std::mutex> lock(mutex_);
        const auto ts_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                               event.timestamp.time_since_epoch())
                               .count();

        std::ostringstream rec;
        rec << "{"
            << "\"prev_sha256\":\"" << prev_hash_ << "\","
            << "\"event_id\":" << event.event_id << ","
            << "\"timestamp_ns\":" << ts_ns << ","
            << "\"source_ip\":\"" << json_escape(event.source_ip) << "\","
            << "\"destination_ip\":\"" << json_escape(event.destination_ip) << "\","
            << "\"port\":" << event.port << ","
            << "\"anomaly_score\":" << std::fixed << std::setprecision(4) << event.anomaly_score << ","
            << "\"description\":\"" << json_escape(event.description) << "\""
            << "}";
        const std::string payload = rec.str();

        std::string digest_hex;
        if (!sha256_hex(payload, digest_hex)) {
            std::cerr << "[Evidence Locker] SHA-256 sealing failed for Event #" << event.event_id << std::endl;
            return;
        }

        std::string sig_status = "unsigned_no_key_configured";
        std::string sig_hex;
        if (signing_key_) {
            EVP_MD_CTX* mctx = EVP_MD_CTX_new();
            size_t sig_len = 64;
            std::array<uint8_t, 64> sig{};
            if (mctx &&
                EVP_DigestSignInit(mctx, nullptr, nullptr, nullptr, signing_key_) == 1 &&
                EVP_DigestSign(mctx, sig.data(), &sig_len,
                               reinterpret_cast<const unsigned char*>(payload.data()), payload.size()) == 1) {
                sig_hex = to_hex(sig.data(), sig_len);
                sig_status = "ed25519_verified";
            } else {
                sig_status = "ed25519_sign_failed";
            }
            if (mctx) EVP_MD_CTX_free(mctx);
        }

        const std::string fname = "evidence_event_" + std::to_string(event.event_id) + ".json";
        const std::filesystem::path out_path = vault_dir_ / fname;
        const std::filesystem::path sha_path = vault_dir_ / (fname + ".sha256");

        std::ostringstream envelope;
        envelope << "{\"record\":" << payload
                 << ",\"sha256\":\"" << digest_hex << "\""
                 << ",\"signature_status\":\"" << sig_status << "\""
                 << ",\"ed25519_sig\":\"" << sig_hex << "\"}\n";

        if (write_file_0600(out_path, envelope.str()) &&
            write_file_0600(sha_path, digest_hex + "  " + fname + "\n")) {
            prev_hash_ = digest_hex;
            std::cout << "[Evidence Locker] Sealed Event #" << event.event_id
                      << " sha256=" << digest_hex.substr(0, 16)
                      << "... (" << sig_status << ") -> " << out_path << std::endl;
        } else {
            std::cerr << "[Evidence Locker] Failed persisting evidence for Event #" << event.event_id << std::endl;
        }
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        release_key();
        std::cout << "[Evidence Locker] Shut down." << std::endl;
    }

private:
    static bool write_probe(const std::filesystem::path& dir) {
        const std::filesystem::path probe = dir / (".probe_" + std::to_string(::getpid()));
        const int fd = ::open(probe.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (fd < 0) return false;
        ::close(fd);
        std::error_code ec;
        std::filesystem::remove(probe, ec);
        return true;
    }

    void release_key() {
        if (signing_key_) {
            EVP_PKEY_free(signing_key_);
            signing_key_ = nullptr;
        }
    }

    std::mutex mutex_;
    std::filesystem::path vault_dir_{"/var/log/sentinel/evidence"};
    std::string prev_hash_{std::string(64, '0')};
    EVP_PKEY* signing_key_{nullptr};
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new EvidenceLockerPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}