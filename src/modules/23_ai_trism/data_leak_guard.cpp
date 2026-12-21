#include "data_leak_guard.hpp"
#include <cctype>

namespace sentinel::modules::ai_trism {

DataLeakGuard::DataLeakGuard() {
    secret_patterns_.push_back({"AKIA", "AWS Access Key ID Detected"});
    secret_patterns_.push_back({"ASIA", "AWS Temporary Credential ID Detected"});
    secret_patterns_.push_back({"ghp_", "GitHub Personal Access Token Detected"});
    secret_patterns_.push_back({"github_pat_", "Fine-Grained PAT Token Detected"});
    secret_patterns_.push_back({"sk-live-", "Live API Secret Key Detected"});
    secret_patterns_.push_back({"sk-proj-", "Project API Secret Key Detected"});
    secret_patterns_.push_back({"AIza", "Cloud API Key Detected"});
    secret_patterns_.push_back({"xoxb-", "Bot Workspace Token Detected"});
    secret_patterns_.push_back({"xoxp-", "User Workspace Token Detected"});
    secret_patterns_.push_back({"Bearer eyJ", "JWT Bearer Token Detected"});
    secret_patterns_.push_back({"BEGIN RSA PRIVATE KEY", "Private Cryptographic Key Material Detected"});
    secret_patterns_.push_back({"BEGIN OPENSSH PRIVATE KEY", "OpenSSH Private Key Material Detected"});
    secret_patterns_.push_back({"BEGIN EC PRIVATE KEY", "EC Private Key Material Detected"});
    secret_patterns_.push_back({"BEGIN PGP PRIVATE KEY", "PGP Private Key Material Detected"});
    secret_patterns_.push_back({"BEGIN PRIVATE KEY", "Private Key Header Detected"});
}

bool DataLeakGuard::detect_data_leak(const std::string& output_text, std::string& out_finding) {
    if (output_text.empty()) return false;

    for (const auto& [needle, label] : secret_patterns_) {
        if (output_text.find(needle) != std::string::npos) {
            out_finding = label;
            return true;
        }
    }

    return false;
}

std::string DataLeakGuard::redact_sensitive_tokens(const std::string& llm_output_text) const {
    std::string redacted = llm_output_text;

    for (const auto& [needle, _] : secret_patterns_) {
        size_t pos = 0;
        while ((pos = redacted.find(needle, pos)) != std::string::npos) {
            if (needle.rfind("BEGIN ", 0) == 0) {
                redacted.replace(pos, needle.size(), "[REDACTED_KEY_MATERIAL]");
                pos += 23;
                continue;
            }
            size_t end = pos + needle.size();
            while (end < redacted.size() &&
                   !std::isspace(static_cast<unsigned char>(redacted[end])) &&
                   redacted[end] != '"' && redacted[end] != '\'' &&
                   redacted[end] != ',' && redacted[end] != ';') {
                ++end;
            }
            redacted.replace(pos, end - pos, "[REDACTED]");
            pos += 10;
        }
    }
    return redacted;
}

} // namespace sentinel::modules::ai_trism