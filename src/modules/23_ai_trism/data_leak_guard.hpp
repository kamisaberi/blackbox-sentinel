#pragma once

#include <string>
#include <utility>
#include <vector>

namespace sentinel::modules::ai_trism {

class DataLeakGuard {
public:
    DataLeakGuard();
    ~DataLeakGuard() = default;

    bool detect_data_leak(const std::string& llm_output_text, std::string& out_finding);

    // Purely additive redaction helper replacing detected secret values with [REDACTED]
    std::string redact_sensitive_tokens(const std::string& llm_output_text) const;

private:
    std::vector<std::pair<std::string, std::string>> secret_patterns_;
};

} // namespace sentinel::modules::ai_trism