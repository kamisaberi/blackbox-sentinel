#pragma once

#include <string>
#include <utility>
#include <vector>

namespace sentinel::modules::ai_trism {

class PromptSanitizer {
public:
    PromptSanitizer();
    ~PromptSanitizer() = default;

    bool is_jailbreak_attempt(const std::string& input_prompt, std::string& out_attack_type);

    // Purely additive Tier-1 normalization and risk scoring helpers
    static std::string normalize_prompt(const std::string& input_prompt);
    float compute_prompt_risk_score(const std::string& input_prompt, std::string& out_attack_type);

private:
    std::vector<std::pair<std::string, std::string>> jailbreak_patterns_;
};

} // namespace sentinel::modules::ai_trism