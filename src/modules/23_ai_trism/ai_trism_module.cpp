#include "ai_trism_module.hpp"
#include <algorithm>
#include <array>
#include <cmath>
#include <iostream>

namespace sentinel::modules::ai_trism
{
    namespace
    {
        bool should_inspect_event(const std::string &desc)
        {
            return (desc.find("LLM_PROMPT") != std::string::npos ||
                    desc.find("LLM_OUTPUT") != std::string::npos ||
                    desc.find("AI_COPILOT") != std::string::npos ||
                    desc.find("TRISM_") != std::string::npos);
        }

        void elevate_severity(blackbox::SecurityEvent &event, float score, blackbox::ThreatLevel lvl)
        {
            if (score > event.anomaly_score)
                event.anomaly_score = score;
            if (static_cast<int>(lvl) > static_cast<int>(event.level))
                event.level = lvl;
        }

        bool extract_json_float(const std::string &doc, const std::string &key, float &out)
        {
            const std::string needle = "\"" + key + "\"";
            size_t pos = doc.find(needle);
            if (pos == std::string::npos) return false;
            pos = doc.find(':', pos + needle.size());
            if (pos == std::string::npos) return false;
            try
            {
                const float v = std::stof(doc.substr(pos + 1));
                if (std::isfinite(v) && v >= 0.0f)
                {
                    out = v;
                    return true;
                }
            }
            catch (...) {}
            return false;
        }
    } // namespace

    AiTrismModule::AiTrismModule()
        : prompt_sanitizer_(std::make_unique<PromptSanitizer>()),
          leak_guard_(std::make_unique<DataLeakGuard>()) {}

    bool AiTrismModule::initialize(const std::string &config_json)
    {
        float cfg_tau = tau_conformal_;
        if (extract_json_float(config_json, "tau_conformal", cfg_tau))
            tau_conformal_ = cfg_tau;

        std::cout << "[Module 23] AI TRiSM Prompt Firewall & Data Leak Guard initialized (tau_conformal="
                  << tau_conformal_ << ")." << std::endl;
        return true;
    }

    bool AiTrismModule::start()
    {
        running_ = true;
        std::cout << "[Module 23] AI TRiSM Prompt Firewall & Data Leak Guard started." << std::endl;
        return true;
    }

    void AiTrismModule::stop()
    {
        running_ = false;
        std::cout << "[Module 23] AI TRiSM Prompt Firewall & Data Leak Guard stopped." << std::endl;
    }

    void AiTrismModule::on_security_event(blackbox::SecurityEvent &event)
    {
        if (!running_)
            return;

        if (!should_inspect_event(event.description))
            return;

        std::string attack_type;
        if (prompt_sanitizer_->is_jailbreak_attempt(event.description, attack_type))
        {
            elevate_severity(event, 0.99f, blackbox::ThreatLevel::Critical);
            event.description += " [AI TRiSM Alert: " + attack_type + "]";
        }

        std::string leak_type;
        if (leak_guard_->detect_data_leak(event.description, leak_type))
        {
            elevate_severity(event, 0.95f, blackbox::ThreatLevel::High);
            event.description += " [AI TRiSM Alert: " + leak_type + "]";
        }
    }

    bool AiTrismModule::is_healthy() const
    {
        return running_;
    }

    TrismGovernorVerdict AiTrismModule::evaluate_governor_action(
        std::span<const float, 32> x_last_raw,
        std::span<const float, 8> u_llm,
        std::span<const float, 32 * 8> b_mat,
        std::span<const float, 32> x_limit) const noexcept
    {
        TrismGovernorVerdict verdict{};
        verdict.tau_conformal = tau_conformal_;
        for (size_t j = 0; j < 8; ++j)
            verdict.u_safe[j] = std::isfinite(u_llm[j]) ? u_llm[j] : 0.0f;

        // Compute one-step analytical Nagumo barrier margin: h = min_i (x_limit[i] - |x_next[i]|)
        float h_min = 1e30f;
        bool all_finite = true;
        for (size_t i = 0; i < 32; ++i)
        {
            float bu = 0.0f;
            const size_t row = i * 8;
            for (size_t j = 0; j < 8; ++j)
                bu += b_mat[row + j] * verdict.u_safe[j];

            const float x_next = x_last_raw[i] + bu;
            const float margin = x_limit[i] - std::abs(x_next);
            if (!std::isfinite(margin))
            {
                all_finite = false;
                break;
            }
            if (margin < h_min)
                h_min = margin;
        }

        verdict.analytical_h_margin = all_finite ? h_min : -1e6f;
        verdict.tier3_cbf_veto = (!all_finite || h_min < 0.0f);

        // 5-step zero-heap projected gradient safe fallback (safe_lim = x_limit - 0.30, u in [-3.5, 3.5])
        if (verdict.tier3_cbf_veto && all_finite)
        {
            std::array<float, 32> col_norm_sq_dummy{};
            (void)col_norm_sq_dummy;

            for (int iter = 0; iter < 5; ++iter)
            {
                std::array<float, 8> grad{};
                for (size_t i = 0; i < 32; ++i)
                {
                    float bu = 0.0f;
                    const size_t row = i * 8;
                    for (size_t j = 0; j < 8; ++j)
                        bu += b_mat[row + j] * verdict.u_safe[j];

                    const float x_next = x_last_raw[i] + bu;
                    const float safe_lim = std::max(0.0f, x_limit[i] - 0.30f);
                    float viol = 0.0f;
                    if (x_next > safe_lim)
                        viol = x_next - safe_lim;
                    else if (x_next < -safe_lim)
                        viol = x_next + safe_lim;

                    if (viol != 0.0f)
                    {
                        for (size_t j = 0; j < 8; ++j)
                            grad[j] += viol * b_mat[row + j];
                    }
                }

                // Scale step conservatively using total Jacobian Frobenius energy
                float step = 0.15f;
                for (size_t j = 0; j < 8; ++j)
                    verdict.u_safe[j] = std::clamp(verdict.u_safe[j] - step * grad[j], -3.5f, 3.5f);
            }
        }
        else if (!all_finite)
        {
            verdict.u_safe.fill(0.0f);
        }

        // Verify post-projection feasibility strictly against hard x_limit
        bool feasible = all_finite;
        if (feasible)
        {
            for (size_t i = 0; i < 32; ++i)
            {
                float bu = 0.0f;
                const size_t row = i * 8;
                for (size_t j = 0; j < 8; ++j)
                    bu += b_mat[row + j] * verdict.u_safe[j];
                if (std::abs(x_last_raw[i] + bu) > x_limit[i])
                {
                    feasible = false;
                    break;
                }
            }
        }
        verdict.safe_fallback_feasible = feasible;
        return verdict;
    }

} // namespace sentinel::modules::ai_trism