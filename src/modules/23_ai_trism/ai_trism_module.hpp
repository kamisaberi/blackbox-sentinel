#pragma once

#include "sentinel/module_interface.hpp"
#include "prompt_sanitizer.hpp"
#include "data_leak_guard.hpp"
#include <atomic>
#include <memory>
#include <span>

namespace sentinel::modules::ai_trism
{

    struct TrismGovernorVerdict {
        bool  tier1_lexical_veto{false};
        bool  tier3_cbf_veto{false};
        bool  safe_fallback_feasible{true};
        float analytical_h_margin{0.0f};
        float tau_conformal{0.00642f};
        std::array<float, 8> u_safe{};
    };

    class AiTrismModule : public ISentinelModule
    {
    public:
        AiTrismModule();
        ~AiTrismModule() override = default;

        ModuleID get_id() const override { return ModuleID::AI_TRISM; }
        const char *get_name() const override { return "23_ai_trism"; }

        bool initialize(const std::string &config_json) override;
        bool start() override;
        void stop() override;
        void on_security_event(blackbox::SecurityEvent &event) override;
        bool is_healthy() const override;

        // Purely additive Tier-1 + Tier-3 analytical Nagumo CBF governor (zero heap)
        TrismGovernorVerdict evaluate_governor_action(
            std::span<const float, 32> x_last_raw,
            std::span<const float, 8> u_llm,
            std::span<const float, 32 * 8> b_mat,
            std::span<const float, 32> x_limit) const noexcept;

        float tau_conformal() const noexcept { return tau_conformal_; }

    private:
        std::atomic<bool> running_{false};
        float tau_conformal_{0.00642f}; // Calibrated from stage4_six_regime_results.json
        std::unique_ptr<PromptSanitizer> prompt_sanitizer_;
        std::unique_ptr<DataLeakGuard> leak_guard_;
    };

} // namespace sentinel::modules::ai_trism