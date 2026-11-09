#include "ThreatCorrelator.hpp"
#if defined(SENTINEL_HAS_CENTURY_PILLARS)
#include <century/frontier_f1_f14.hpp>
#endif
#include <cmath>
#include <iomanip>
#include <span>
#include <sstream>

namespace sentinel::ai
{

    namespace
    {
        const char *causal_label(CausalClass c) noexcept
        {
            switch (c)
            {
            case CausalClass::BENIGN:       return "BENIGN";
            case CausalClass::SENSOR_FAULT: return "SENSOR_FAULT";
            case CausalClass::CYBER_ATTACK: return "CYBER_ATTACK";
            case CausalClass::INVALID:      return "INVALID";
            }
            return "INVALID";
        }
    } // namespace

    bool ThreatCorrelator::register_sensor(const SensorDefinition &def)
    {
        std::unique_lock<std::shared_mutex> lock(config_mutex_);
        sensors_[def.sensor_id] = def;
        return true;
    }

    bool ThreatCorrelator::add_rule(const CorrelationRule &rule)
    {
        std::unique_lock<std::shared_mutex> lock(config_mutex_);
        rules_.push_back(rule);
        return true;
    }

    void ThreatCorrelator::update_sensor_reading(const SensorReading &reading)
    {
        std::unique_lock<std::shared_mutex> lock(telemetry_mutex_);
        latest_readings_[reading.sensor_id] = reading;
    }

    CausalClass ThreatCorrelator::classify_frontier_f2(
        double physical_residual,
        double causal_intervention_effect,
        double tau_res,
        double tau_int) noexcept
    {
#if defined(SENTINEL_HAS_CENTURY_PILLARS)
        const auto d = sentinel::century::frontier::f2_disentangle_fault_vs_attack(
            physical_residual, causal_intervention_effect, tau_res, tau_int);
        switch (d)
        {
        case sentinel::century::frontier::CausalDiagnosis::BENIGN:       return CausalClass::BENIGN;
        case sentinel::century::frontier::CausalDiagnosis::SENSOR_FAULT: return CausalClass::SENSOR_FAULT;
        case sentinel::century::frontier::CausalDiagnosis::CYBER_ATTACK: return CausalClass::CYBER_ATTACK;
        case sentinel::century::frontier::CausalDiagnosis::INVALID:      return CausalClass::INVALID;
        }
        return CausalClass::INVALID;
#else
        if (!std::isfinite(physical_residual) || !std::isfinite(causal_intervention_effect) ||
            !std::isfinite(tau_res) || !std::isfinite(tau_int))
        {
            return CausalClass::INVALID;
        }
        if (physical_residual < tau_res) return CausalClass::BENIGN;
        return (causal_intervention_effect >= tau_int) ? CausalClass::CYBER_ATTACK : CausalClass::SENSOR_FAULT;
#endif
    }

    FrontierGateReport ThreatCorrelator::evaluate_frontier_gates(const FrontierTelemetry &t) noexcept
    {
        FrontierGateReport r{};
#if defined(SENTINEL_HAS_CENTURY_PILLARS)
        namespace fr = sentinel::century::frontier;
        if (!fr::f1_neuro_symbolic_cbf_pass(t.neural_risk, t.barrier_h))                 r.failed_mask |= (1U << 0U);
        r.f2_diagnosis = classify_frontier_f2(t.physical_residual, t.causal_intervention);
        if (r.f2_diagnosis == CausalClass::CYBER_ATTACK ||
            r.f2_diagnosis == CausalClass::INVALID)                                       r.failed_mask |= (1U << 1U);
        if (!fr::f3_betti_persistence_safe(t.d_beta0, t.d_beta1))                         r.failed_mask |= (1U << 2U);
        if (!fr::f4_gnn_laplacian_safe(t.gnn_dirichlet_energy))                           r.failed_mask |= (1U << 3U);
        if (!fr::f5_pinn_pde_residual_safe(t.pinn_pde_residual))                          r.failed_mask |= (1U << 4U);
        if (!fr::f6_fno_spectral_safe(std::span<const float>(t.fno_modes)))               r.failed_mask |= (1U << 5U);
        if (!fr::f7_koopman_linear_safe(t.koopman_err))                                   r.failed_mask |= (1U << 6U);
        if (!fr::f8_wavelet_thd_safe(t.wavelet_thd_pct))                                  r.failed_mask |= (1U << 7U);
        if (!fr::f9_packet_mae_safe(t.packet_mae_loss))                                   r.failed_mask |= (1U << 8U);
        if (!fr::f10_crossbus_infonce_safe(t.infonce_cosine_sim))                         r.failed_mask |= (1U << 9U);
        r.f11_shielded_action = fr::f11_saferl_shield_action(t.rl_u_policy, t.rl_u_min, t.rl_u_max);
        if (!std::isfinite(t.rl_u_policy) || !std::isfinite(t.rl_u_min) ||
            !std::isfinite(t.rl_u_max) || t.rl_u_min > t.rl_u_max ||
            !std::isfinite(r.f11_shielded_action))                                        r.failed_mask |= (1U << 10U);
        r.f12_decay = fr::f12_liquid_ssm_decay(t.ssm_dt_s, t.ssm_tau_s);
        if (!std::isfinite(r.f12_decay) || r.f12_decay <= 0.0 || r.f12_decay > 1.0)       r.failed_mask |= (1U << 11U);
        if (!fr::f13_physics_diffusion_sample_valid(
                t.diffusion_val, t.diffusion_lo, t.diffusion_hi))                         r.failed_mask |= (1U << 12U);
        if (!fr::f14_ttt_update_allowed(t.ttt_weight_delta_l2, t.barrier_h))              r.failed_mask |= (1U << 13U);
        r.all_safe = (r.failed_mask == 0U);
#else
        (void)t;
        r.all_safe = false;
        r.failed_mask = 0x3FFFU;
#endif
        return r;
    }

    CorrelationVerdict ThreatCorrelator::evaluate(uint32_t triggering_sensor_id) const
    {
        std::shared_lock<std::shared_mutex> config_lock(config_mutex_);
        std::shared_lock<std::shared_mutex> tel_lock(telemetry_mutex_);

        for (const auto &rule : rules_)
        {
            if (rule.cyber_sensor_id != triggering_sensor_id && rule.physical_sensor_id != triggering_sensor_id)
            {
                continue;
            }

            auto cyber_it = latest_readings_.find(rule.cyber_sensor_id);
            auto phys_it = latest_readings_.find(rule.physical_sensor_id);

            if (cyber_it == latest_readings_.end() || phys_it == latest_readings_.end())
            {
                continue;
            }

            const auto &cyber_reading = cyber_it->second;
            const auto &phys_reading = phys_it->second;

            // Fail closed on non-finite physical telemetry or rule threshold
            if (!std::isfinite(phys_reading.value) || !std::isfinite(rule.trigger_value))
            {
                CorrelationVerdict fail_closed;
                fail_closed.is_threat = true;
                fail_closed.threat_score = 1.0f;
                fail_closed.triggered_rule_id = rule.rule_id;
                fail_closed.action = CorrelationAction::KERNEL_DROP_AND_ISOLATE;
                fail_closed.threat_name = "NonFinite_Sensor_Reading_FailClosed";
                fail_closed.explanation = "Fail-closed isolation triggered by non-finite sensor or threshold value on rule [" +
                                          rule.rule_name + "].";
                return fail_closed;
            }

            // Check for Cyber-Physical Discrepancy (e.g., Cyber claims NORMAL while Physical breaches limit)
            if (cyber_reading.status_flags == rule.expected_cyber_status)
            {
                bool condition_triggered = false;
                if (rule.condition_op == RuleConditionOp::GREATER_THAN && phys_reading.value > rule.trigger_value)
                {
                    condition_triggered = true;
                }
                else if (rule.condition_op == RuleConditionOp::LESS_THAN && phys_reading.value < rule.trigger_value)
                {
                    condition_triggered = true;
                }
                else if (rule.condition_op == RuleConditionOp::OUT_OF_BOUNDS)
                {
                    const auto def_it = sensors_.find(rule.physical_sensor_id);
                    if (def_it != sensors_.end())
                    {
                        const auto &def = def_it->second;
                        if (!std::isfinite(def.min_physical_bound) ||
                            !std::isfinite(def.max_physical_bound) ||
                            phys_reading.value < def.min_physical_bound ||
                            phys_reading.value > def.max_physical_bound)
                        {
                            condition_triggered = true;
                        }
                    }
                    else if (std::abs(phys_reading.value) > std::abs(rule.trigger_value))
                    {
                        condition_triggered = true;
                    }
                }

                if (condition_triggered)
                {
                    const double phys_res = std::abs(phys_reading.value - rule.trigger_value);
                    const double cyber_mismatch = (cyber_reading.status_flags == 0U) ? 1.0 : 0.0;
                    const CausalClass f2 = classify_frontier_f2(phys_res, cyber_mismatch);

                    CorrelationVerdict verdict;
                    verdict.is_threat = true;
                    verdict.threat_score = rule.base_threat_score;
                    verdict.triggered_rule_id = rule.rule_id;
                    verdict.action = rule.action;
                    verdict.threat_name = rule.rule_name;

                    std::ostringstream ss;
                    ss << "Cross-Modal Anomaly [" << rule.rule_name << "] (F2=" << causal_label(f2)
                       << "): Cyber Channel #" << rule.cyber_sensor_id
                       << " reported status=" << cyber_reading.status_flags
                       << ", Physical Sensor #" << rule.physical_sensor_id
                       << " breached threshold with value "
                       << std::fixed << std::setprecision(2) << phys_reading.value
                       << " (Trigger Threshold: " << rule.trigger_value << ")";
                    verdict.explanation = ss.str();

                    return verdict;
                }
            }
        }

        return CorrelationVerdict{};
    }

    size_t ThreatCorrelator::sensor_count() const noexcept
    {
        std::shared_lock<std::shared_mutex> lock(config_mutex_);
        return sensors_.size();
    }

    size_t ThreatCorrelator::rule_count() const noexcept
    {
        std::shared_lock<std::shared_mutex> lock(config_mutex_);
        return rules_.size();
    }

} // namespace sentinel::ai