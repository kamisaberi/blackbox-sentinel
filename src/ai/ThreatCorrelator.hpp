#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace sentinel::ai
{

    enum class ModalityType : uint8_t
    {
        CYBER_SCADA = 0,
        THERMAL,
        VIBRATION,
        PRESSURE,
        CHEMICAL,
        ELECTRICAL,
        CUSTOM
    };

    enum class RuleConditionOp : uint8_t
    {
        GREATER_THAN = 0,
        LESS_THAN,
        OUT_OF_BOUNDS
    };

    enum class CorrelationAction : uint8_t
    {
        PASS = 0,
        ALERT_ONLY,
        KERNEL_DROP_AND_ISOLATE
    };

    enum class CausalClass : uint8_t
    {
        BENIGN = 0,
        SENSOR_FAULT = 1,
        CYBER_ATTACK = 2,
        INVALID = 3
    };

    struct FrontierTelemetry
    {
        double neural_risk{0.0};            // F1
        double barrier_h{0.5};              // F1, F14
        double physical_residual{0.0};      // F2
        double causal_intervention{0.0};    // F2
        int32_t d_beta0{0};                 // F3
        int32_t d_beta1{0};                 // F3
        double gnn_dirichlet_energy{0.0};   // F4
        double pinn_pde_residual{0.0};      // F5
        std::array<float, 4> fno_modes{0.0f, 0.0f, 0.0f, 0.0f}; // F6
        double koopman_err{0.0};            // F7
        double wavelet_thd_pct{0.0};        // F8
        double packet_mae_loss{0.0};        // F9
        double infonce_cosine_sim{1.0};     // F10
        double rl_u_policy{0.0};            // F11
        double rl_u_min{-1.0};              // F11
        double rl_u_max{1.0};               // F11
        double ssm_dt_s{0.01};              // F12
        double ssm_tau_s{0.1};              // F12
        double diffusion_val{0.5};          // F13
        double diffusion_lo{0.0};           // F13
        double diffusion_hi{1.0};           // F13
        double ttt_weight_delta_l2{0.0};    // F14
    };

    struct FrontierGateReport
    {
        bool all_safe{false};
        uint32_t failed_mask{0U}; // Bit (k-1) set when gate Fk fails
        CausalClass f2_diagnosis{CausalClass::INVALID};
        double f11_shielded_action{0.0};
        double f12_decay{0.0};
    };

    struct SensorDefinition
    {
        uint32_t sensor_id;
        std::string name;
        ModalityType modality;
        std::string unit;
        double min_physical_bound;
        double max_physical_bound;
        double warning_threshold;
        double critical_threshold;
    };

    struct SensorReading
    {
        uint32_t sensor_id;
        double value;
        uint64_t timestamp_ns;
        uint32_t status_flags; // 0 = NORMAL
    };

    struct CorrelationRule
    {
        uint32_t rule_id;
        std::string rule_name;
        uint32_t cyber_sensor_id;
        uint32_t expected_cyber_status;
        uint32_t physical_sensor_id;
        RuleConditionOp condition_op;
        double trigger_value;
        CorrelationAction action;
        float base_threat_score;
    };

    struct CorrelationVerdict
    {
        bool is_threat{false};
        float threat_score{0.0f};
        uint32_t triggered_rule_id{0};
        CorrelationAction action{CorrelationAction::PASS};
        std::string threat_name;
        std::string explanation;
    };

    class ThreatCorrelator
    {
    public:
        ThreatCorrelator() = default;
        ~ThreatCorrelator() = default;

        // Load configuration from YAML file path
        bool load_config_yaml(const std::string &yaml_path);

        // Register dynamic sensors and rules
        bool register_sensor(const SensorDefinition &def);
        bool add_rule(const CorrelationRule &rule);

        // Live Telemetry Ingestion (Fast-path)
        void update_sensor_reading(const SensorReading &reading);

        // Evaluation Engine
        [[nodiscard]] CorrelationVerdict evaluate(uint32_t triggering_sensor_id) const;

        // Frontier F2 Causal Sensor Fault vs. Cyber Attack Disentangler
        [[nodiscard]] static CausalClass classify_frontier_f2(
            double physical_residual,
            double causal_intervention_effect,
            double tau_res = 0.5,
            double tau_int = 0.35) noexcept;

        // Unified Zero-Heap Evaluation Across Frontier Gates F1-F14
        [[nodiscard]] static FrontierGateReport evaluate_frontier_gates(
            const FrontierTelemetry &t) noexcept;

        [[nodiscard]] size_t sensor_count() const noexcept;
        [[nodiscard]] size_t rule_count() const noexcept;

    private:
        mutable std::shared_mutex config_mutex_;
        std::unordered_map<uint32_t, SensorDefinition> sensors_;
        std::vector<CorrelationRule> rules_;

        mutable std::shared_mutex telemetry_mutex_;
        std::unordered_map<uint32_t, SensorReading> latest_readings_;
    };

} // namespace sentinel::ai