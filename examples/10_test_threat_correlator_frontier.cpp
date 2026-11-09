#include "../src/ai/ThreatCorrelator.hpp"

#include <iostream>
#include <limits>

#define REQUIRE(cond)                                                            \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << "[FAIL] Line " << __LINE__ << ": " #cond << std::endl;  \
            return 1;                                                            \
        }                                                                        \
    } while (0)

int main() {
    using namespace sentinel::ai;

    std::cout << "=================================================================\n"
              << "  BLACKBOX-SENTINEL THREAT CORRELATOR + F1-F14 FRONTIER SUITE\n"
              << "=================================================================\n";

    ThreatCorrelator tc;
    REQUIRE(tc.register_sensor({101U, "SCADA_Cyber", ModalityType::CYBER_SCADA, "flag", 0.0, 1.0, 1.0, 1.0}));
    REQUIRE(tc.register_sensor({201U, "Core_Temp", ModalityType::THERMAL, "C", 20.0, 80.0, 75.0, 80.0}));
    REQUIRE(tc.add_rule({1U, "OverTemp_Mismatch", 101U, 0U, 201U, RuleConditionOp::GREATER_THAN, 80.0,
                         CorrelationAction::KERNEL_DROP_AND_ISOLATE, 0.95f}));
    REQUIRE(tc.add_rule({2U, "Temp_OOB", 101U, 0U, 201U, RuleConditionOp::OUT_OF_BOUNDS, 80.0,
                         CorrelationAction::KERNEL_DROP_AND_ISOLATE, 0.98f}));

    // 1. Nominal PASS
    tc.update_sensor_reading({101U, 0.0, 1ULL, 0U});
    tc.update_sensor_reading({201U, 50.0, 1ULL, 0U});
    REQUIRE(!tc.evaluate(201U).is_threat);

    // 2. GREATER_THAN mismatch -> triggers F2=CYBER_ATTACK annotation
    tc.update_sensor_reading({201U, 95.0, 2ULL, 0U});
    const auto v_gt = tc.evaluate(201U);
    REQUIRE(v_gt.is_threat && v_gt.triggered_rule_id == 1U &&
            v_gt.explanation.find("F2=CYBER_ATTACK") != std::string::npos);

    // 3. OUT_OF_BOUNDS low-side breach (previously silent PASS!)
    tc.update_sensor_reading({201U, 5.0, 3ULL, 0U});
    const auto v_oob = tc.evaluate(201U);
    REQUIRE(v_oob.is_threat && v_oob.triggered_rule_id == 2U);

    // 4. NaN & +Inf fail-closed (previously silent PASS!)
    tc.update_sensor_reading({201U, std::numeric_limits<double>::quiet_NaN(), 4ULL, 0U});
    const auto v_nan = tc.evaluate(201U);
    REQUIRE(v_nan.is_threat && v_nan.action == CorrelationAction::KERNEL_DROP_AND_ISOLATE);

    tc.update_sensor_reading({201U, std::numeric_limits<double>::infinity(), 5ULL, 0U});
    const auto v_inf = tc.evaluate(201U);
    REQUIRE(v_inf.is_threat && v_inf.action == CorrelationAction::KERNEL_DROP_AND_ISOLATE);

    // 5. Frontier F2 causal classification
    REQUIRE(ThreatCorrelator::classify_frontier_f2(0.1, 0.1) == CausalClass::BENIGN);
    REQUIRE(ThreatCorrelator::classify_frontier_f2(0.9, 0.1) == CausalClass::SENSOR_FAULT);
    REQUIRE(ThreatCorrelator::classify_frontier_f2(0.9, 0.8) == CausalClass::CYBER_ATTACK);
    REQUIRE(ThreatCorrelator::classify_frontier_f2(std::numeric_limits<double>::quiet_NaN(), 0.8) == CausalClass::INVALID);

    // 6. Unified F1-F14 Frontier gate evaluation (nominal PASS + bitmask fault detection)
    FrontierTelemetry ok{};
    const auto r_ok = ThreatCorrelator::evaluate_frontier_gates(ok);
    REQUIRE(r_ok.all_safe && r_ok.failed_mask == 0U && r_ok.f11_shielded_action == 0.0 && r_ok.f12_decay > 0.9);

    FrontierTelemetry bad = ok;
    bad.barrier_h = -0.1;               // trips F1 (bit 0) & F14 (bit 13)
    bad.wavelet_thd_pct = 8.0;          // trips F8 (bit 7)
    bad.d_beta0 = std::numeric_limits<int32_t>::min(); // trips F3 (bit 2) safely with no UB
    bad.rl_u_policy = 5.0;              // F11 shields to +1.0
    const auto r_bad = ThreatCorrelator::evaluate_frontier_gates(bad);
    REQUIRE(!r_bad.all_safe);
    REQUIRE((r_bad.failed_mask & (1U << 0U)) != 0U);
    REQUIRE((r_bad.failed_mask & (1U << 2U)) != 0U);
    REQUIRE((r_bad.failed_mask & (1U << 7U)) != 0U);
    REQUIRE((r_bad.failed_mask & (1U << 13U)) != 0U);
    REQUIRE(r_bad.f11_shielded_action == 1.0);

    std::cout << "[PASS] ThreatCorrelator (OUT_OF_BOUNDS, NaN/Inf fail-closed, F2) + F1-F14 unified gate verified.\n";
    return 0;
}