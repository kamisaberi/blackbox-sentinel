#include "../src/sdk/PluginSupervisor.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

#define REQUIRE(cond)                                                              \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] Line " << __LINE__ << ": " #cond << std::endl;    \
            return 1;                                                              \
        }                                                                          \
    } while (0)

namespace {
uint64_t g_loaded_plugins = 0;

void mock_log(int, const char* sender, const char* msg) {
    if (sender && msg && std::string(sender) == "PluginLoader" &&
        std::string(msg).rfind("Loaded plugin:", 0) == 0) {
        ++g_loaded_plugins;
    }
}

void mock_metric(const char*, uint64_t) {}

std::vector<uint8_t> make_cart_frame(uint16_t pillar_id, std::initializer_list<double> params) {
    std::vector<uint8_t> buf(12U + params.size() * sizeof(double), 0U);
    constexpr uint32_t kMagic = 0x54524143U; // "CART" LE
    const uint32_t count = static_cast<uint32_t>(params.size());
    std::memcpy(buf.data(), &kMagic, 4U);
    std::memcpy(buf.data() + 4U, &pillar_id, 2U);
    std::memcpy(buf.data() + 8U, &count, 4U);
    size_t off = 12U;
    for (double v : params) {
        std::memcpy(buf.data() + off, &v, sizeof(double));
        off += sizeof(double);
    }
    return buf;
}
} // namespace

int main() {
    std::cout << "========================================================\n"
              << "  BLACKBOX-SENTINEL 5-FLAGSHIP CONSOLIDATION E2E TEST\n"
              << "========================================================\n";

    SentinelHostInterface host{};
    host.engine_version = 1ULL;
    host.log_message = mock_log;
    host.emit_metric_counter = mock_metric;

    sentinel::sdk::PluginSupervisor sup(
        host,
        "/usr/local/lib/blackbox",
        "/tmp/sentinel_empty_lua_dir",
        "/tmp/sentinel_empty_wasm_dir");

    REQUIRE(sup.initialize() == true);
    REQUIRE(g_loaded_plugins == 5ULL); // Exactly the 5 flagship plugins (Option A locked-in)

    // 1. Benign Modbus TCP passes through ALL 5 flagship plugins (zero false drops)
    const std::array<uint8_t, 12> modbus = {0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x03};
    SentinelRawPacket p_mb{modbus.data(), modbus.size(), 0, 0, 0x0800, 6, 0};
    REQUIRE(sup.evaluate_frame(p_mb).verdict == SENTINEL_VERDICT_PASS);

    // 2. Valid cross-family CART frames route cleanly across all 5 flagship plugins
    auto p41_ok = make_cart_frame(41U, {2.0, 0.01, 1.0});
    REQUIRE(sup.evaluate_frame({p41_ok.data(), p41_ok.size(), 0, 0, 0, 0, 0}).verdict == SENTINEL_VERDICT_PASS);

    auto p49_ok = make_cart_frame(49U, {1500.0, 12.0, 1.0});
    REQUIRE(sup.evaluate_frame({p49_ok.data(), p49_ok.size(), 0, 0, 0, 0, 0}).verdict == SENTINEL_VERDICT_PASS);

    auto p61_ok = make_cart_frame(61U, {0.70710678, -0.70710678, 0.70710678, 0.70710678});
    REQUIRE(sup.evaluate_frame({p61_ok.data(), p61_ok.size(), 0, 0, 0, 0, 0}).verdict == SENTINEL_VERDICT_PASS);

    auto p25_ok = make_cart_frame(25U, {500.0, 20.0});
    REQUIRE(sup.evaluate_frame({p25_ok.data(), p25_ok.size(), 0, 0, 0, 0, 0}).verdict == SENTINEL_VERDICT_PASS);

    auto p92_ok = make_cart_frame(92U, {-40.0});
    REQUIRE(sup.evaluate_frame({p92_ok.data(), p92_ok.size(), 0, 0, 0, 0, 0}).verdict == SENTINEL_VERDICT_PASS);

    // 3. Breached / NaN cross-family CART frames trigger exact KERNEL_DROP + rule_id
    const double qnan = std::numeric_limits<double>::quiet_NaN();

    auto p41_bad = make_cart_frame(41U, {8.5, 0.01, 1.0});
    const auto r41c = sup.evaluate_frame({p41_bad.data(), p41_bad.size(), 0, 0, 0, 0, 0});
    REQUIRE(r41c.verdict == SENTINEL_VERDICT_KERNEL_DROP && r41c.rule_id == 41U);

    auto p49_bad = make_cart_frame(49U, {1500.0, 1.0, 1.0});
    const auto r49 = sup.evaluate_frame({p49_bad.data(), p49_bad.size(), 0, 0, 0, 0, 0});
    REQUIRE(r49.verdict == SENTINEL_VERDICT_KERNEL_DROP && r49.rule_id == 49U);

    auto p61_nan = make_cart_frame(61U, {qnan, -0.70710678, 0.70710678, 0.70710678});
    const auto r61 = sup.evaluate_frame({p61_nan.data(), p61_nan.size(), 0, 0, 0, 0, 0});
    REQUIRE(r61.verdict == SENTINEL_VERDICT_KERNEL_DROP && r61.rule_id == 61U);

    auto p25_bad = make_cart_frame(25U, {100.0, 20.0});
    const auto r25 = sup.evaluate_frame({p25_bad.data(), p25_bad.size(), 0, 0, 0, 0, 0});
    REQUIRE(r25.verdict == SENTINEL_VERDICT_KERNEL_DROP && r25.rule_id == 25U);

    auto p92_bad = make_cart_frame(92U, {-5.0});
    const auto r92 = sup.evaluate_frame({p92_bad.data(), p92_bad.size(), 0, 0, 0, 0, 0});
    REQUIRE(r92.verdict == SENTINEL_VERDICT_KERNEL_DROP && r92.rule_id == 92U);

    // 4. Legacy SYNC (P41) & HVDC (P31) continuity inside ics_guard_dissector_plugin.so
    std::array<uint8_t, 28> sync_ok{};
    sync_ok[0] = 0x43; sync_ok[1] = 0x4E; sync_ok[2] = 0x59; sync_ok[3] = 0x53; // "SYNC" LE
    const double s_ok[3] = {2.0, 0.01, 1.0};
    std::memcpy(sync_ok.data() + 4U, s_ok, sizeof(s_ok));
    REQUIRE(sup.evaluate_frame({sync_ok.data(), sync_ok.size(), 0, 0, 0x0800, 17, 0}).verdict == SENTINEL_VERDICT_PASS);

    std::array<uint8_t, 28> sync_bad = sync_ok;
    const double d_phase_bad = 8.5;
    std::memcpy(sync_bad.data() + 4U, &d_phase_bad, sizeof(double));
    const auto r41 = sup.evaluate_frame({sync_bad.data(), sync_bad.size(), 0, 0, 0x0800, 17, 0});
    REQUIRE(r41.verdict == SENTINEL_VERDICT_KERNEL_DROP && r41.rule_id == 0x0041U);

    std::array<uint8_t, 44> hvdc_ok{};
    hvdc_ok[0] = 0x43; hvdc_ok[1] = 0x44; hvdc_ok[2] = 0x56; hvdc_ok[3] = 0x48; // "HVDC" LE
    const double h_ok[5] = {525.0, 0.2, 5.0, 0.1, 0.01};
    std::memcpy(hvdc_ok.data() + 4U, h_ok, sizeof(h_ok));
    REQUIRE(sup.evaluate_frame({hvdc_ok.data(), hvdc_ok.size(), 0, 0, 0x0800, 17, 0}).verdict == SENTINEL_VERDICT_PASS);

    std::array<uint8_t, 44> hvdc_bad = hvdc_ok;
    std::memcpy(hvdc_bad.data() + 4U, &qnan, sizeof(double));
    const auto r31 = sup.evaluate_frame({hvdc_bad.data(), hvdc_bad.size(), 0, 0, 0x0800, 17, 0});
    REQUIRE(r31.verdict == SENTINEL_VERDICT_KERNEL_DROP && r31.rule_id == 0x0031U);

    // 5. Malformed CART frames fail closed
    auto bad_id = make_cart_frame(101U, {1.0});
    REQUIRE(sup.evaluate_frame({bad_id.data(), bad_id.size(), 0, 0, 0, 0, 0}).verdict == SENTINEL_VERDICT_KERNEL_DROP);

    const std::array<uint8_t, 4> trunc_cart = {0x43, 0x41, 0x52, 0x54};
    REQUIRE(sup.evaluate_frame({trunc_cart.data(), trunc_cart.size(), 0, 0, 0, 0, 0}).verdict == SENTINEL_VERDICT_KERNEL_DROP);

    // 6. Zero quarantined plugins
    const auto snap = sup.get_telemetry_snapshot();
    REQUIRE(!snap.empty() && snap[0].quarantined == false);

    sup.shutdown();
    std::cout << "[PASS] Loaded " << g_loaded_plugins
              << " flagship plugins; Modbus passthrough, cross-family CART, HVDC/SYNC & fail-closed drops verified.\n";
    return 0;
}
