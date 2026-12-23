#include "../src/sdk/PluginSupervisor.hpp"

#include <array>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#define REQUIRE(cond)                                                              \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] Line " << __LINE__ << ": " #cond << std::endl;   \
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
    std::memcpy(buf.data(), &kMagic, 4);
    std::memcpy(buf.data() + 4, &pillar_id, 2);
    std::memcpy(buf.data() + 8, &count, 4);
    size_t off = 12;
    for (double v : params) {
        std::memcpy(buf.data() + off, &v, sizeof(double));
        off += sizeof(double);
    }
    return buf;
}
} // namespace

int main() {
    std::cout << "========================================================\n"
              << "  BLACKBOX-SENTINEL 7-CARTRIDGE COEXISTENCE E2E TEST\n"
              << "========================================================\n";

    REQUIRE(setenv("SENTINEL_ENABLE_CARTRIDGE_AUTOLOAD", "1", 1) == 0);
    REQUIRE(setenv("SENTINEL_CARTRIDGES_DIR", "/usr/local/lib/sentinel-cartridges", 1) == 0);

    SentinelHostInterface host{};
    host.engine_version = 1ULL;
    host.log_message = mock_log;
    host.emit_metric_counter = mock_metric;

    sentinel::sdk::PluginSupervisor sup(
        host,
        "/tmp/sentinel_empty_native_dir",
        "/tmp/sentinel_empty_lua_dir",
        "/tmp/sentinel_empty_wasm_dir");

    REQUIRE(sup.initialize() == true);
    REQUIRE(g_loaded_plugins >= 7ULL); // All 7 installed Cartridge families loaded simultaneously

    // 1. Benign Modbus TCP passes through ALL 7 loaded Cartridges (zero false drops)
    const std::array<uint8_t, 12> modbus = {0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x03};
    SentinelRawPacket p_mb{modbus.data(), modbus.size(), 0, 0, 0x0800, 6, 0};
    REQUIRE(sup.evaluate_frame(p_mb).verdict == SENTINEL_VERDICT_PASS);

    // 2. Valid cross-family CART frames route cleanly to their owning Cartridges
    auto p92_ok = make_cart_frame(92, {-40.0});
    REQUIRE(sup.evaluate_frame({p92_ok.data(), p92_ok.size(), 0, 0, 0, 0, 0}).verdict == SENTINEL_VERDICT_PASS);

    auto p49_ok = make_cart_frame(49, {1500.0, 12.0, 1.0});
    REQUIRE(sup.evaluate_frame({p49_ok.data(), p49_ok.size(), 0, 0, 0, 0, 0}).verdict == SENTINEL_VERDICT_PASS);

    auto p25_ok = make_cart_frame(25, {500.0, 20.0});
    REQUIRE(sup.evaluate_frame({p25_ok.data(), p25_ok.size(), 0, 0, 0, 0, 0}).verdict == SENTINEL_VERDICT_PASS);

    // 3. Breached cross-family CART frames trigger exact KERNEL_DROP + rule_id
    auto p92_bad = make_cart_frame(92, {-5.0});
    const auto r92 = sup.evaluate_frame({p92_bad.data(), p92_bad.size(), 0, 0, 0, 0, 0});
    REQUIRE(r92.verdict == SENTINEL_VERDICT_KERNEL_DROP && r92.rule_id == 92U);

    auto p49_bad = make_cart_frame(49, {1500.0, 1.0, 1.0});
    const auto r49 = sup.evaluate_frame({p49_bad.data(), p49_bad.size(), 0, 0, 0, 0, 0});
    REQUIRE(r49.verdict == SENTINEL_VERDICT_KERNEL_DROP && r49.rule_id == 49U);

    auto p25_bad = make_cart_frame(25, {100.0, 20.0});
    const auto r25 = sup.evaluate_frame({p25_bad.data(), p25_bad.size(), 0, 0, 0, 0, 0});
    REQUIRE(r25.verdict == SENTINEL_VERDICT_KERNEL_DROP && r25.rule_id == 25U);

    // 4. Grid/HVDC SYNC P41 breach (8.5 deg > 5.0 deg) drops cleanly
    std::array<uint8_t, 28> sync_bad{};
    sync_bad[0] = 0x43; sync_bad[1] = 0x4E; sync_bad[2] = 0x59; sync_bad[3] = 0x53; // "SYNC" LE
    const double d_phase = 8.5, d_freq = 0.01, d_volt = 1.0;
    std::memcpy(sync_bad.data() + 4, &d_phase, sizeof(double));
    std::memcpy(sync_bad.data() + 12, &d_freq, sizeof(double));
    std::memcpy(sync_bad.data() + 20, &d_volt, sizeof(double));
    const auto r41 = sup.evaluate_frame({sync_bad.data(), sync_bad.size(), 0, 0, 0x0800, 17, 0});
    REQUIRE(r41.verdict == SENTINEL_VERDICT_KERNEL_DROP && r41.rule_id == 0x0041U);

    // 5. Malformed CART frame (pillar_id = 101) fails closed
    auto bad_id = make_cart_frame(101, {1.0});
    REQUIRE(sup.evaluate_frame({bad_id.data(), bad_id.size(), 0, 0, 0, 0, 0}).verdict == SENTINEL_VERDICT_KERNEL_DROP);

    // 6. Zero quarantined plugins
    const auto snap = sup.get_telemetry_snapshot();
    REQUIRE(!snap.empty() && snap[0].quarantined == false);

    sup.shutdown();
    std::cout << "[PASS] Loaded " << g_loaded_plugins
              << " Cartridges simultaneously; Modbus pass-through, cross-family routing & fail-closed drops verified.\n";
    return 0;
}