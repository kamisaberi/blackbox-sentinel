#include "../src/sdk/PluginSupervisor.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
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

struct WireCase {
    uint16_t id;
    uint8_t  count;
    double   ok[8];
    double   bad[8];
};

const std::array<WireCase, 95> kAll95Cases = {{
    // Core Platform Host (10 wire-dispatched directly inside PluginSupervisor)
    {  5, 5, {1.0, 2.0, 2.0, 25.0, 32.0, 0, 0, 0}, {0.0, 2.0, 2.0, 25.0, 32.0, 0, 0, 0}},
    {  6, 3, {1.0, 1.0, 1.0, 0, 0, 0, 0, 0},       {1.0, 0.0, 1.0, 0, 0, 0, 0, 0}},
    {  7, 2, {0.5, 20.0, 0, 0, 0, 0, 0, 0},        {0.5, 120.0, 0, 0, 0, 0, 0, 0}},
    {  8, 2, {4.0, 0.05, 0, 0, 0, 0, 0, 0},        {4.0, 0.5, 0, 0, 0, 0, 0, 0}},
    {  9, 3, {1.0, 0.0, 1.0, 0, 0, 0, 0, 0},       {1.0, 1.0, 0.0, 0, 0, 0, 0, 0}},
    { 11, 4, {1.0, 2.0, 0.5, 0.0, 0, 0, 0, 0},     {2.0, 2.0, 0.5, 0.0, 0, 0, 0, 0}},
    { 15, 2, {10.0, 10.2, 0, 0, 0, 0, 0, 0},       {10.0, 12.0, 0, 0, 0, 0, 0, 0}},
    { 16, 4, {1e6, 2.0, 0.5, 5e5, 0, 0, 0, 0},     {1e6, 0.0, 1.0, 1e5, 0, 0, 0, 0}},
    { 50, 5, {2.0, 0.0, 0.0, 1.0, 5.0, 0, 0, 0},   {6.0, 0.0, 0.0, 1.0, 5.0, 0, 0, 0}},
    {100, 3, {1.0, 1.0, 1.0, 0, 0, 0, 0, 0},       {1.0, 1.0, 0.0, 0, 0, 0, 0, 0}},

    // ics-guard (17)
    { 23, 2, {3.0, 0.005, 0, 0, 0, 0, 0, 0},         {1.5, 0.005, 0, 0, 0, 0, 0, 0}},
    { 26, 5, {0.05, 0.6, 1.0, 0.9, 2.1, 0, 0, 0},    {0.05, 0.6, 1.0, 0.9, 4.0, 0, 0, 0}},
    { 29, 1, {60.0, 0, 0, 0, 0, 0, 0, 0},            {95.0, 0, 0, 0, 0, 0, 0, 0}},
    { 31, 5, {525.0, 0.2, 5.0, 0.1, 0.01, 0, 0, 0},  {900.0, 0.2, 5.0, 0.1, 0.01, 0, 0, 0}},
    { 37, 2, {1e6, 600.0, 0, 0, 0, 0, 0, 0},         {1e4, 600.0, 0, 0, 0, 0, 0, 0}},
    { 41, 3, {2.0, 0.01, 1.0, 0, 0, 0, 0, 0},        {8.5, 0.01, 1.0, 0, 0, 0, 0, 0}},
    { 52, 2, {900.0, 10.0, 0, 0, 0, 0, 0, 0},        {1200.0, 10.0, 0, 0, 0, 0, 0, 0}},
    { 53, 3, {1.0, 5.0, 10.0, 0, 0, 0, 0, 0},        {8.0, 5.0, 10.0, 0, 0, 0, 0, 0}},
    { 60, 3, {2.0, 3.0, 20000.0, 0, 0, 0, 0, 0},     {2.9, 3.0, 20000.0, 0, 0, 0, 0, 0}},
    { 67, 1, {10.0, 0, 0, 0, 0, 0, 0, 0},            {150.0, 0, 0, 0, 0, 0, 0, 0}},
    { 74, 2, {600.0, 400.0, 0, 0, 0, 0, 0, 0},       {800.0, 400.0, 0, 0, 0, 0, 0, 0}},
    { 75, 2, {4.0, 0.5, 0, 0, 0, 0, 0, 0},           {6.0, 0.5, 0, 0, 0, 0, 0, 0}},
    { 76, 3, {99.8, 100.2, 100.0, 0, 0, 0, 0, 0},    {99.0, 101.0, 100.0, 0, 0, 0, 0, 0}},
    { 77, 2, {30.0, 1.0, 0, 0, 0, 0, 0, 0},          {40.0, 1.0, 0, 0, 0, 0, 0, 0}},
    { 78, 2, {8.0, 0.01, 0, 0, 0, 0, 0, 0},          {5.0, 0.01, 0, 0, 0, 0, 0, 0}},
    { 91, 2, {900.0, 2.0, 0, 0, 0, 0, 0, 0},         {950.0, 2.0, 0, 0, 0, 0, 0, 0}},
    { 93, 2, {450.0, 1.0, 0, 0, 0, 0, 0, 0},         {300.0, 1.0, 0, 0, 0, 0, 0, 0}},

    // ccsds-guard (26)
    { 13, 3, {4.0, 1.0, 3.0, 0, 0, 0, 0, 0},               {3.0, 1.0, 3.0, 0, 0, 0, 0, 0}},
    { 19, 1, {2.0, 0, 0, 0, 0, 0, 0, 0},                   {8.0, 0, 0, 0, 0, 0, 0, 0}},
    { 20, 2, {5.0, 15.0, 0, 0, 0, 0, 0, 0},                {20.0, 15.0, 0, 0, 0, 0, 0, 0}},
    { 22, 3, {100.0, 4.0, 0.04, 0, 0, 0, 0, 0},            {300.0, 4.0, 0.04, 0, 0, 0, 0, 0}},
    { 24, 3, {5.0, 0.80, 0.9, 0, 0, 0, 0, 0},              {5.0, 0.10, 0.9, 0, 0, 0, 0, 0}},
    { 28, 2, {5.0, 1e-6, 0, 0, 0, 0, 0, 0},                {0.5, 1e-6, 0, 0, 0, 0, 0, 0}},
    { 30, 2, {0.5, 100.0, 0, 0, 0, 0, 0, 0},               {2.0, 100.0, 0, 0, 0, 0, 0, 0}},
    { 32, 2, {2500.0, 0.5, 0, 0, 0, 0, 0, 0},              {2500.0, 1.5, 0, 0, 0, 0, 0, 0}},
    { 35, 2, {1e-8, 5.0, 0, 0, 0, 0, 0, 0},                {1e-3, 5.0, 0, 0, 0, 0, 0, 0}},
    { 40, 2, {21.0, 0.1, 0, 0, 0, 0, 0, 0},                {15.0, 0.1, 0, 0, 0, 0, 0, 0}},
    { 42, 2, {0.01, 10.0, 0, 0, 0, 0, 0, 0},               {0.1, 10.0, 0, 0, 0, 0, 0, 0}},
    { 44, 2, {3.0, 1.0, 0, 0, 0, 0, 0, 0},                 {12.0, 1.0, 0, 0, 0, 0, 0, 0}},
    { 49, 3, {1500.0, 12.0, 1.0, 0, 0, 0, 0, 0},           {1500.0, 1.0, 1.0, 0, 0, 0, 0, 0}},
    { 54, 4, {1e-4, 0.5, 2000.0, 1500.0, 0, 0, 0, 0},      {1e-4, 0.5, 2000.0, 3000.0, 0, 0, 0, 0}},
    { 56, 5, {1.0, 2.0, 10.0, 10.0, 5.0, 0, 0, 0},         {2.5, 2.0, 10.0, 10.0, 5.0, 0, 0, 0}},
    { 59, 2, {65000.0, 0.1, 0, 0, 0, 0, 0, 0},             {50000.0, 0.1, 0, 0, 0, 0, 0, 0}},
    { 62, 2, {800.0, 1.2, 0, 0, 0, 0, 0, 0},               {900.0, 1.2, 0, 0, 0, 0, 0, 0}},
    { 63, 1, {1.0, 0, 0, 0, 0, 0, 0, 0},                   {5.0, 0, 0, 0, 0, 0, 0, 0}},
    { 66, 4, {1e7, 9.81, 0.01, 9810.0, 0, 0, 0, 0},        {1e7, 9.81, 0.01, 9811.0, 0, 0, 0, 0}},
    { 68, 7, {1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 10.0, 0},      {1.0, 0.0, 0.0, 1.0, 0.0, 0.0, 10.0, 0}},
    { 72, 4, {1.0, 1.5, 0.2, 0.001, 0, 0, 0, 0},           {1.0, 1.5, 0.5, 0.001, 0, 0, 0, 0}},
    { 79, 2, {0.001, 2.0, 0, 0, 0, 0, 0, 0},               {0.1, 2.0, 0, 0, 0, 0, 0, 0}},
    { 80, 2, {0.01, 5.0, 0, 0, 0, 0, 0, 0},                {0.05, 5.0, 0, 0, 0, 0, 0, 0}},
    { 81, 4, {3.0, 6.0, 200.0, 500.0, 0, 0, 0, 0},         {8.0, 6.0, 200.0, 500.0, 0, 0, 0, 0}},
    { 82, 2, {0.02, 2.0, 0, 0, 0, 0, 0, 0},                {0.2, 2.0, 0, 0, 0, 0, 0, 0}},
    { 83, 2, {25.0, 5.0, 0, 0, 0, 0, 0, 0},                {60.0, 5.0, 0, 0, 0, 0, 0, 0}},

    // net-guard (14)
    { 10, 3, {0.03, 5.0, 64.0, 0, 0, 0, 0, 0},                     {0.2, 5.0, 64.0, 0, 0, 0, 0, 0}},
    { 12, 6, {0.1, 0.2, 1.0, 10.0, 1.0, 5.0, 0, 0},                {0.1, 0.2, 1.0, 10.0, 1.0, 15.0, 0, 0}},
    { 27, 4, {12.0, 0.5, 0.5, 1.5, 0, 0, 0, 0},                    {30.0, 0.5, 0.5, 1.5, 0, 0, 0, 0}},
    { 39, 2, {1e-18, 1e-16, 0, 0, 0, 0, 0, 0},                     {1e-14, 1e-16, 0, 0, 0, 0, 0, 0}},
    { 43, 2, {0.5, 10.25, 0, 0, 0, 0, 0, 0},                       {0.5, 10.01, 0, 0, 0, 0, 0, 0}},
    { 51, 2, {0.5, 5.0, 0, 0, 0, 0, 0, 0},                         {1.5, 5.0, 0, 0, 0, 0, 0, 0}},
    { 57, 2, {2.0, 1e-21, 0, 0, 0, 0, 0, 0},                       {20.0, 1e-21, 0, 0, 0, 0, 0, 0}},
    { 61, 4, {0.70710678, -0.70710678, 0.70710678, 0.70710678, 0, 0, 0, 0}, {0.2, -0.2, 0.2, 0.2, 0, 0, 0, 0}},
    { 69, 4, {1.55e-6, 1.8e-4, 1e-4, 0.1, 0, 0, 0, 0},             {1.55e-6, 1.8e-4, 1e-4, 5.0, 0, 0, 0, 0}},
    { 70, 2, {32.0, 64.0, 0, 0, 0, 0, 0, 0},                       {40.0, 64.0, 0, 0, 0, 0, 0, 0}},
    { 71, 3, {1e6, 1e-27, 10.0, 0, 0, 0, 0, 0},                    {1e8, 1e-27, 10.0, 0, 0, 0, 0, 0}},
    { 73, 2, {10.0, 0.2, 0, 0, 0, 0, 0, 0},                        {2.0, 0.2, 0, 0, 0, 0, 0, 0}},
    { 97, 3, {10.0, 100.0, 98.0, 0, 0, 0, 0, 0},                   {30.0, 100.0, 98.0, 0, 0, 0, 0, 0}},
    { 99, 1, {2.5, 0, 0, 0, 0, 0, 0, 0},                           {0.5, 0, 0, 0, 0, 0, 0, 0}},

    // motion-guard (14)
    { 14, 1, {0.2, 0, 0, 0, 0, 0, 0, 0},                   {0.9, 0, 0, 0, 0, 0, 0, 0}},
    { 25, 2, {500.0, 20.0, 0, 0, 0, 0, 0, 0},              {100.0, 20.0, 0, 0, 0, 0, 0, 0}},
    { 33, 2, {0.3, 1200.0, 0, 0, 0, 0, 0, 0},              {1.2, 1200.0, 0, 0, 0, 0, 0, 0}},
    { 38, 2, {0.5, 20.0, 0, 0, 0, 0, 0, 0},                {3.0, 20.0, 0, 0, 0, 0, 0, 0}},
    { 46, 2, {1.0, 2.0, 0, 0, 0, 0, 0, 0},                 {-0.1, 2.0, 0, 0, 0, 0, 0, 0}},
    { 47, 2, {100.0, 0.6, 0, 0, 0, 0, 0, 0},               {100.0, 0.9, 0, 0, 0, 0, 0, 0}},
    { 58, 2, {1.2, 500.0, 0, 0, 0, 0, 0, 0},               {0.2, 500.0, 0, 0, 0, 0, 0, 0}},
    { 65, 5, {5e5, 2e3, 1025.0, 10.0, 2.0, 0, 0, 0},       {5e5, 2e3, 1025.0, 40.0, 2.0, 0, 0, 0}},
    { 84, 1, {1.0, 0, 0, 0, 0, 0, 0, 0},                   {2.5, 0, 0, 0, 0, 0, 0, 0}},
    { 85, 4, {200.0, 18.0, 10.0, 30.0, 0, 0, 0, 0},        {20.0, 18.0, 10.0, 30.0, 0, 0, 0, 0}},
    { 86, 1, {2.5, 0, 0, 0, 0, 0, 0, 0},                   {0.3, 0, 0, 0, 0, 0, 0, 0}},
    { 87, 2, {90.0, 85.0, 0, 0, 0, 0, 0, 0},               {90.0, 50.0, 0, 0, 0, 0, 0, 0}},
    { 88, 1, {80.0, 0, 0, 0, 0, 0, 0, 0},                  {200.0, 0, 0, 0, 0, 0, 0, 0}},
    { 89, 2, {0.01, 1.0, 0, 0, 0, 0, 0, 0},                {0.2, 1.0, 0, 0, 0, 0, 0, 0}},

    // vision-guard (14)
    { 17, 1, {0.2, 0, 0, 0, 0, 0, 0, 0},                           {1.0, 0, 0, 0, 0, 0, 0, 0}},
    { 18, 3, {0.0, 255.0, 8.0, 0, 0, 0, 0, 0},                     {0.0, 0.0, 8.0, 0, 0, 0, 0, 0}},
    { 21, 2, {-80.0, 0.1, 0, 0, 0, 0, 0, 0},                       {-40.0, 0.1, 0, 0, 0, 0, 0, 0}},
    { 34, 4, {1.0, 1.0, 0.95, 50.0, 0, 0, 0, 0},                   {1.0, 1.0, 0.50, 50.0, 0, 0, 0, 0}},
    { 36, 2, {10.0, 1.0, 0, 0, 0, 0, 0, 0},                        {100.0, 1.0, 0, 0, 0, 0, 0, 0}},
    { 48, 4, {40.0, 1.0, 1.0, 1.0, 0, 0, 0, 0},                    {10.0, 1.0, 1.0, 1.0, 0, 0, 0, 0}},
    { 55, 4, {1.0, 0.1, 10.0, 10.0, 0, 0, 0, 0},                   {1.0, 1.0, 100.0, 10.0, 0, 0, 0, 0}},
    { 64, 2, {-35.0, -30.0, 0, 0, 0, 0, 0, 0},                     {-31.0, -30.0, 0, 0, 0, 0, 0, 0}},
    { 90, 1, {1.2, 0, 0, 0, 0, 0, 0, 0},                           {2.5, 0, 0, 0, 0, 0, 0, 0}},
    { 92, 1, {-40.0, 0, 0, 0, 0, 0, 0, 0},                         {-5.0, 0, 0, 0, 0, 0, 0, 0}},
    { 94, 2, {37.0, 5.0, 0, 0, 0, 0, 0, 0},                        {37.5, 5.0, 0, 0, 0, 0, 0, 0}},
    { 95, 6, {100.0, 50.0, 1e-6, 1000.0, 1.0, 0.01, 0, 0},         {40.0, 50.0, 1e-6, 1000.0, 1.0, 0.01, 0, 0}},
    { 96, 1, {60.0, 0, 0, 0, 0, 0, 0, 0},                          {20.0, 0, 0, 0, 0, 0, 0, 0}},
    { 98, 3, {1.5, 1.0, 80.0, 0, 0, 0, 0, 0},                      {0.5, 1.0, 80.0, 0, 0, 0, 0, 0}}
}};

std::vector<uint8_t> make_cart_frame(uint16_t pillar_id, const double* params, uint32_t count) {
    std::vector<uint8_t> buf(12U + static_cast<size_t>(count) * sizeof(double), 0U);
    constexpr uint32_t kMagic = 0x54524143U; // "CART" LE
    std::memcpy(buf.data(), &kMagic, 4U);
    std::memcpy(buf.data() + 4U, &pillar_id, 2U);
    std::memcpy(buf.data() + 8U, &count, 4U);
    if (count > 0U && params != nullptr) {
        std::memcpy(buf.data() + 12U, params, static_cast<size_t>(count) * sizeof(double));
    }
    return buf;
}
} // namespace

int main() {
    std::cout << "=================================================================\n"
              << "  BLACKBOX-SENTINEL UNIFIED 95/95 WIRE PILLAR E2E TEST\n"
              << "=================================================================\n";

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

    // 1. Benign Modbus TCP passes through ALL 5 flagship plugins + Core handler
    const std::array<uint8_t, 12> modbus = {0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x03};
    SentinelRawPacket p_mb{modbus.data(), modbus.size(), 0, 0, 0x0800, 6, 0};
    REQUIRE(sup.evaluate_frame(p_mb).verdict == SENTINEL_VERDICT_PASS);

    // 2. ALL 95 wire pillars (10 Core + 85 Flagship) verified LIVE for SAFE, BREACH & NaN
    const double qnan = std::numeric_limits<double>::quiet_NaN();
    for (const auto& tc : kAll95Cases) {
        auto ok_buf = make_cart_frame(tc.id, tc.ok, tc.count);
        auto bad_buf = make_cart_frame(tc.id, tc.bad, tc.count);
        double poisoned[8]{};
        for (uint32_t i = 0; i < tc.count; ++i) poisoned[i] = tc.ok[i];
        poisoned[0] = qnan;
        auto nan_buf = make_cart_frame(tc.id, poisoned, tc.count);

        const auto r_ok = sup.evaluate_frame({ok_buf.data(), ok_buf.size(), 0, 0, 0, 0, 0});
        REQUIRE(r_ok.verdict == SENTINEL_VERDICT_PASS);

        const auto r_bad = sup.evaluate_frame({bad_buf.data(), bad_buf.size(), 0, 0, 0, 0, 0});
        REQUIRE(r_bad.verdict == SENTINEL_VERDICT_KERNEL_DROP && r_bad.rule_id == tc.id);

        const auto r_nan = sup.evaluate_frame({nan_buf.data(), nan_buf.size(), 0, 0, 0, 0, 0});
        REQUIRE(r_nan.verdict == SENTINEL_VERDICT_KERNEL_DROP && r_nan.rule_id == tc.id);
    }

    // 3. Legacy SYNC (P41) & HVDC (P31) continuity inside ics_guard_dissector_plugin.so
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

    // 4. Malformed CART frames fail closed in Core supervisor path
    const double one = 1.0;
    auto bad_id = make_cart_frame(101U, &one, 1U);
    REQUIRE(sup.evaluate_frame({bad_id.data(), bad_id.size(), 0, 0, 0, 0, 0}).verdict == SENTINEL_VERDICT_KERNEL_DROP);

    const std::array<uint8_t, 4> trunc_cart = {0x43, 0x41, 0x52, 0x54};
    REQUIRE(sup.evaluate_frame({trunc_cart.data(), trunc_cart.size(), 0, 0, 0, 0, 0}).verdict == SENTINEL_VERDICT_KERNEL_DROP);

    // 5. Zero quarantined plugins
    const auto snap = sup.get_telemetry_snapshot();
    REQUIRE(!snap.empty() && snap[0].quarantined == false);

    sup.shutdown();
    std::cout << "[PASS] Loaded " << g_loaded_plugins
              << " flagship plugins; 95/95 wire pillars (10 Core + 85 Flagship), Modbus, HVDC/SYNC & fail-closed drops verified.\n";
    return 0;
}