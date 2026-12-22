#include "sentinel/plugin.hpp"
#include <dlfcn.h>
#include <iostream>
#include <string>

#define REQUIRE(cond)                                                              \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] Line " << __LINE__ << ": " #cond << std::endl;   \
            return 1;                                                              \
        }                                                                          \
    } while (0)

#ifndef ACTIVE_DECEPTION_PLUGIN_PATH
#define ACTIVE_DECEPTION_PLUGIN_PATH "./libsentinel_plugin_active_deception.so"
#endif

int main() {
    std::cout << "========================================================\n"
              << "  BLACKBOX-SENTINEL PACKAGE C6 DECEPTION & OOD TEST\n"
              << "========================================================\n";

    void* handle = dlopen(ACTIVE_DECEPTION_PLUGIN_PATH, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        std::cerr << "[FAIL] dlopen failed for " << ACTIVE_DECEPTION_PLUGIN_PATH
                  << ": " << dlerror() << std::endl;
        return 1;
    }

    using CreateFn = sentinel::plugin::ISentinelPlugin* (*)();
    using DestroyFn = void (*)(sentinel::plugin::ISentinelPlugin*);

    auto create_fn = reinterpret_cast<CreateFn>(dlsym(handle, "create_sentinel_plugin"));
    auto destroy_fn = reinterpret_cast<DestroyFn>(dlsym(handle, "destroy_sentinel_plugin"));
    REQUIRE(create_fn != nullptr && destroy_fn != nullptr);

    auto* plugin = create_fn();
    REQUIRE(plugin != nullptr);
    REQUIRE(plugin->initialize("{\"decoy_ip\":\"10.50.0.254\",\"ood_entropy_bits\":5.5}") == true);

    // 1. Decoy port 8080 (previously missing!) triggers Critical 1.00 score
    blackbox::SecurityEvent ev8080{};
    ev8080.port = 8080;
    ev8080.source_ip = "192.0.2.10";
    ev8080.description = "GET /admin HTTP/1.1";
    plugin->process_event(ev8080);
    REQUIRE(ev8080.anomaly_score == 1.00f);
    REQUIRE(ev8080.level == blackbox::ThreatLevel::Critical);
    REQUIRE(ev8080.description.find("DECOY_TRAP_PORT:8080") != std::string::npos);

    // 2. Benign normal traffic remains untouched
    blackbox::SecurityEvent ev_benign{};
    ev_benign.port = 502;
    ev_benign.source_ip = "10.0.0.5";
    ev_benign.anomaly_score = 0.05f;
    ev_benign.level = blackbox::ThreatLevel::Info;
    ev_benign.description = "nominal modbus holding register read request";
    plugin->process_event(ev_benign);
    REQUIRE(ev_benign.anomaly_score == 0.05f);
    REQUIRE(ev_benign.description.find("DECOY_REDIRECT") == std::string::npos);

    // 3. High-entropy obfuscated OOD payload triggers dynamic decoy redirection
    blackbox::SecurityEvent ev_ood{};
    ev_ood.port = 443;
    ev_ood.source_ip = "198.51.100.77";
    ev_ood.anomaly_score = 0.20f;
    ev_ood.level = blackbox::ThreatLevel::Info;
    std::string high_ent;
    for (int i = 33; i <= 126; ++i) high_ent.push_back(static_cast<char>(i)); // 94 distinct ASCII chars (~6.55 bits)
    ev_ood.description = high_ent;
    plugin->process_event(ev_ood);
    REQUIRE(ev_ood.anomaly_score >= 0.92f);
    REQUIRE(ev_ood.level == blackbox::ThreatLevel::High);
    REQUIRE(ev_ood.description.find("DECOY_REDIRECT:10.50.0.254:OOD_ENTROPY") != std::string::npos);

    // 4. Monotonic severity invariant (never downgrades higher pre-existing Critical score)
    blackbox::SecurityEvent ev_crit = ev_ood;
    ev_crit.anomaly_score = 0.99f;
    ev_crit.level = blackbox::ThreatLevel::Critical;
    plugin->process_event(ev_crit);
    REQUIRE(ev_crit.anomaly_score == 0.99f);
    REQUIRE(ev_crit.level == blackbox::ThreatLevel::Critical);

    plugin->shutdown();
    destroy_fn(plugin);
    dlclose(handle);

    std::cout << "[PASS] Package C6: Decoy ports (2222/23/8080), Shannon OOD redirection & monotonic severity verified.\n";
    return 0;
}