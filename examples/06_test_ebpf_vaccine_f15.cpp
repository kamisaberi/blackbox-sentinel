#include <array>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>

#include "../src/nexus/EbpfVaccineSynthesizer.hpp"
#include "../src/nexus/KernelDropInjector.hpp"

#define REQUIRE(cond)                                                              \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] Line " << __LINE__ << ": " #cond << std::endl;   \
            return 1;                                                              \
        }                                                                          \
    } while (0)

int main() {
    using sentinel::nexus_client::EbpfVaccineSynthesizer;
    using sentinel::nexus_client::KernelDropInjector;

    std::cout << "========================================================\n"
              << "  BLACKBOX-SENTINEL F15 / P03 eBPF VACCINE TEST SUITE\n"
              << "========================================================\n";

    std::array<float, 16> raw{};
    std::array<float, 16> x_norm{};
    std::array<float, 16> rec{};
    std::array<float, 16> sigma{};
    sigma.fill(0.10f);

    raw[2] = 12.50f;  x_norm[2] = 6.0f;  rec[2] = 0.2f;
    raw[7] = -4.25f;  x_norm[7] = -5.5f; rec[7] = 0.1f;
    raw[13] = 8.00f;  x_norm[13] = 4.8f; rec[13] = 0.0f;

    auto vac = EbpfVaccineSynthesizer::synthesize("ICS/*inject*/", raw, x_norm, rec, sigma, 3, 0.55f);
    REQUIRE(vac.ok);
    REQUIRE(vac.domain == "icsinject");
    REQUIRE(vac.predicates.size() == 3);
    REQUIRE(vac.predicates[0].channel_index == 2);
    REQUIRE(vac.predicates[1].channel_index == 7);
    REQUIRE(vac.predicates[2].channel_index == 13);
    REQUIRE(vac.sha256_hex.size() == 64);
    REQUIRE(vac.signed_ed25519 == false);
    REQUIRE(vac.ebpf_c_source.find("ch_q16[") != std::string::npos);
    REQUIRE(vac.ebpf_c_source.find("0.55f") == std::string::npos);
    REQUIRE(vac.ebpf_c_source.find("/*") == std::string::npos);
    REQUIRE(vac.spkg_envelope.size() == 12 + 64 + vac.ebpf_c_source.size());

    // Authentic Ed25519 signing & tamper rejection
    auto keypair = EbpfVaccineSynthesizer::generate_ed25519_keypair();
    REQUIRE(keypair != nullptr);
    REQUIRE(EbpfVaccineSynthesizer::sign_ed25519(vac, keypair.get()) == true);
    REQUIRE(vac.signed_ed25519 == true);
    REQUIRE((vac.spkg_envelope[8] & 0x01U) == 0x01U);
    REQUIRE(EbpfVaccineSynthesizer::verify_ed25519(vac, keypair.get()) == true);

    auto bad_sig = vac;
    bad_sig.ed25519_signature[0] ^= 0x01U;
    REQUIRE(EbpfVaccineSynthesizer::verify_ed25519(bad_sig, keypair.get()) == false);

    auto bad_src = vac;
    bad_src.ebpf_c_source.back() ^= 0x01;
    REQUIRE(EbpfVaccineSynthesizer::verify_ed25519(bad_src, keypair.get()) == false);

    // Q16.16 predicate match vs benign miss
    std::array<int64_t, 16> atk_pkt{};
    std::array<int64_t, 16> ben_pkt{};
    for (size_t i = 0; i < 16; ++i) {
        atk_pkt[i] = EbpfVaccineSynthesizer::to_q16(raw[i]);
        ben_pkt[i] = 0;
    }
    REQUIRE(EbpfVaccineSynthesizer::matches_packet_q16(vac, atk_pkt) == true);
    REQUIRE(EbpfVaccineSynthesizer::matches_packet_q16(vac, ben_pkt) == false);

    auto& inj = KernelDropInjector::instance();
    REQUIRE(inj.block_ip("999.999.999.999", 1000, "INVALID") == false);
    REQUIRE(inj.block_ip("", 1000, "EMPTY") == false);
    REQUIRE(inj.unblock_ip("not_an_ip") == false);

    std::cout << "[PASS] F15/P03: Q16.16 distillation, authentic Ed25519 SPKG v2 signing & tamper rejection verified.\n";
    return 0;
}