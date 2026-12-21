#pragma once

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <numeric>
#include <openssl/evp.h>
#include <span>
#include <sstream>
#include <string>
#include <vector>

namespace sentinel::nexus_client {

struct VaccinePredicate {
    uint32_t channel_index{0};
    float    raw_center{0.0f};
    float    low_bound{0.0f};
    float    high_bound{0.0f};
    int64_t  low_q16{0};
    int64_t  high_q16{0};
    float    residual_z{0.0f};
};

struct DistilledVaccineArtifact {
    bool                          ok{false};
    std::string                   domain;
    std::vector<VaccinePredicate> predicates;
    std::string                   ebpf_c_source;
    std::string                   sha256_hex;
    std::vector<uint8_t>          spkg_envelope;
    bool                          signed_ed25519{false}; // Honest flag: unsigned until external key signs
};

class EbpfVaccineSynthesizer {
public:
    static constexpr double Q16_SCALE = 65536.0;

    static std::string sanitize_identifier(const std::string& raw) {
        std::string out;
        out.reserve(raw.size());
        for (unsigned char c : raw) {
            if (std::isalnum(c) || c == '_') {
                out.push_back(static_cast<char>(std::tolower(c)));
            }
        }
        return out.empty() ? "generic" : out;
    }

    static int64_t to_q16(double value) noexcept {
        if (!std::isfinite(value)) return 0;
        const double scaled = std::clamp(value * Q16_SCALE, -9.0e15, 9.0e15);
        return static_cast<int64_t>(std::llround(scaled));
    }

    static std::string sha256_evp_hex(const std::string& payload) {
        unsigned char digest[EVP_MAX_MD_SIZE]{};
        unsigned int digest_len = 0;

        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (!ctx) return "";

        const bool ok =
            (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1) &&
            (EVP_DigestUpdate(ctx, payload.data(), payload.size()) == 1) &&
            (EVP_DigestFinal_ex(ctx, digest, &digest_len) == 1);
        EVP_MD_CTX_free(ctx);

        if (!ok) return "";
        std::ostringstream ss;
        for (unsigned int i = 0; i < digest_len; ++i) {
            ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(digest[i]);
        }
        return ss.str();
    }

    // Matches prop20 residual distillation: r_j = |x_norm[j] - rec[j]| / max(sigma_res[j], 1e-4)
    static DistilledVaccineArtifact synthesize(
        const std::string& domain,
        std::span<const float> x_pkt1_raw,
        std::span<const float> x_pkt1_norm,
        std::span<const float> rec_pkt1,
        std::span<const float> sigma_res,
        size_t top_k = 3,
        float margin_delta = 0.55f)
    {
        DistilledVaccineArtifact art{};
        art.domain = sanitize_identifier(domain);

        const size_t n = x_pkt1_raw.size();
        if (n == 0 || x_pkt1_norm.size() != n || rec_pkt1.size() != n ||
            sigma_res.size() != n || top_k == 0 || !std::isfinite(margin_delta) || margin_delta <= 0.0f) {
            return art;
        }

        std::vector<float> r_vec(n, 0.0f);
        for (size_t j = 0; j < n; ++j) {
            const float diff = std::abs(x_pkt1_norm[j] - rec_pkt1[j]);
            const float denom = std::max(sigma_res[j], 1e-4f);
            r_vec[j] = (std::isfinite(diff) && std::isfinite(denom)) ? (diff / denom) : 0.0f;
        }

        std::vector<size_t> order(n);
        std::iota(order.begin(), order.end(), 0);
        const size_t k = std::min(top_k, n);
        std::partial_sort(order.begin(), order.begin() + static_cast<std::ptrdiff_t>(k), order.end(),
                          [&r_vec](size_t a, size_t b) {
                              if (r_vec[a] != r_vec[b]) return r_vec[a] > r_vec[b];
                              return a < b;
                          });

        art.predicates.reserve(k);
        for (size_t i = 0; i < k; ++i) {
            const size_t c = order[i];
            const float center = std::isfinite(x_pkt1_raw[c]) ? x_pkt1_raw[c] : 0.0f;
            VaccinePredicate p{};
            p.channel_index = static_cast<uint32_t>(c);
            p.raw_center = center;
            p.low_bound = center - margin_delta;
            p.high_bound = center + margin_delta;
            p.low_q16 = to_q16(static_cast<double>(p.low_bound));
            p.high_q16 = to_q16(static_cast<double>(p.high_bound));
            p.residual_z = r_vec[c];
            art.predicates.push_back(p);
        }

        // Emit verifier-safe Q16.16 fixed-point eBPF C filter (zero floating-point instructions)
        std::ostringstream code;
        code << "// Auto-Distilled Verifier-Safe eBPF/XDP Zero-Day Filter (F15/P03) for "
             << art.domain << "-guard\n"
             << "// Fixed-point Q16.16 predicates derived from neural residual vector\n"
             << "SEC(\"xdp\")\n"
             << "int xdp_distilled_vaccine_" << art.domain << "(struct xdp_md *ctx) {\n"
             << "    struct telemetry_frame_q16 *pkt = parse_frame_q16(ctx);\n"
             << "    if (!pkt) return XDP_PASS;\n"
             << "    if (";
        for (size_t i = 0; i < art.predicates.size(); ++i) {
            const auto& p = art.predicates[i];
            if (i > 0) code << " &&\n        ";
            code << "(pkt->ch_q16[" << p.channel_index << "] >= " << p.low_q16
                 << "LL && pkt->ch_q16[" << p.channel_index << "] <= " << p.high_q16 << "LL)";
        }
        code << ") {\n"
             << "        return XDP_DROP; // Line-rate kernel mitigation (0.84 us target)\n"
             << "    }\n"
             << "    return XDP_PASS;\n"
             << "}\n";

        art.ebpf_c_source = code.str();
        art.sha256_hex = sha256_evp_hex(art.ebpf_c_source);

        // Build honest SPKG v2 envelope: magic(4) + version(4) + flags(4, bit0=signed) + sha256_hex(64) + payload
        art.spkg_envelope.clear();
        const uint8_t header[12] = {'S', 'P', 'K', 'G', 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        art.spkg_envelope.insert(art.spkg_envelope.end(), header, header + sizeof(header));
        art.spkg_envelope.insert(art.spkg_envelope.end(), art.sha256_hex.begin(), art.sha256_hex.end());
        art.spkg_envelope.insert(art.spkg_envelope.end(), art.ebpf_c_source.begin(), art.ebpf_c_source.end());
        art.signed_ed25519 = false;
        art.ok = !art.sha256_hex.empty();
        return art;
    }

    static bool matches_packet_q16(
        const DistilledVaccineArtifact& art,
        std::span<const int64_t> packet_ch_q16) noexcept
    {
        if (!art.ok || art.predicates.empty()) return false;
        for (const auto& p : art.predicates) {
            if (p.channel_index >= packet_ch_q16.size()) return false;
            const int64_t val = packet_ch_q16[p.channel_index];
            if (val < p.low_q16 || val > p.high_q16) return false;
        }
        return true;
    }
};

} // namespace sentinel::nexus_client