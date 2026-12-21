#pragma once
#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <numeric>
#include <span>
#include <sstream>
#include <string>
#include <vector>
#include "SemanticDictionary.hpp"
#include "intelligence.pb.h"

namespace sentinel::xai {

struct AttributionResult {
    uint32_t index;
    float residual_error;
    float contribution_percentage;
    const FeatureSemantic* semantic;
    float observed_val;
};

struct ShapleyAttributionEntry {
    uint32_t index{0};
    float shapley_value{0.0f};
    float abs_share_pct{0.0f};
    float observed_value{0.0f};
    std::string feature_name;
};

class ResidualAttributor {
public:
    // Computes Microsecond Residual Decomposition (MRD) across 32 NetFlow/CPS dimensions
    static std::vector<::sentinel::nexus::FeatureAttribution> compute_top_k_attributions(
        const std::vector<float>& x,
        const std::vector<float>& x_hat,
        size_t top_k = 3)
    {
        std::vector<::sentinel::nexus::FeatureAttribution> results;
        if (x.size() != 32 || x_hat.size() != 32 || top_k == 0) return results;

        const size_t k = std::min<size_t>(top_k, 32);

        std::array<float, 32> residuals{};
        float total_residual = 0.0f;

        for (size_t j = 0; j < 32; ++j) {
            const float diff = x[j] - x_hat[j];
            const float sq = std::isfinite(diff) ? (diff * diff) : 0.0f;
            residuals[j] = sq;
            total_residual += sq;
        }

        if (!std::isfinite(total_residual) || total_residual <= 1e-6f) return results;

        std::array<size_t, 32> indices{};
        std::iota(indices.begin(), indices.end(), 0);
        std::partial_sort(indices.begin(), indices.begin() + static_cast<std::ptrdiff_t>(k), indices.end(),
                          [&residuals](size_t a, size_t b) {
                              return residuals[a] > residuals[b];
                          });

        results.reserve(k);
        for (size_t rank = 0; rank < k; ++rank) {
            const size_t idx = indices[rank];
            const auto& sem = SEMANTIC_DICTIONARY[idx];
            const float contrib = (residuals[idx] / total_residual) * 100.0f;

            ::sentinel::nexus::FeatureAttribution attr;
            attr.set_feature_index(static_cast<uint32_t>(idx));
            attr.set_feature_name(sem.name);
            attr.set_contribution_percentage(contrib);

            std::ostringstream obs_ss, exp_ss;
            obs_ss << std::fixed << std::setprecision(1) << x[idx] << " " << sem.physical_unit;
            exp_ss << std::fixed << std::setprecision(1) << sem.baseline_mean << " ± "
                   << sem.baseline_std << " " << sem.physical_unit;

            attr.set_observed_value(obs_ss.str());
            attr.set_baseline_expected(exp_ss.str());
            attr.set_audit_summary(sem.audit_summary);

            results.push_back(std::move(attr));
        }

        return results;
    }

    // Computes absolute efficiency-axiom error: |sum(phi) - (f_x - f_x0)|
    static float compute_efficiency_error(
        std::span<const float> shapley_phi,
        float f_x,
        float f_x0) noexcept
    {
        if (!std::isfinite(f_x) || !std::isfinite(f_x0)) return 0.0f;
        double sum_phi = 0.0;
        for (float v : shapley_phi) {
            if (std::isfinite(v)) sum_phi += static_cast<double>(v);
        }
        return static_cast<float>(std::abs(sum_phi - static_cast<double>(f_x - f_x0)));
    }

    // Arbitrary-dimension Amortized Neural Shapley post-processor (86 / 111 / 128 / 570 ch)
    // Enforces exact efficiency axiom: sum_j phi_j == f(x) - f(x_0)
    static std::vector<ShapleyAttributionEntry> compute_shapley_top_k(
        std::span<const float> shapley_phi,
        std::span<const float> observed_values,
        float f_x,
        float f_x0,
        size_t top_k = 5,
        bool enforce_efficiency_axiom = true)
    {
        std::vector<ShapleyAttributionEntry> out;
        const size_t n = shapley_phi.size();
        if (n == 0 || observed_values.size() != n || top_k == 0) return out;

        std::vector<float> phi(n, 0.0f);
        double sum_phi = 0.0;
        for (size_t j = 0; j < n; ++j) {
            phi[j] = std::isfinite(shapley_phi[j]) ? shapley_phi[j] : 0.0f;
            sum_phi += static_cast<double>(phi[j]);
        }

        if (enforce_efficiency_axiom && std::isfinite(f_x) && std::isfinite(f_x0)) {
            const double target_delta = static_cast<double>(f_x - f_x0);
            const double correction = (target_delta - sum_phi) / static_cast<double>(n);
            for (size_t j = 0; j < n; ++j) {
                phi[j] = static_cast<float>(static_cast<double>(phi[j]) + correction);
            }
        }

        double total_abs = 0.0;
        for (float v : phi) total_abs += static_cast<double>(std::abs(v));

        std::vector<size_t> indices(n);
        std::iota(indices.begin(), indices.end(), 0);
        const size_t k = std::min<size_t>(top_k, n);
        std::partial_sort(indices.begin(), indices.begin() + static_cast<std::ptrdiff_t>(k), indices.end(),
                          [&phi](size_t a, size_t b) {
                              return std::abs(phi[a]) > std::abs(phi[b]);
                          });

        out.reserve(k);
        for (size_t rank = 0; rank < k; ++rank) {
            const size_t idx = indices[rank];
            ShapleyAttributionEntry entry;
            entry.index = static_cast<uint32_t>(idx);
            entry.shapley_value = phi[idx];
            entry.abs_share_pct = (total_abs > 1e-12)
                ? static_cast<float>((static_cast<double>(std::abs(phi[idx])) / total_abs) * 100.0)
                : 0.0f;
            entry.observed_value = std::isfinite(observed_values[idx]) ? observed_values[idx] : 0.0f;
            entry.feature_name = (idx < 32)
                ? std::string(SEMANTIC_DICTIONARY[idx].name)
                : ("Channel_" + std::to_string(idx));
            out.push_back(std::move(entry));
        }
        return out;
    }
};

} // namespace sentinel::xai