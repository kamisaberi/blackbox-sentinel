#include "flow_analyzer.hpp"

#include <algorithm>
#include <cmath>

namespace sentinel::modules::ndr
{
    namespace
    {
        double clean_nonneg_feature(const std::vector<float> &f, size_t idx, double fallback)
        {
            if (idx >= f.size() || !std::isfinite(f[idx]))
            {
                return fallback;
            }
            return std::max(0.0, static_cast<double>(f[idx]));
        }
    } // namespace

    FlowStatistics FlowAnalyzer::extract_flow_stats(const blackbox::SecurityEvent &event)
    {
        FlowStatistics s;
        if (!event.features.empty())
        {
            const double f0 = std::min(100000.0, clean_nonneg_feature(event.features, 0, 0.01));
            const double f1 = std::min(100000.0, clean_nonneg_feature(event.features, 1, 0.0));
            const double f2 = std::min(100000.0, clean_nonneg_feature(event.features, 2, 0.0));
            const double f3 = std::min(100.0, clean_nonneg_feature(event.features, 3, 0.04));
            const double f4 = std::clamp(clean_nonneg_feature(event.features, 4, 0.0), 0.0, 1.0);

            s.packet_count = static_cast<uint32_t>(f0 * 100.0);
            s.byte_count = f1 * 150000.0;
            s.duration_ms = f2 * 1000.0;
            s.mean_packet_size = static_cast<float>(f3 * 1500.0);
            s.syn_ratio = static_cast<float>(f4);
        }
        else
        {
            s.packet_count = 1;
            s.byte_count = 64.0;
            s.duration_ms = 0.1;
            s.mean_packet_size = 64.0f;
            s.syn_ratio = 1.0f;
        }
        return s;
    }

    std::vector<float> FlowAnalyzer::build_flow_tensor(const FlowStatistics &stats)
    {
        std::vector<float> tensor(32, 0.0f);
        auto safe_f = [](double v) -> float
        {
            return (std::isfinite(v) && v > 0.0) ? static_cast<float>(v) : 0.0f;
        };
        tensor[0] = safe_f(static_cast<double>(stats.packet_count) / 1000.0);
        tensor[1] = safe_f(stats.byte_count / 1000000.0);
        tensor[2] = safe_f(stats.duration_ms / 5000.0);
        tensor[3] = safe_f(static_cast<double>(stats.mean_packet_size) / 1500.0);
        tensor[4] = std::clamp(safe_f(static_cast<double>(stats.syn_ratio)), 0.0f, 1.0f);
        return tensor;
    }

} // namespace sentinel::modules::ndr