#include "em_noise_detector.hpp"

#include <cmath>

namespace sentinel::modules::side_channel
{

    bool EMNoiseDetector::detect_sema_leakage(const std::vector<float> &bins, float threshold_snr)
    {
        if (!std::isfinite(threshold_snr) || threshold_snr <= 0.0f)
        {
            return true; // Fail closed on invalid threshold.
        }

        if (bins.size() < 16)
            return false;

        double max_peak = -1.0;
        double sum = 0.0;
        for (float v : bins)
        {
            if (!std::isfinite(v) || v < 0.0f)
            {
                return true; // Fail closed on corrupted/negative RF spectrum bin.
            }
            const double dv = static_cast<double>(v);
            if (dv > max_peak) max_peak = dv;
            sum += dv;
        }

        const double noise_floor = (sum - max_peak) / static_cast<double>(bins.size() - 1);
        if (noise_floor <= 1e-6)
        {
            return (max_peak > 1e-3); // Pure single-tone EM spike with near-zero floor.
        }

        const double snr = 10.0 * std::log10(max_peak / noise_floor);
        return (snr > static_cast<double>(threshold_snr));
    }

} // namespace sentinel::modules::side_channel