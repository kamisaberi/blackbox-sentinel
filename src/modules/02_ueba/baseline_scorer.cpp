#include "baseline_scorer.hpp"

#include <algorithm>
#include <cmath>

namespace sentinel::modules::ueba
{

    float BaselineScorer::calculate_anomaly(const UserProfile &profile, double incoming_bytes, bool is_off_hours)
    {
        if (!std::isfinite(incoming_bytes) || incoming_bytes < 0.0 ||
            !std::isfinite(profile.mean_packet_size))
        {
            return 1.0f; // Fail closed on corrupted telemetry.
        }

        if (profile.total_logins < 5)
        {
            return 0.10f; // Insufficient history baseline.
        }

        float score = 0.0f;

        // Off-hours behavioral deviation.
        const double off_hours_ratio =
            static_cast<double>(profile.off_hours_logins) / static_cast<double>(profile.total_logins);
        if (is_off_hours && off_hours_ratio < 0.10)
        {
            score += 0.45f;
        }

        // Continuous log-ratio volume deviation (with >=5x anomaly spike preservation).
        if (profile.mean_packet_size > 1e-6)
        {
            const double ratio = incoming_bytes / profile.mean_packet_size;
            if (ratio > 5.0)
            {
                score += 0.40f + static_cast<float>(std::min(0.15, std::log2(ratio / 5.0) * 0.05));
            }
            else if (ratio > 2.5)
            {
                score += 0.20f;
            }
        }

        return std::clamp(score, 0.0f, 1.0f);
    }

} // namespace sentinel::modules::ueba