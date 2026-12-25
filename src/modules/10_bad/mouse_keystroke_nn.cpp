#include "mouse_keystroke_nn.hpp"

#include <cmath>

namespace sentinel::modules::bad
{

    float MouseKeystrokeNN::evaluate_bot_probability(const std::vector<float> &trajectory)
    {
        for (float v : trajectory)
        {
            if (!std::isfinite(v))
            {
                return 0.99f; // Fail closed on non-finite trajectory samples.
            }
        }

        if (trajectory.size() < 6)
        {
            return 0.10f; // Insufficient sample baseline.
        }

        const size_t n_steps = trajectory.size() - 1;
        double sum_diff = 0.0;
        for (size_t i = 1; i < trajectory.size(); ++i)
        {
            sum_diff += std::abs(static_cast<double>(trajectory[i]) - static_cast<double>(trajectory[i - 1]));
        }
        const double mean_diff = sum_diff / static_cast<double>(n_steps);

        double variance = 0.0;
        for (size_t i = 1; i < trajectory.size(); ++i)
        {
            const double d = std::abs(static_cast<double>(trajectory[i]) - static_cast<double>(trajectory[i - 1]));
            variance += (d - mean_diff) * (d - mean_diff);
        }
        variance /= static_cast<double>(n_steps);

        // Zero or near-zero velocity jitter indicates programmatic linear cursor/keystroke bot.
        if (variance < 0.0001)
        {
            return 0.98f;
        }

        // Check second-order jerk linearity (constant-acceleration Bezier/cubic bots).
        if (trajectory.size() >= 8 && mean_diff > 1e-4)
        {
            double jerk_sum = 0.0;
            const size_t n_acc = trajectory.size() - 2;
            for (size_t i = 2; i < trajectory.size(); ++i)
            {
                const double v1 = static_cast<double>(trajectory[i - 1]) - static_cast<double>(trajectory[i - 2]);
                const double v2 = static_cast<double>(trajectory[i]) - static_cast<double>(trajectory[i - 1]);
                jerk_sum += std::abs(v2 - v1);
            }
            if ((jerk_sum / static_cast<double>(n_acc)) < 1e-5)
            {
                return 0.95f;
            }
        }

        if (variance > 0.01)
        {
            return 0.02f;
        }

        return 0.45f;
    }

} // namespace sentinel::modules::bad