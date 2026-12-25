#include "power_trace_eval.hpp"

#include <algorithm>
#include <cmath>
#include <limits>

namespace sentinel::modules::side_channel
{

    bool PowerTraceEvaluator::detect_dpa_anomaly(const std::vector<float> &samples, float &out_variance)
    {
        if (samples.size() < 10)
        {
            out_variance = 0.0f;
            return false;
        }

        double sum = 0.0;
        for (float v : samples)
        {
            if (!std::isfinite(v))
            {
                out_variance = std::numeric_limits<float>::infinity();
                return true; // Fail closed on NaN/Inf power sample.
            }
            sum += static_cast<double>(v);
        }

        const double n = static_cast<double>(samples.size());
        const double mean = sum / n;

        double sq_sum = 0.0;
        double max_dev = 0.0;
        for (float v : samples)
        {
            const double dev = std::abs(static_cast<double>(v) - mean);
            if (dev > max_dev) max_dev = dev;
            sq_sum += dev * dev;
        }

        const double var = sq_sum / n;
        out_variance = static_cast<float>(var);

        if (var > 500.0)
        {
            return true;
        }

        // Detect sharp single-cycle voltage-glitch fault-injection spikes (>6 sigma).
        const double stddev = std::sqrt(std::max(0.0, var));
        if (samples.size() >= 16 && stddev > 1e-4 && max_dev > 6.0 * stddev && max_dev > 25.0)
        {
            return true;
        }

        return false;
    }

} // namespace sentinel::modules::side_channel