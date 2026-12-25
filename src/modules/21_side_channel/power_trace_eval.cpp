#include "power_trace_eval.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <vector>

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
        for (float v : samples)
        {
            const double dev = static_cast<double>(v) - mean;
            sq_sum += dev * dev;
        }

        const double var = sq_sum / n;
        out_variance = static_cast<float>(var);

        if (var > 500.0)
        {
            return true;
        }

        // Robust Hampel (Median + MAD) detector defeats Samuelson's z-score ceiling on short traces.
        if (samples.size() >= 16)
        {
            std::vector<double> sorted(samples.begin(), samples.end());
            std::sort(sorted.begin(), sorted.end());
            const double med = sorted[sorted.size() / 2];

            std::vector<double> abs_devs;
            abs_devs.reserve(sorted.size());
            double max_dev_med = 0.0;
            for (double x : sorted)
            {
                const double d = std::abs(x - med);
                if (d > max_dev_med) max_dev_med = d;
                abs_devs.push_back(d);
            }
            std::sort(abs_devs.begin(), abs_devs.end());
            const double mad = abs_devs[abs_devs.size() / 2];
            const double robust_sigma = 1.4826 * mad;

            if (max_dev_med > 25.0 && max_dev_med > 6.0 * robust_sigma)
            {
                return true;
            }
        }

        return false;
    }

} // namespace sentinel::modules::side_channel