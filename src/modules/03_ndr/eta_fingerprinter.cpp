#include "eta_fingerprinter.hpp"

#include <algorithm>
#include <cmath>

namespace sentinel::modules::ndr
{

    float ETAFingerprinter::compute_malware_probability(const std::vector<float> &packet_sequence)
    {
        for (float val : packet_sequence)
        {
            if (!std::isfinite(val))
            {
                return 0.95f; // Fail closed on non-finite sequence features.
            }
        }

        if (packet_sequence.size() < 4)
        {
            return 0.05f; // Insufficient sequence length for periodicity analysis.
        }

        double sum = 0.0;
        for (float val : packet_sequence)
        {
            sum += static_cast<double>(val);
        }
        const double mean = sum / static_cast<double>(packet_sequence.size());

        double variance = 0.0;
        for (float val : packet_sequence)
        {
            const double diff = static_cast<double>(val) - mean;
            variance += diff * diff;
        }
        variance /= static_cast<double>(packet_sequence.size());
        const double stddev = std::sqrt(std::max(0.0, variance));

        // Classic low-variance automated C2 beaconing profile.
        if (variance < 0.005 && mean > 0.40)
        {
            return 0.92f;
        }

        // Scale-invariant coefficient of variation catches low-amplitude heartbeat C2 beacons.
        if (mean > 0.10)
        {
            const double cv = stddev / mean;
            if (cv < 0.12)
            {
                return 0.88f;
            }
        }

        return 0.15f;
    }

} // namespace sentinel::modules::ndr