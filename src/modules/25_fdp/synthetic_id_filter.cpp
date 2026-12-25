#include "synthetic_id_filter.hpp"

#include <algorithm>
#include <cmath>

namespace sentinel::modules::fdp
{

    float SyntheticIDFilter::evaluate_synthetic_risk(const std::vector<float> &id_features)
    {
        if (id_features.size() < 4)
        {
            return 0.10f; // Insufficient identity features.
        }

        for (size_t i = 0; i < 4; ++i)
        {
            if (!std::isfinite(id_features[i]))
            {
                return 1.0f; // Fail closed on corrupted NaN/Inf identity feature.
            }
        }

        const float account_age_norm = std::clamp(id_features[0], 0.0f, 1.0f);
        const float velocity_norm = std::clamp(id_features[1], 0.0f, 1.0f);
        const float ssn_entropy_norm = std::clamp(id_features[2], 0.0f, 1.0f);
        const float ip_reputation = std::clamp(id_features[3], 0.0f, 1.0f);

        float risk = (1.0f - account_age_norm) * 0.40f +
                     velocity_norm * 0.30f +
                     ip_reputation * 0.30f;

        if (ssn_entropy_norm > 0.85f)
        {
            risk += 0.20f;
        }

        return std::clamp(risk, 0.0f, 1.0f);
    }

} // namespace sentinel::modules::fdp