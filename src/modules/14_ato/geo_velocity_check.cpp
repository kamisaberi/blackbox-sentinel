#include "geo_velocity_check.hpp"

#include <algorithm>
#include <cmath>

namespace sentinel::modules::ato
{
    namespace
    {
        constexpr double kEarthRadiusKm = 6371.0;
        constexpr double kDegToRad = 3.14159265358979323846 / 180.0;
        constexpr size_t kMaxTrackedUsers = 4096;

        bool valid_coords(double lat, double lon)
        {
            return std::isfinite(lat) && std::isfinite(lon) &&
                   lat >= -90.0 && lat <= 90.0 &&
                   lon >= -180.0 && lon <= 180.0;
        }
    } // namespace

    double GeoVelocityCheck::haversine_distance_km(double lat1, double lon1, double lat2, double lon2)
    {
        const double dlat = (lat2 - lat1) * kDegToRad;
        const double dlon = (lon2 - lon1) * kDegToRad;

        const double sin_dlat = std::sin(dlat / 2.0);
        const double sin_dlon = std::sin(dlon / 2.0);
        const double raw_a = sin_dlat * sin_dlat +
                             std::cos(lat1 * kDegToRad) * std::cos(lat2 * kDegToRad) * sin_dlon * sin_dlon;
        const double a = std::clamp(raw_a, 0.0, 1.0);
        const double c = 2.0 * std::atan2(std::sqrt(a), std::sqrt(1.0 - a));
        return kEarthRadiusKm * c;
    }

    bool GeoVelocityCheck::is_impossible_travel(const std::string &user_id, double lat, double lon, double &out_speed_kmh)
    {
        out_speed_kmh = 0.0;
        if (user_id.empty() || !valid_coords(lat, lon))
        {
            return true; // Fail closed on missing identity or malformed coordinates.
        }

        std::lock_guard<std::mutex> lock(geo_mutex_);
        const auto now = std::chrono::system_clock::now();

        auto it = last_locations_.find(user_id);
        if (it != last_locations_.end())
        {
            const auto &prev = it->second;
            const double distance_km = haversine_distance_km(prev.latitude, prev.longitude, lat, lon);
            const double raw_hours = std::chrono::duration<double, std::ratio<3600>>(now - prev.timestamp).count();
            // Clamp minimum elapsed interval to 1 second so instantaneous cross-continental logins cannot bypass.
            const double effective_hours = std::max(raw_hours, 1.0 / 3600.0);

            out_speed_kmh = distance_km / effective_hours;
            if (out_speed_kmh > 950.0 && distance_km > 500.0)
            {
                it->second = {lat, lon, now};
                return true;
            }
            it->second = {lat, lon, now};
            return false;
        }

        if (last_locations_.size() >= kMaxTrackedUsers)
        {
            auto oldest = last_locations_.begin();
            for (auto jt = last_locations_.begin(); jt != last_locations_.end(); ++jt)
            {
                if (jt->second.timestamp < oldest->second.timestamp)
                {
                    oldest = jt;
                }
            }
            last_locations_.erase(oldest);
        }

        last_locations_.emplace(user_id, GeoLocation{lat, lon, now});
        return false;
    }

} // namespace sentinel::modules::ato