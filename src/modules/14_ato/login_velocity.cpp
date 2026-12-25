#include "login_velocity.hpp"

#include <algorithm>

namespace sentinel::modules::ato
{
    namespace
    {
        constexpr size_t kMaxTrackedKeys = 4096;
        constexpr size_t kMaxTimestampsPerKey = 1024;
    } // namespace

    bool LoginVelocityTracker::check_velocity(const std::string &username, const std::string &ip_address, bool is_failure)
    {
        if (!is_failure || (username.empty() && ip_address.empty()))
            return false;

        std::lock_guard<std::mutex> lock(tracker_mutex_);
        const auto now = std::chrono::steady_clock::now();

        auto clean_and_count = [&](auto &map_ref, const std::string &key, std::chrono::seconds window) -> size_t
        {
            if (key.empty()) return 0;
            if (map_ref.size() >= kMaxTrackedKeys && map_ref.find(key) == map_ref.end())
            {
                map_ref.erase(map_ref.begin());
            }
            auto &timestamps = map_ref[key];
            timestamps.erase(
                std::remove_if(timestamps.begin(), timestamps.end(),
                               [&](const auto &tp)
                               { return (now - tp) > window; }),
                timestamps.end());
            if (timestamps.size() < kMaxTimestampsPerKey)
            {
                timestamps.push_back(now);
            }
            return timestamps.size();
        };

        const size_t ip_count = clean_and_count(ip_attempts_, ip_address, std::chrono::seconds(60));
        const size_t user_count = clean_and_count(user_attempts_, username, std::chrono::seconds(300));

        // > 10 failed logins from 1 IP in 60s -> Credential Stuffing.
        if (ip_count > 10)
            return true;

        // > 5 failed logins for 1 user account in 300s -> Password Spraying / Brute Force.
        if (user_count > 5)
            return true;

        return false;
    }

} // namespace sentinel::modules::ato