#include "syn_flood_guard.hpp"

#include <algorithm>
#include <cmath>

namespace sentinel::modules::ddos
{
    namespace
    {
        constexpr size_t kMaxTrackedIps = 4096;
    } // namespace

    SYNFloodGuard::SYNFloodGuard(uint32_t threshold_syn_per_sec)
        : threshold_syn_per_sec_(threshold_syn_per_sec) {}

    bool SYNFloodGuard::evaluate_syn_packet(const std::string &src_ip, double &out_current_rate)
    {
        if (src_ip.empty())
        {
            out_current_rate = 0.0;
            return false;
        }

        std::lock_guard<std::mutex> lock(syn_mutex_);
        const auto now = std::chrono::steady_clock::now();

        auto it = ip_tracker_.find(src_ip);
        if (it == ip_tracker_.end())
        {
            if (ip_tracker_.size() >= kMaxTrackedIps)
            {
                auto oldest = ip_tracker_.begin();
                for (auto jt = ip_tracker_.begin(); jt != ip_tracker_.end(); ++jt)
                {
                    if (jt->second.second < oldest->second.second)
                    {
                        oldest = jt;
                    }
                }
                ip_tracker_.erase(oldest);
            }
            ip_tracker_.emplace(src_ip, std::make_pair(1U, now));
            out_current_rate = 1.0;
            return (1U > threshold_syn_per_sec_);
        }

        auto &entry = it->second;
        const int64_t elapsed_ms_raw =
            std::chrono::duration_cast<std::chrono::milliseconds>(now - entry.second).count();
        const int64_t elapsed_ms = (elapsed_ms_raw > 0) ? elapsed_ms_raw : 0;

        if (elapsed_ms >= 1000)
        {
            // Proportional carry-over across window boundary defeats reset-edge burst evasion.
            const double carry_ratio = std::max(0.0, 2.0 - (static_cast<double>(elapsed_ms) / 1000.0));
            const uint32_t decayed = static_cast<uint32_t>(std::floor(static_cast<double>(entry.first) * carry_ratio));
            entry.first = decayed + 1U;
            entry.second = now;
            out_current_rate = static_cast<double>(entry.first);
            return (entry.first > threshold_syn_per_sec_);
        }

        if (entry.first < UINT32_MAX)
        {
            entry.first++;
        }
        const double window_sec = std::max(0.001, static_cast<double>(elapsed_ms + 1) / 1000.0);
        out_current_rate = static_cast<double>(entry.first) / window_sec;
        return (entry.first > threshold_syn_per_sec_);
    }

} // namespace sentinel::modules::ddos