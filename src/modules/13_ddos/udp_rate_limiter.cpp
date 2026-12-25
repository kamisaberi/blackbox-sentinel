#include "udp_rate_limiter.hpp"

#include <algorithm>
#include <cmath>

namespace sentinel::modules::ddos
{
    namespace
    {
        constexpr size_t kMaxTrackedBuckets = 4096;
    } // namespace

    UDPRateLimiter::UDPRateLimiter(size_t bucket_capacity, double refill_rate)
        : capacity_(bucket_capacity),
          refill_rate_((std::isfinite(refill_rate) && refill_rate >= 0.0) ? refill_rate : 0.0) {}

    bool UDPRateLimiter::check_packet(const std::string &src_ip, size_t packet_size)
    {
        if (src_ip.empty() || capacity_ == 0 || packet_size > capacity_)
        {
            return false;
        }

        std::lock_guard<std::mutex> lock(limiter_mutex_);
        const auto now = std::chrono::steady_clock::now();

        auto it = buckets_.find(src_ip);
        if (it == buckets_.end())
        {
            if (buckets_.size() >= kMaxTrackedBuckets)
            {
                auto oldest = buckets_.begin();
                for (auto jt = buckets_.begin(); jt != buckets_.end(); ++jt)
                {
                    if (jt->second.last_refill < oldest->second.last_refill)
                    {
                        oldest = jt;
                    }
                }
                buckets_.erase(oldest);
            }
            Bucket init_b{static_cast<double>(capacity_), now};
            it = buckets_.emplace(src_ip, init_b).first;
        }

        Bucket &b = it->second;
        const double elapsed_raw = std::chrono::duration<double>(now - b.last_refill).count();
        const double elapsed = (std::isfinite(elapsed_raw) && elapsed_raw > 0.0) ? elapsed_raw : 0.0;

        b.tokens = std::min(static_cast<double>(capacity_), b.tokens + elapsed * refill_rate_);
        if (!std::isfinite(b.tokens) || b.tokens < 0.0)
        {
            b.tokens = 0.0;
        }
        b.last_refill = now;

        const double cost = static_cast<double>(packet_size);
        if (b.tokens >= cost)
        {
            b.tokens -= cost;
            return true;
        }

        return false;
    }

} // namespace sentinel::modules::ddos