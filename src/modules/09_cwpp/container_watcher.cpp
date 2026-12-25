#include "container_watcher.hpp"

#include <limits>

namespace sentinel::modules::cwpp
{
    namespace
    {
        constexpr size_t kMaxTrackedContainers = 4096;
    } // namespace

    void ContainerWatcher::track_container(const std::string &cid, const std::string &image, bool privileged)
    {
        if (cid.empty()) return;

        std::lock_guard<std::mutex> lock(watcher_mutex_);
        if (containers_.size() >= kMaxTrackedContainers && containers_.find(cid) == containers_.end())
        {
            containers_.erase(containers_.begin());
        }
        const uint32_t initial_score = privileged ? 1U : 0U;
        containers_[cid] = {cid, image, "default-ns", privileged, initial_score};
    }

    bool ContainerWatcher::record_anomaly(const std::string &cid, uint32_t &out_total)
    {
        if (cid.empty())
        {
            out_total = 0;
            return false;
        }

        std::lock_guard<std::mutex> lock(watcher_mutex_);
        auto it = containers_.find(cid);
        if (it != containers_.end())
        {
            const uint32_t delta = it->second.is_privileged ? 2U : 1U;
            if (it->second.anomaly_counter <= std::numeric_limits<uint32_t>::max() - delta)
            {
                it->second.anomaly_counter += delta;
            }
            else
            {
                it->second.anomaly_counter = std::numeric_limits<uint32_t>::max();
            }
            out_total = it->second.anomaly_counter;
            return true;
        }
        out_total = 1;
        return false;
    }

} // namespace sentinel::modules::cwpp