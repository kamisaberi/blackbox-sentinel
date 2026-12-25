#include "vlan_isolator.hpp"

#include <arpa/inet.h>
#include <cctype>

namespace sentinel::modules::nac
{
    namespace
    {
        constexpr size_t kMaxIsolatedDevices = 4096;

        bool is_hex_digit(char c)
        {
            return std::isxdigit(static_cast<unsigned char>(c)) != 0;
        }

        bool is_valid_mac(const std::string &s)
        {
            if (s.size() != 17) return false;
            const char sep = s[2];
            if (sep != ':' && sep != '-') return false;
            for (size_t i = 0; i < 17; ++i)
            {
                if ((i % 3) == 2)
                {
                    if (s[i] != sep) return false;
                }
                else if (!is_hex_digit(s[i]))
                {
                    return false;
                }
            }
            return true;
        }

        bool is_valid_mac_or_ip(const std::string &s)
        {
            if (is_valid_mac(s)) return true;
            struct in_addr v4{};
            struct in6_addr v6{};
            return ::inet_pton(AF_INET, s.c_str(), &v4) == 1 ||
                   ::inet_pton(AF_INET6, s.c_str(), &v6) == 1;
        }
    } // namespace

    VLANIsolator::VLANIsolator(uint16_t quarantine_vlan)
        : quarantine_vlan_((quarantine_vlan >= 1U && quarantine_vlan <= 4094U) ? quarantine_vlan : 999U) {}

    bool VLANIsolator::isolate_device(const std::string &mac_or_ip, std::string &out_action)
    {
        if (mac_or_ip.empty() || !is_valid_mac_or_ip(mac_or_ip))
        {
            out_action = "Rejected invalid MAC/IP identifier for VLAN isolation";
            return false;
        }

        std::lock_guard<std::mutex> lock(isolator_mutex_);
        if (isolated_devices_.find(mac_or_ip) != isolated_devices_.end())
        {
            out_action = "Device already isolated in Quarantine VLAN " + std::to_string(quarantine_vlan_);
            return true;
        }
        if (isolated_devices_.size() >= kMaxIsolatedDevices)
        {
            out_action = "Quarantine VLAN table capacity reached";
            return false;
        }

        isolated_devices_.insert(mac_or_ip);
        out_action = "Assigned software Quarantine VLAN " + std::to_string(quarantine_vlan_) +
                     " in NAC isolation table";
        return true;
    }

    bool VLANIsolator::restore_device(const std::string &mac_or_ip)
    {
        std::lock_guard<std::mutex> lock(isolator_mutex_);
        return (isolated_devices_.erase(mac_or_ip) > 0);
    }

    bool VLANIsolator::is_isolated(const std::string &mac_or_ip)
    {
        std::lock_guard<std::mutex> lock(isolator_mutex_);
        return (isolated_devices_.find(mac_or_ip) != isolated_devices_.end());
    }

} // namespace sentinel::modules::nac