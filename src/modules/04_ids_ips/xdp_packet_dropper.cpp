#include "xdp_packet_dropper.hpp"

#include <arpa/inet.h>
#include <iostream>

namespace sentinel::modules::ids_ips
{
    namespace
    {
        constexpr size_t kMaxDroppedIps = 4096;

        bool is_valid_ip_literal(const std::string &ip)
        {
            struct in_addr v4{};
            struct in6_addr v6{};
            return ::inet_pton(AF_INET, ip.c_str(), &v4) == 1 ||
                   ::inet_pton(AF_INET6, ip.c_str(), &v6) == 1;
        }
    } // namespace

    bool XDPPacketDropper::enforce_drop(const std::string &ip_address)
    {
        if (ip_address.empty() || !is_valid_ip_literal(ip_address))
            return false;

        std::lock_guard<std::mutex> lock(drop_mutex_);
        if (dropped_ips_.find(ip_address) != dropped_ips_.end())
        {
            return true;
        }
        if (dropped_ips_.size() >= kMaxDroppedIps)
        {
            return false;
        }

        dropped_ips_.insert(ip_address);
        std::cout << "[IDS/IPS Software Filter] Registered in-memory XDP denylist entry for IP: "
                  << ip_address << std::endl;
        return true;
    }

    bool XDPPacketDropper::remove_drop(const std::string &ip_address)
    {
        std::lock_guard<std::mutex> lock(drop_mutex_);
        return (dropped_ips_.erase(ip_address) > 0);
    }

    bool XDPPacketDropper::is_dropped(const std::string &ip_address)
    {
        std::lock_guard<std::mutex> lock(drop_mutex_);
        return (dropped_ips_.find(ip_address) != dropped_ips_.end());
    }

    size_t XDPPacketDropper::active_drop_count()
    {
        std::lock_guard<std::mutex> lock(drop_mutex_);
        return dropped_ips_.size();
    }

} // namespace sentinel::modules::ids_ips