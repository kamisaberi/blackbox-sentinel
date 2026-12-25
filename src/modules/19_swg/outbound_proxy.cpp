#include "outbound_proxy.hpp"

#include <arpa/inet.h>

namespace sentinel::modules::swg
{
    namespace
    {
        bool is_metadata_or_invalid_ip(const std::string &ip, bool &out_is_metadata)
        {
            out_is_metadata = false;
            if (ip.empty()) return false; // Allow port-only checks when caller leaves IP blank.

            struct in_addr v4{};
            struct in6_addr v6{};
            if (::inet_pton(AF_INET, ip.c_str(), &v4) == 1)
            {
                const uint32_t h = ntohl(v4.s_addr);
                // 169.254.169.254 (cloud instance metadata IMDS)
                if (h == 0xA9FEA9FEU)
                {
                    out_is_metadata = true;
                }
                return false;
            }
            if (::inet_pton(AF_INET6, ip.c_str(), &v6) == 1)
            {
                if (ip == "fd00:ec2::254")
                {
                    out_is_metadata = true;
                }
                return false;
            }
            return true; // Non-empty yet invalid IP literal.
        }
    } // namespace

    bool OutboundProxy::is_unauthorized_egress(uint16_t dest_port, const std::string &dest_ip, std::string &out_reason)
    {
        if (dest_port == 0)
        {
            out_reason = "Invalid zero destination port rejected";
            return true;
        }

        bool is_metadata = false;
        if (is_metadata_or_invalid_ip(dest_ip, is_metadata))
        {
            out_reason = "Malformed destination IP literal rejected: " + dest_ip;
            return true;
        }
        if (is_metadata)
        {
            out_reason = "Blocked cloud metadata (IMDS) SSRF egress to " + dest_ip;
            return true;
        }

        // Egress tunneling over proxy / Tor ports (SOCKS4/5, Squid, Privoxy, Tor).
        if (dest_port == 1080 || dest_port == 1081 || dest_port == 3128 ||
            dest_port == 8118 || dest_port == 9050 || dest_port == 9051 || dest_port == 9150)
        {
            out_reason = "Unauthorized outbound proxy / Tor routing attempt on port " + std::to_string(dest_port);
            return true;
        }

        // High-risk reverse shell / C2 egress ports.
        if (dest_port == 2222 || dest_port == 4444 || dest_port == 1337 || dest_port == 31337)
        {
            out_reason = "High-risk reverse shell outbound egress port " + std::to_string(dest_port);
            return true;
        }

        return false;
    }

} // namespace sentinel::modules::swg