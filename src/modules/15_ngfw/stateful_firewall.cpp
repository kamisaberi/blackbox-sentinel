#include "stateful_firewall.hpp"

namespace sentinel::modules::ngfw
{
    namespace
    {
        constexpr size_t kMaxConntrackEntries = 4096;
    } // namespace

    bool StatefulFirewall::track_packet(const FlowKey &key,
                                        bool syn,
                                        bool ack,
                                        bool fin,
                                        bool rst,
                                        std::string &out_anomaly)
    {
        if (key.src_ip.empty() || key.dst_ip.empty() || key.src_port == 0 || key.dst_port == 0)
        {
            out_anomaly = "Malformed flow tuple (empty IP or zero port)";
            return false;
        }

        if (!syn && !ack && !fin && !rst)
        {
            out_anomaly = "TCP NULL scan detected (no flags set)";
            return false;
        }

        if (syn && fin)
        {
            out_anomaly = "SYN-FIN illegal TCP flag combination detected";
            return false;
        }

        if (syn && rst)
        {
            out_anomaly = "SYN-RST illegal TCP flag combination detected";
            return false;
        }

        std::lock_guard<std::mutex> lock(conntrack_mutex_);
        auto it = connections_.find(key);
        if (it == connections_.end())
        {
            if (syn && !ack)
            {
                if (connections_.size() >= kMaxConntrackEntries)
                {
                    connections_.erase(connections_.begin());
                }
                connections_[key] = TCPState::SYN_SENT;
                return true;
            }
            if (ack && !syn)
            {
                out_anomaly = "Out-of-state ACK packet without prior SYN handshake (ACK scan)";
                return false;
            }
            if (fin)
            {
                out_anomaly = "Out-of-state FIN packet without prior session (FIN scan)";
                return false;
            }
            return true;
        }

        if (it->second == TCPState::ESTABLISHED && syn && !ack)
        {
            out_anomaly = "Unexpected SYN re-injection on ESTABLISHED flow";
            return false;
        }

        if (it->second == TCPState::SYN_SENT && ack)
        {
            it->second = TCPState::ESTABLISHED;
            return true;
        }

        if (fin || rst)
        {
            connections_.erase(it);
            return true;
        }

        return true;
    }

} // namespace sentinel::modules::ngfw