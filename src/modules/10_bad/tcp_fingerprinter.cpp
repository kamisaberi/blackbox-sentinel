#include "tcp_fingerprinter.hpp"

namespace sentinel::modules::bad
{

    bool TCPFingerprinter::is_automated_scanner(uint16_t window_size, uint16_t mss, uint8_t ttl)
    {
        // ZMap, Masscan, Nmap default raw SYN signatures.
        if (window_size == 1024 && (mss == 1460 || mss == 0))
        {
            return true;
        }

        // Scripted crawler / synthetic high-TTL signature.
        if (window_size == 65535 && ttl == 255)
        {
            return true;
        }

        // Zero-window + zero-MSS raw scanner probe.
        if (window_size == 0 && mss == 0)
        {
            return true;
        }

        // Abnormally tiny MSS fragmentation/evasion probe.
        if (mss > 0 && mss < 128)
        {
            return true;
        }

        // Low-TTL traceroute/reconnaissance probe.
        if (ttl <= 2)
        {
            return true;
        }

        return false;
    }

} // namespace sentinel::modules::bad