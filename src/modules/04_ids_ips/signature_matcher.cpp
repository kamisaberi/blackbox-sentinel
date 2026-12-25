#include "signature_matcher.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>

namespace sentinel::modules::ids_ips
{
    namespace
    {
        constexpr size_t kMaxSignatures = 4096;

        bool is_printable_ascii(const std::string &s)
        {
            for (unsigned char c : s)
            {
                if (c < 0x20 || c > 0x7E) return false;
            }
            return true;
        }

        std::string to_lower_str(const std::string &in)
        {
            std::string out;
            out.reserve(in.size());
            for (unsigned char c : in)
            {
                out.push_back(static_cast<char>(std::tolower(c)));
            }
            return out;
        }
    } // namespace

    SignatureMatcher::SignatureMatcher()
    {
        signatures_.push_back({"SIG-1001", "TCP SYN Flood Exploit Pattern", 80, "SYN_FLOOD_ANOMALY", 0.95f});
        signatures_.push_back({"SIG-1002", "SSH Shellcode Execution Attempt", 22, "\x90\x90\x90\x90", 0.98f});
        signatures_.push_back({"SIG-1003", "Modbus Illegal Function Override", 502, "MALICIOUS_MODBUS", 0.99f});
        signatures_.push_back({"SIG-1004", "DNP3 Substation Packet Tampering", 20000, "UNAUTHORIZED_DNP3", 0.97f});
        signatures_.push_back({"SIG-1005", "Log4j JNDI Lookup Exploit", 0, "${jndi:", 0.99f});
        signatures_.push_back({"SIG-1006", "Shellshock Bash Function Injection", 0, "() { :;};", 0.96f});
    }

    void SignatureMatcher::register_signature(const IPSSignature &sig)
    {
        if (sig.pattern.empty() || !std::isfinite(sig.threat_weight))
            return;

        IPSSignature clean = sig;
        clean.threat_weight = std::clamp(clean.threat_weight, 0.0f, 1.0f);

        std::lock_guard<std::mutex> lock(matcher_mutex_);
        if (signatures_.size() >= kMaxSignatures)
            return;
        signatures_.push_back(std::move(clean));
    }

    bool SignatureMatcher::match(uint16_t port, const std::string &payload, float &out_weight, std::string &out_match_name)
    {
        if (payload.empty())
            return false;

        const std::string lower_payload = to_lower_str(payload);

        std::lock_guard<std::mutex> lock(matcher_mutex_);
        bool matched = false;
        float best_weight = -1.0f;
        std::string best_name;

        for (const auto &sig : signatures_)
        {
            if (sig.target_port != 0 && sig.target_port != port)
                continue;

            bool hit = false;
            if (is_printable_ascii(sig.pattern))
            {
                hit = (lower_payload.find(to_lower_str(sig.pattern)) != std::string::npos);
            }
            else
            {
                hit = (payload.find(sig.pattern) != std::string::npos);
            }

            if (hit && sig.threat_weight > best_weight)
            {
                matched = true;
                best_weight = sig.threat_weight;
                best_name = sig.name;
            }
        }

        if (matched)
        {
            out_weight = best_weight;
            out_match_name = best_name;
        }
        return matched;
    }

} // namespace sentinel::modules::ids_ips