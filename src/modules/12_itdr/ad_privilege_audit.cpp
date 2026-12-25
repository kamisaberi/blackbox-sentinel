#include "ad_privilege_audit.hpp"

#include <cctype>
#include <string>

namespace sentinel::modules::itdr
{
    namespace
    {
        std::string to_upper_safe(const std::string &in)
        {
            std::string out;
            out.reserve(in.size());
            for (unsigned char c : in)
            {
                out.push_back(static_cast<char>(std::toupper(c)));
            }
            return out;
        }

        std::string to_lower_safe(const std::string &in)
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

    ADPrivilegeAudit::ADPrivilegeAudit()
    {
        critical_groups_.insert("DOMAIN ADMINS");
        critical_groups_.insert("ENTERPRISE ADMINS");
        critical_groups_.insert("SCHEMA ADMINS");
        critical_groups_.insert("ADMINISTRATORS");
        critical_groups_.insert("BACKUP OPERATORS");
        critical_groups_.insert("ACCOUNT OPERATORS");
        critical_groups_.insert("SERVER OPERATORS");
        critical_groups_.insert("PRINT OPERATORS");
        critical_groups_.insert("DNSADMINS");
        critical_groups_.insert("ENTERPRISE KEY ADMINS");
    }

    bool ADPrivilegeAudit::audit_event(uint32_t event_id,
                                       const std::string &target_group,
                                       const std::string &member_name,
                                       std::string &out_alert)
    {
        const std::string grp_upper = to_upper_safe(target_group);

        // Windows Security Events: 4728 (global), 4732 (local), 4735 (local change),
        // 4755 (universal change), 4756 (universal member add).
        if (event_id == 4728 || event_id == 4732 || event_id == 4735 ||
            event_id == 4755 || event_id == 4756)
        {
            std::lock_guard<std::mutex> lock(audit_mutex_);
            if (critical_groups_.find(grp_upper) != critical_groups_.end())
            {
                out_alert = "Critical privilege escalation: user " + member_name +
                            " added/modified in sensitive group " + target_group;
                return true;
            }
        }

        // Event 4672: Special privileges assigned to new logon (case-insensitive check).
        if (event_id == 4672)
        {
            const std::string m_low = to_lower_safe(member_name);
            if (m_low.find("admin") != std::string::npos ||
                m_low.find("root") != std::string::npos ||
                m_low.find("system") != std::string::npos ||
                m_low.find("krbtgt") != std::string::npos ||
                m_low.find("svc_") != std::string::npos)
            {
                out_alert = "Sensitive administrator privilege logon assigned: " + member_name;
                return true;
            }
        }

        return false;
    }

} // namespace sentinel::modules::itdr