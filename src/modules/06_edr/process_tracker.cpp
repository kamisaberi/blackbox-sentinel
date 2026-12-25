#include "process_tracker.hpp"

#include <cctype>
#include <unordered_set>

namespace sentinel::modules::edr
{
    namespace
    {
        constexpr size_t kMaxProcessNodes = 8192;
        constexpr size_t kMaxAncestorDepth = 8;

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

        bool is_service_or_doc_parent(const std::string &lower_name)
        {
            return lower_name == "nginx" || lower_name == "apache2" || lower_name == "httpd" ||
                   lower_name == "php-fpm" || lower_name == "node" || lower_name == "java" ||
                   lower_name == "postgres" || lower_name == "mysqld" ||
                   lower_name == "winword.exe" || lower_name == "excel.exe" ||
                   lower_name == "powerpnt.exe" || lower_name == "outlook.exe";
        }

        bool is_interpreter_or_shell(const std::string &lower_name)
        {
            return lower_name == "sh" || lower_name == "bash" || lower_name == "dash" ||
                   lower_name == "zsh" || lower_name == "cmd.exe" || lower_name == "powershell.exe" ||
                   lower_name == "pwsh" || lower_name == "nc" || lower_name == "ncat" ||
                   lower_name == "socat";
        }

        bool has_suspicious_cmdline(const std::string &lower_cmd)
        {
            return lower_cmd.find("/dev/tcp/") != std::string::npos ||
                   lower_cmd.find("base64 -d") != std::string::npos ||
                   lower_cmd.find("| sh") != std::string::npos ||
                   lower_cmd.find("| bash") != std::string::npos ||
                   lower_cmd.find("nc -e") != std::string::npos ||
                   lower_cmd.find(" -enc ") != std::string::npos ||
                   lower_cmd.find("chmod +x /tmp/") != std::string::npos;
        }
    } // namespace

    void ProcessTracker::register_process(uint32_t pid, uint32_t ppid, const std::string &name, const std::string &cmdline)
    {
        if (pid == 0) return;

        std::lock_guard<std::mutex> lock(tree_mutex_);
        if (process_tree_.size() >= kMaxProcessNodes && process_tree_.find(pid) == process_tree_.end())
        {
            process_tree_.erase(process_tree_.begin());
        }
        process_tree_[pid] = {pid, ppid, name, cmdline};
    }

    bool ProcessTracker::is_suspicious_lineage(uint32_t pid, std::string &out_reason)
    {
        std::lock_guard<std::mutex> lock(tree_mutex_);
        const auto it = process_tree_.find(pid);
        if (it == process_tree_.end())
            return false;

        const auto &child = it->second;
        const std::string child_name = to_lower_str(child.process_name);
        const std::string child_cmd = to_lower_str(child.cmdline);

        if (has_suspicious_cmdline(child_cmd))
        {
            out_reason = "Suspicious execution command line in process " + child.process_name;
            return true;
        }

        if (!is_interpreter_or_shell(child_name))
            return false;

        // Multi-hop cycle-safe ancestor walk (e.g., nginx -> python3 -> bash).
        uint32_t cur_ppid = child.parent_pid;
        std::unordered_set<uint32_t> visited;
        visited.insert(pid);

        for (size_t depth = 0; depth < kMaxAncestorDepth && cur_ppid != 0; ++depth)
        {
            if (!visited.insert(cur_ppid).second)
                break;

            const auto p_it = process_tree_.find(cur_ppid);
            if (p_it == process_tree_.end())
                break;

            const auto &anc = p_it->second;
            const std::string anc_name = to_lower_str(anc.process_name);
            if (is_service_or_doc_parent(anc_name))
            {
                out_reason = "Service/document ancestor (" + anc.process_name +
                             ") spawned shell/interpreter (" + child.process_name + ")";
                return true;
            }
            cur_ppid = anc.parent_pid;
        }

        return false;
    }

} // namespace sentinel::modules::edr