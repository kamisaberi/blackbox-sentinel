#pragma once

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <spawn.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char **environ;

namespace sentinel::ctl_exec
{
    namespace fs = std::filesystem;

    inline std::string json_escape(const std::string &in)
    {
        std::string out;
        out.reserve(in.size() + 8U);
        for (unsigned char c : in)
        {
            switch (c)
            {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20U)
                {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out += buf;
                }
                else
                {
                    out.push_back(static_cast<char>(c));
                }
                break;
            }
        }
        return out;
    }

    inline std::string json_extract_string(const std::string &json, const std::string &key)
    {
        const size_t pos = json.find("\"" + key + "\"");
        if (pos == std::string::npos)
            return "";
        const size_t colon = json.find(':', pos);
        if (colon == std::string::npos)
            return "";
        const size_t start = json.find('"', colon + 1U);
        if (start == std::string::npos)
            return "";

        std::string out;
        for (size_t i = start + 1U; i < json.size(); ++i)
        {
            if (json[i] == '\\' && i + 1U < json.size())
            {
                const char next = json[++i];
                switch (next)
                {
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                default:   out.push_back(next); break;
                }
            }
            else if (json[i] == '"')
            {
                return out;
            }
            else
            {
                out.push_back(json[i]);
            }
        }
        return "";
    }

    inline bool save_private_file(const fs::path &p, const std::string &content)
    {
        std::ofstream out(p, std::ios::trunc);
        if (!out.is_open())
            return false;
        out << content;
        out.close();
        (void)::chmod(p.c_str(), S_IRUSR | S_IWUSR); // 0600 owner read/write only
        return true;
    }

    inline std::string exec_capture(
        const std::vector<std::string> &args,
        int &out_exit_code,
        bool merge_stderr = false,
        bool quiet_stderr = true)
    {
        out_exit_code = -1;
        if (args.empty())
            return "";

        int pipefd[2]{-1, -1};
        if (::pipe(pipefd) != 0)
            return "";

        posix_spawn_file_actions_t fa;
        if (posix_spawn_file_actions_init(&fa) != 0)
        {
            ::close(pipefd[0]);
            ::close(pipefd[1]);
            return "";
        }

        (void)posix_spawn_file_actions_adddup2(&fa, pipefd[1], STDOUT_FILENO);
        if (merge_stderr)
        {
            (void)posix_spawn_file_actions_adddup2(&fa, pipefd[1], STDERR_FILENO);
        }
        else if (quiet_stderr)
        {
            (void)posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
        }
        (void)posix_spawn_file_actions_addclose(&fa, pipefd[0]);
        (void)posix_spawn_file_actions_addclose(&fa, pipefd[1]);

        std::vector<char *> argv;
        argv.reserve(args.size() + 1U);
        for (const auto &a : args)
        {
            argv.push_back(const_cast<char *>(a.c_str()));
        }
        argv.push_back(nullptr);

        pid_t pid = -1;
        const int rc = posix_spawnp(&pid, argv[0], &fa, nullptr, argv.data(), environ);
        posix_spawn_file_actions_destroy(&fa);
        ::close(pipefd[1]);

        std::string output;
        if (rc == 0 && pid > 0)
        {
            char buf[4096];
            while (true)
            {
                const ssize_t n = ::read(pipefd[0], buf, sizeof(buf));
                if (n > 0)
                {
                    output.append(buf, static_cast<size_t>(n));
                }
                else if (n < 0 && errno == EINTR)
                {
                    continue;
                }
                else
                {
                    break;
                }
            }

            int status = 0;
            pid_t w = -1;
            do
            {
                w = ::waitpid(pid, &status, 0);
            } while (w < 0 && errno == EINTR);

            if (w == pid && WIFEXITED(status))
                out_exit_code = WEXITSTATUS(status);
        }

        ::close(pipefd[0]);
        return output;
    }

    inline int exec_status(const std::vector<std::string> &args, bool quiet_stderr = false)
    {
        if (args.empty())
            return -1;

        posix_spawn_file_actions_t fa;
        if (posix_spawn_file_actions_init(&fa) != 0)
            return -1;

        if (quiet_stderr)
        {
            (void)posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
        }

        std::vector<char *> argv;
        argv.reserve(args.size() + 1U);
        for (const auto &a : args)
        {
            argv.push_back(const_cast<char *>(a.c_str()));
        }
        argv.push_back(nullptr);

        pid_t pid = -1;
        const int rc = posix_spawnp(&pid, argv[0], &fa, nullptr, argv.data(), environ);
        posix_spawn_file_actions_destroy(&fa);
        if (rc != 0 || pid <= 0)
            return -1;

        int status = 0;
        pid_t w = -1;
        do
        {
            w = ::waitpid(pid, &status, 0);
        } while (w < 0 && errno == EINTR);

        return (w == pid && WIFEXITED(status)) ? WEXITSTATUS(status) : -1;
    }

    inline void http_status_call(
        const std::string &method,
        const std::string &url,
        const std::string &token,
        const std::string &content_type,
        const std::string &json_body,
        const std::string &form_file_path,
        std::string &out_body,
        int &out_http_code)
    {
        out_body.clear();
        out_http_code = 0;

        std::vector<std::string> args = {
            "curl", "-sSL", "-w", "\n%{http_code}", "-X", method};
        if (!token.empty())
        {
            args.push_back("-H");
            args.push_back("Authorization: Bearer " + token);
        }
        if (!content_type.empty())
        {
            args.push_back("-H");
            args.push_back("Content-Type: " + content_type);
        }
        if (!json_body.empty())
        {
            args.push_back("-d");
            args.push_back(json_body);
        }
        if (!form_file_path.empty())
        {
            args.push_back("-F");
            args.push_back("file=@" + form_file_path);
        }
        args.push_back("--");
        args.push_back(url);

        int rc = 0;
        const std::string raw = exec_capture(args, rc, true, false);
        std::istringstream in(raw);
        std::string line, last_line;
        while (std::getline(in, line))
        {
            if (!line.empty())
            {
                last_line = line;
                out_body += line + "\n";
            }
        }
        if (!last_line.empty())
        {
            try
            {
                out_http_code = std::stoi(last_line);
            }
            catch (...)
            {
                out_http_code = 0;
            }
        }
    }

    inline bool http_download_atomic(
        const std::string &url,
        const std::string &token,
        const fs::path &target_file)
    {
        std::error_code ec;
        if (!target_file.parent_path().empty())
            fs::create_directories(target_file.parent_path(), ec);

        const fs::path part_file = target_file.string() + ".part." + std::to_string(::getpid());
        std::vector<std::string> args = {"curl", "-sSL", "-f"};
        if (!token.empty())
        {
            args.push_back("-H");
            args.push_back("Authorization: Bearer " + token);
        }
        args.push_back("-o");
        args.push_back(part_file.string());
        args.push_back("--");
        args.push_back(url);

        const int rc = exec_status(args, true);
        if (rc == 0 && fs::exists(part_file, ec) && fs::file_size(part_file, ec) > 0)
        {
            fs::rename(part_file, target_file, ec);
            if (!ec)
                return true;
        }
        fs::remove(part_file, ec);
        return false;
    }

    // Native /proc cmdline scanner (zero subprocess / zero shell)
    inline std::vector<pid_t> find_pids_by_substring(const std::string &needle)
    {
        std::vector<pid_t> pids;
        if (needle.empty())
            return pids;

        std::error_code ec;
        for (const auto &entry : fs::directory_iterator("/proc", ec))
        {
            if (ec)
                break;
            if (!entry.is_directory(ec))
                continue;
            const std::string fname = entry.path().filename().string();
            if (fname.empty() || !std::all_of(fname.begin(), fname.end(), [](unsigned char c) { return c >= '0' && c <= '9'; }))
                continue;

            std::ifstream f(entry.path() / "cmdline", std::ios::binary);
            if (!f.is_open())
                continue;
            std::string cmdline((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
            for (char &ch : cmdline)
            {
                if (ch == '\0')
                    ch = ' ';
            }
            if (cmdline.find(needle) != std::string::npos)
            {
                const pid_t pid = static_cast<pid_t>(std::strtol(fname.c_str(), nullptr, 10));
                if (pid > 1 && pid != ::getpid())
                    pids.push_back(pid);
            }
        }
        return pids;
    }

    inline size_t signal_sentinel_hup()
    {
        size_t signaled = 0;
        for (pid_t pid : find_pids_by_substring("/usr/local/bin/sentinel"))
        {
            if (::kill(pid, SIGHUP) == 0)
                ++signaled;
        }
        return signaled;
    }

} // namespace sentinel::ctl_exec
