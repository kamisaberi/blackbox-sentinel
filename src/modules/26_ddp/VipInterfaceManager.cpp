#include "VipInterfaceManager.hpp"
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <fcntl.h>
#include <iostream>
#include <net/if.h>
#include <spawn.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char** environ;

namespace sentinel::deception {

namespace {

bool is_valid_ifname(const std::string& name) noexcept {
    if (name.empty() || name.size() >= IFNAMSIZ) {
        return false;
    }
    for (unsigned char c : name) {
        if (!std::isalnum(c) && c != '-' && c != '_' && c != '.') {
            return false;
        }
    }
    return true;
}

bool is_valid_ipv4(const std::string& ip) noexcept {
    struct in_addr addr{};
    return ::inet_pton(AF_INET, ip.c_str(), &addr) == 1;
}

bool run_ip_command(const std::vector<std::string>& args) noexcept {
    std::vector<char*> argv;
    argv.reserve(args.size() + 1U);
    for (const auto& a : args) {
        argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);

    posix_spawn_file_actions_t fa;
    if (posix_spawn_file_actions_init(&fa) != 0) {
        return false;
    }
    (void)posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    (void)posix_spawn_file_actions_adddup2(&fa, STDOUT_FILENO, STDERR_FILENO);

    pid_t pid = -1;
    const int rc = posix_spawnp(&pid, "ip", &fa, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc != 0 || pid <= 0) {
        return false;
    }

    int status = 0;
    pid_t w = -1;
    do {
        w = ::waitpid(pid, &status, 0);
    } while (w < 0 && errno == EINTR);

    return (w == pid) && WIFEXITED(status) && (WEXITSTATUS(status) == 0);
}

} // namespace

bool VipInterfaceManager::bind_vip(const std::string& interface_name,
                                   const std::string& vip_address,
                                   uint8_t cidr_mask,
                                   const std::string& decoy_profile) {
    if (!is_valid_ifname(interface_name) || !is_valid_ipv4(vip_address) || cidr_mask > 32U) {
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);

    // Check if already bound
    for (const auto& entry : active_vips_) {
        if (entry.vip_address == vip_address) return true;
    }

    const std::string addr_cidr = vip_address + "/" + std::to_string(static_cast<int>(cidr_mask));
    std::vector<std::string> cmd = {"ip", "addr", "add", addr_cidr, "dev", interface_name};
    const std::string label = interface_name + ":ddp";
    if (label.size() < IFNAMSIZ) {
        cmd.push_back("label");
        cmd.push_back(label);
    }

    if (run_ip_command(cmd)) {
        active_vips_.push_back({
            .vip_address = vip_address,
            .interface_name = interface_name,
            .cidr_mask = cidr_mask,
            .decoy_profile = decoy_profile
        });
        std::cout << "[VipManager] Bound secondary VIP [" << vip_address << "] on "
                  << interface_name << " for decoy profile: " << decoy_profile << std::endl;
        return true;
    }

    return false;
}

bool VipInterfaceManager::unbind_vip(const std::string& vip_address) {
    std::lock_guard<std::mutex> lock(mutex_);

    for (auto it = active_vips_.begin(); it != active_vips_.end(); ++it) {
        if (it->vip_address == vip_address) {
            const std::string addr_cidr = it->vip_address + "/" + std::to_string(static_cast<int>(it->cidr_mask));
            (void)run_ip_command({"ip", "addr", "del", addr_cidr, "dev", it->interface_name});

            std::cout << "[VipManager] Unbound secondary VIP [" << vip_address << "]" << std::endl;
            active_vips_.erase(it);
            return true;
        }
    }
    return false;
}

void VipInterfaceManager::unbind_all() {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& entry : active_vips_) {
        const std::string addr_cidr = entry.vip_address + "/" + std::to_string(static_cast<int>(entry.cidr_mask));
        (void)run_ip_command({"ip", "addr", "del", addr_cidr, "dev", entry.interface_name});
    }
    active_vips_.clear();
}

std::vector<DecoyVipEntry> VipInterfaceManager::list_active_vips() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return active_vips_;
}

} // namespace sentinel::deception