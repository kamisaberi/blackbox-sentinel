#include "sentinel/plugin.hpp"

#include <openssl/evp.h>

#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

#pragma pack(push, 1)
struct PcapGlobalHeader {
    uint32_t magic_number{0xa1b2c3d4U};
    uint16_t version_major{2};
    uint16_t version_minor{4};
    int32_t thiszone{0};
    uint32_t sigfigs{0};
    uint32_t snaplen{65535};
    uint32_t network{1}; // LINKTYPE_ETHERNET
};

struct PcapPacketHeader {
    uint32_t ts_sec{0};
    uint32_t ts_usec{0};
    uint32_t incl_len{0};
    uint32_t orig_len{0};
};
#pragma pack(pop)

bool extract_json_string(const std::string& json, const std::string& key, std::string& out) {
    const std::string needle = "\"" + key + "\"";
    const size_t kpos = json.find(needle);
    if (kpos == std::string::npos) return false;
    const size_t colon = json.find(':', kpos + needle.size());
    if (colon == std::string::npos) return false;
    const size_t q1 = json.find('"', colon + 1);
    if (q1 == std::string::npos) return false;
    const size_t q2 = json.find('"', q1 + 1);
    if (q2 == std::string::npos) return false;
    out = json.substr(q1 + 1, q2 - q1 - 1);
    return true;
}

bool extract_json_size(const std::string& json, const std::string& key, size_t& out) {
    const std::string needle = "\"" + key + "\"";
    const size_t kpos = json.find(needle);
    if (kpos == std::string::npos) return false;
    const size_t colon = json.find(':', kpos + needle.size());
    if (colon == std::string::npos) return false;
    const size_t start = json.find_first_of("0123456789", colon + 1);
    if (start == std::string::npos) return false;
    char* endp = nullptr;
    const unsigned long long val = std::strtoull(json.c_str() + start, &endp, 10);
    if (endp == json.c_str() + start) return false;
    out = static_cast<size_t>(val);
    return true;
}

bool is_safe_path_str(const std::string& p) {
    if (p.empty() || p.find('\0') != std::string::npos) return false;
    for (const auto& part : std::filesystem::path(p)) {
        if (part == "..") return false;
    }
    return true;
}

uint32_t parse_ipv4_be(const std::string& ip_str) {
    struct in_addr addr{};
    if (::inet_pton(AF_INET, ip_str.c_str(), &addr) == 1) {
        return addr.s_addr;
    }
    return htonl(0x7F000001U);
}

std::vector<uint8_t> build_eth_ipv4_udp_frame(const blackbox::SecurityEvent& ev) {
    std::ostringstream js;
    js << "{\"encapsulation\":\"security_event_record\","
       << "\"event_id\":" << ev.event_id << ","
       << "\"port\":" << ev.port << ","
       << "\"score\":" << std::fixed << std::setprecision(4) << ev.anomaly_score << "}";
    const std::string payload = js.str();

    const size_t eth_len = 14;
    const size_t ip_len = 20;
    const size_t udp_len = 8;
    const size_t total_len = eth_len + ip_len + udp_len + payload.size();

    std::vector<uint8_t> frame(total_len, 0);
    // Ethernet EtherType IPv4 (0x0800)
    frame[12] = 0x08;
    frame[13] = 0x00;

    // IPv4 header
    uint8_t* ip = frame.data() + eth_len;
    ip[0] = 0x45; // v4, IHL=5
    const uint16_t ip_total = htons(static_cast<uint16_t>(ip_len + udp_len + payload.size()));
    std::memcpy(ip + 2, &ip_total, 2);
    ip[8] = 64; // TTL
    ip[9] = 17; // UDP
    const uint32_t src_ip = parse_ipv4_be(ev.source_ip);
    const uint32_t dst_ip = parse_ipv4_be(ev.destination_ip);
    std::memcpy(ip + 12, &src_ip, 4);
    std::memcpy(ip + 16, &dst_ip, 4);

    // UDP header
    uint8_t* udp = ip + ip_len;
    const uint16_t sport = htons(ev.port ? ev.port : 51400);
    const uint16_t dport = htons(ev.port ? ev.port : 51400);
    const uint16_t ulen = htons(static_cast<uint16_t>(udp_len + payload.size()));
    std::memcpy(udp + 0, &sport, 2);
    std::memcpy(udp + 2, &dport, 2);
    std::memcpy(udp + 4, &ulen, 2);

    std::memcpy(udp + udp_len, payload.data(), payload.size());
    return frame;
}

bool write_all_0600(const std::filesystem::path& path, const std::vector<uint8_t>& bytes) {
    const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) return false;
    size_t written = 0;
    bool ok = true;
    while (written < bytes.size()) {
        const ssize_t n = ::write(fd, bytes.data() + written, bytes.size() - written);
        if (n > 0) {
            written += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            ok = false;
            break;
        }
    }
    ::close(fd);
    return ok;
}

std::string sha256_hex(const std::vector<uint8_t>& bytes) {
    std::array<uint8_t, 32> digest{};
    unsigned int md_len = 0;
    if (EVP_Digest(bytes.data(), bytes.size(), digest.data(), &md_len, EVP_sha256(), nullptr) != 1 ||
        md_len != digest.size()) {
        return {};
    }
    std::ostringstream ss;
    ss << std::hex << std::setfill('0');
    for (uint8_t b : digest) {
        ss << std::setw(2) << static_cast<unsigned int>(b);
    }
    return ss.str();
}

} // namespace

class PCAPCarverPlugin : public sentinel::plugin::ISentinelPlugin {
public:
    const char* get_name() const override { return "PrePost_Breach_PCAP_Carver"; }
    const char* get_version() const override { return "1.0.0"; }
    sentinel::plugin::SentinelPluginType get_type() const override {
        return sentinel::plugin::SentinelPluginType::Forensics;
    }

    bool initialize(const std::string& config_json) override {
        std::lock_guard<std::mutex> lock(mutex_);
        ring_.clear();
        ring_capacity_ = 2000;

        size_t cfg_cap = 0;
        if (extract_json_size(config_json, "ring_capacity", cfg_cap) && cfg_cap >= 16 && cfg_cap <= 50000) {
            ring_capacity_ = cfg_cap;
        }

        std::string cfg_dir;
        if (extract_json_string(config_json, "storage_dir", cfg_dir)) {
            if (!is_safe_path_str(cfg_dir)) {
                std::cerr << "[PCAP Carver] Invalid storage_dir rejected." << std::endl;
                return false;
            }
            storage_dir_ = cfg_dir;
        } else {
            storage_dir_ = "/var/log/sentinel/pcaps";
        }

        std::error_code ec;
        std::filesystem::create_directories(storage_dir_, ec);
        if (ec || !write_probe(storage_dir_)) {
            storage_dir_ = "/tmp/sentinel_pcaps";
            ec.clear();
            std::filesystem::create_directories(storage_dir_, ec);
        }

        std::cout << "[PCAP Carver] Active (dir=" << storage_dir_
                  << ", ring_capacity=" << ring_capacity_
                  << ", format=libpcap_v2.4_event_encapsulated)." << std::endl;
        return true;
    }

    void process_event(blackbox::SecurityEvent& event) override {
        std::lock_guard<std::mutex> lock(mutex_);
        ring_.push_back(event);
        while (ring_.size() > ring_capacity_) {
            ring_.pop_front();
        }

        if (event.level < blackbox::ThreatLevel::Critical) {
            return;
        }

        std::vector<uint8_t> pcap_bytes;
        pcap_bytes.reserve(sizeof(PcapGlobalHeader) + ring_.size() * 128);

        PcapGlobalHeader ghdr{};
        const auto* gp = reinterpret_cast<const uint8_t*>(&ghdr);
        pcap_bytes.insert(pcap_bytes.end(), gp, gp + sizeof(ghdr));

        size_t pkt_count = 0;
        for (const auto& ev : ring_) {
            const std::vector<uint8_t> frame = build_eth_ipv4_udp_frame(ev);
            const auto us_total = std::chrono::duration_cast<std::chrono::microseconds>(
                                      ev.timestamp.time_since_epoch())
                                      .count();
            PcapPacketHeader phdr{};
            phdr.ts_sec = static_cast<uint32_t>(us_total > 0 ? (us_total / 1000000) : 0);
            phdr.ts_usec = static_cast<uint32_t>(us_total > 0 ? (us_total % 1000000) : 0);
            phdr.incl_len = static_cast<uint32_t>(frame.size());
            phdr.orig_len = static_cast<uint32_t>(frame.size());

            const auto* pp = reinterpret_cast<const uint8_t*>(&phdr);
            pcap_bytes.insert(pcap_bytes.end(), pp, pp + sizeof(phdr));
            pcap_bytes.insert(pcap_bytes.end(), frame.begin(), frame.end());
            ++pkt_count;
        }

        const std::string fname = "evidence_event_" + std::to_string(event.event_id) + ".pcap";
        const std::filesystem::path pcap_path = storage_dir_ / fname;
        const std::filesystem::path sha_path = storage_dir_ / (fname + ".sha256");

        const std::string digest = sha256_hex(pcap_bytes);
        if (digest.empty()) {
            std::cerr << "[PCAP Carver] SHA-256 digest failed for Event #" << event.event_id << std::endl;
            return;
        }

        const std::string sha_line = digest + "  " + fname + "\n";
        std::vector<uint8_t> sha_bytes(sha_line.begin(), sha_line.end());
        if (write_all_0600(pcap_path, pcap_bytes) && write_all_0600(sha_path, sha_bytes)) {
            std::cout << "[PCAP Carver] Carved " << pkt_count << " record(s) ("
                      << pcap_bytes.size() << " B) sha256=" << digest.substr(0, 16)
                      << "... -> " << pcap_path << std::endl;
        } else {
            std::cerr << "[PCAP Carver] Failed writing PCAP evidence: " << pcap_path << std::endl;
        }
    }

    void shutdown() override {
        std::lock_guard<std::mutex> lock(mutex_);
        ring_.clear();
        std::cout << "[PCAP Carver] Shut down." << std::endl;
    }

private:
    static bool write_probe(const std::filesystem::path& dir) {
        const std::filesystem::path probe = dir / (".probe_" + std::to_string(::getpid()));
        const int fd = ::open(probe.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (fd < 0) return false;
        ::close(fd);
        std::error_code ec;
        std::filesystem::remove(probe, ec);
        return true;
    }

    std::mutex mutex_;
    std::filesystem::path storage_dir_{"/var/log/sentinel/pcaps"};
    size_t ring_capacity_{2000};
    std::deque<blackbox::SecurityEvent> ring_;
};

extern "C" {
    sentinel::plugin::ISentinelPlugin* create_sentinel_plugin() { return new PCAPCarverPlugin(); }
    void destroy_sentinel_plugin(sentinel::plugin::ISentinelPlugin* p) { delete p; }
}