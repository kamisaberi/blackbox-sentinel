#include "backdoor_scanner.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstring>
#include <string>

namespace sentinel::modules::fse
{
    namespace
    {
        uint16_t read_le16(const uint8_t *p)
        {
            uint16_t v = 0;
            std::memcpy(&v, p, sizeof(v));
            return v;
        }

        uint32_t read_le32(const uint8_t *p)
        {
            uint32_t v = 0;
            std::memcpy(&v, p, sizeof(v));
            return v;
        }

        std::string to_lower_bytes(const uint8_t *raw, size_t size)
        {
            std::string s;
            s.reserve(size);
            for (size_t i = 0; i < size; ++i)
            {
                s.push_back(static_cast<char>(std::tolower(raw[i])));
            }
            return s;
        }

        // Matches pattern case-insensitively in either ASCII or UTF-16LE (common in UEFI images).
        bool contains_ascii_or_utf16le(const std::string &lower_blob, const std::string &lower_pat)
        {
            if (lower_blob.find(lower_pat) != std::string::npos)
                return true;

            std::string u16;
            u16.reserve(lower_pat.size() * 2);
            for (char ch : lower_pat)
            {
                u16.push_back(ch);
                u16.push_back('\0');
            }
            return lower_blob.find(u16) != std::string::npos;
        }

        double max_window_shannon_entropy(const uint8_t *raw, size_t size, size_t win)
        {
            if (size < win) return 0.0;
            double max_h = 0.0;
            const size_t step = win / 2;
            for (size_t off = 0; off + win <= size; off += step)
            {
                std::array<size_t, 256> freq{};
                for (size_t i = 0; i < win; ++i)
                {
                    ++freq[raw[off + i]];
                }
                const double n = static_cast<double>(win);
                double h = 0.0;
                for (size_t c : freq)
                {
                    if (c == 0) continue;
                    const double p = static_cast<double>(c) / n;
                    h -= p * std::log2(p);
                }
                if (h > max_h) max_h = h;
            }
            return max_h;
        }

        bool has_suspicious_pe_section(const uint8_t *raw, size_t size, std::string &out_finding)
        {
            if (size < 64 || read_le16(raw) != 0x5A4DU) // "MZ"
                return false;

            const uint32_t pe_off = read_le32(raw + 60);
            if (static_cast<size_t>(pe_off) + 24 > size)
                return false;
            if (read_le32(raw + pe_off) != 0x00004550U) // "PE\0\0"
                return false;

            const uint16_t num_sec = read_le16(raw + pe_off + 6);
            const uint16_t opt_hdr = read_le16(raw + pe_off + 20);
            const size_t sec_table = static_cast<size_t>(pe_off) + 24 + opt_hdr;
            if (num_sec > 96) return false;

            const char *const bad_secs[] = {".evil", ".bootkit", ".smmhook", ".payload", ".hook"};
            for (uint16_t i = 0; i < num_sec; ++i)
            {
                const size_t off = sec_table + static_cast<size_t>(i) * 40;
                if (off + 8 > size) break;
                std::string name(reinterpret_cast<const char *>(raw + off), 8);
                name.erase(std::find(name.begin(), name.end(), '\0'), name.end());
                for (char &ch : name) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                for (const char *bs : bad_secs)
                {
                    if (name == bs)
                    {
                        out_finding = "Suspicious UEFI/PE section header detected: " + name;
                        return true;
                    }
                }
            }
            return false;
        }
    } // namespace

    BackdoorScanner::BackdoorScanner()
    {
        known_signatures_.push_back({"moonbounce", "MoonBounce UEFI Bootkit Stage-1 Hook"});
        known_signatures_.push_back({"cosmicstrand", "CosmicStrand MBR/CSM Firmware Rootkit"});
        known_signatures_.push_back({"blacklotus", "BlackLotus UEFI Secure Boot Bypass"});
        known_signatures_.push_back({"smmbackdoor", "System Management Mode (SMM) Cache Poisoning"});
        known_signatures_.push_back({"lojax", "LoJax UEFI SPI-Flash Persistence Rootkit"});
        known_signatures_.push_back({"mosaicregressor", "MosaicRegressor UEFI DXE Implant"});
        known_signatures_.push_back({"especter", "ESPecter EFI System Partition Bootkit"});
        known_signatures_.push_back({"batondrop", "BatonDrop Secure Boot Bypass Loader"});
        known_signatures_.push_back({"trickboot", "TrickBoot SPI Flash Manipulation Module"});
        known_signatures_.push_back({"logofail", "LogoFAIL Boot-Logo Parser Exploit Indicator"});
        known_signatures_.push_back({"bootkitty", "Bootkitty Linux UEFI Bootkit Indicator"});
        known_signatures_.push_back({"dxecorehook", "Suspicious DXE Core Protocol Hook"});
        known_signatures_.push_back({"setvariablehook", "Suspicious UEFI Runtime SetVariable Hook"});
        known_signatures_.push_back({"mokutil --disable-validation", "Secure Boot Validation Disable Command"});
        known_signatures_.push_back({"bcdedit /set testsigning on", "Windows Test-Signing Boot Bypass Command"});
    }

    bool BackdoorScanner::scan_for_rootkit_signatures(const uint8_t *raw_bytes, size_t size, std::string &out_finding)
    {
        if (!raw_bytes || size < 32)
            return false;

        // 1. Bounds-checked PE/EFI section inspection.
        if (has_suspicious_pe_section(raw_bytes, size, out_finding))
            return true;

        // 2. Case-insensitive ASCII + UTF-16LE firmware/bootkit signature scan.
        const std::string lower_blob = to_lower_bytes(raw_bytes, size);
        for (const auto &[pattern, description] : known_signatures_)
        {
            if (contains_ascii_or_utf16le(lower_blob, pattern))
            {
                out_finding = description;
                return true;
            }
        }

        // 3. Sliding-window Shannon entropy check for packed/encrypted firmware payloads.
        if (size >= 8192)
        {
            const double max_ent = max_window_shannon_entropy(raw_bytes, size, 4096);
            if (max_ent >= 7.85)
            {
                out_finding = "Anomalous high-entropy packed/encrypted firmware region (H=" +
                              std::to_string(max_ent) + " bits/byte)";
                return true;
            }
        }

        return false;
    }

} // namespace sentinel::modules::fse