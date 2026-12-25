#include "binary_pe_parser.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <string>

namespace sentinel::modules::epp_ngav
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
    } // namespace

    bool BinaryPEParser::inspect_binary_header(const uint8_t *header_data, size_t size, std::string &out_finding)
    {
        if (!header_data || size < 64)
            return false;

        // 1. Bounds-checked ELF32 / ELF64 header inspection (\x7fELF).
        if (header_data[0] == 0x7f && header_data[1] == 'E' &&
            header_data[2] == 'L' && header_data[3] == 'F')
        {
            const uint8_t ei_class = header_data[4]; // 1 = ELF32, 2 = ELF64
            const uint16_t e_type = read_le16(header_data + 16);
            const uint16_t e_machine = read_le16(header_data + 18);
            if (ei_class != 1 && ei_class != 2)
            {
                out_finding = "Malformed ELF e_class header";
                return false;
            }
            std::string kind = (e_type == 2) ? "ET_EXEC" : ((e_type == 3) ? "ET_DYN" : "ELF");
            std::string arch = (e_machine == 0x3E) ? "x86_64" : ((e_machine == 0xB7) ? "AArch64" : "arch=" + std::to_string(e_machine));
            out_finding = "Executable ELF" + std::string(ei_class == 2 ? "64" : "32") +
                          " Binary Identified (" + kind + ", " + arch + ")";
            return true;
        }

        // 2. Bounds-checked PE / MZ header inspection.
        if (header_data[0] == 'M' && header_data[1] == 'Z')
        {
            const uint32_t pe_off = read_le32(header_data + 60);
            if (static_cast<size_t>(pe_off) + 24 > size || read_le32(header_data + pe_off) != 0x00004550U)
            {
                out_finding = "Truncated or non-PE DOS MZ header";
                return false;
            }

            const uint16_t machine = read_le16(header_data + pe_off + 4);
            const uint16_t num_sec = read_le16(header_data + pe_off + 6);
            const uint16_t opt_hdr = read_le16(header_data + pe_off + 20);
            const size_t sec_table = static_cast<size_t>(pe_off) + 24 + opt_hdr;

            bool has_rwx = false;
            bool has_packer = false;
            if (num_sec <= 96)
            {
                for (uint16_t i = 0; i < num_sec; ++i)
                {
                    const size_t off = sec_table + static_cast<size_t>(i) * 40;
                    if (off + 40 > size) break;

                    std::string sname(reinterpret_cast<const char *>(header_data + off), 8);
                    sname.erase(std::find(sname.begin(), sname.end(), '\0'), sname.end());
                    for (char &ch : sname) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                    if (sname.rfind("upx", 0) == 0 || sname == ".evil" || sname == ".hook")
                    {
                        has_packer = true;
                    }
                    const uint32_t chars = read_le32(header_data + off + 36);
                    // IMAGE_SCN_MEM_EXECUTE (0x20000000) | IMAGE_SCN_MEM_WRITE (0x80000000)
                    if ((chars & 0xA0000000U) == 0xA0000000U)
                    {
                        has_rwx = true;
                    }
                }
            }

            std::string arch = (machine == 0x8664) ? "x64" : ((machine == 0xAA64) ? "ARM64" : "x86/other");
            out_finding = "Portable Executable (PE/MZ, " + arch + ", sections=" + std::to_string(num_sec);
            if (has_rwx) out_finding += ", RWX_SECTION";
            if (has_packer) out_finding += ", PACKER_SECTION";
            out_finding += ")";
            return true;
        }

        return false;
    }

} // namespace sentinel::modules::epp_ngav