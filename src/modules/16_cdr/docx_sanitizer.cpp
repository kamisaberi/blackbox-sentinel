#include "docx_sanitizer.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>

namespace sentinel::modules::cdr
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

        std::string to_lower_copy(const std::string &in)
        {
            std::string out;
            out.reserve(in.size());
            for (unsigned char c : in)
            {
                out.push_back(static_cast<char>(std::tolower(c)));
            }
            return out;
        }

        std::string decode_xml_entities_and_normalize(const std::string &in)
        {
            std::string decoded;
            decoded.reserve(in.size());
            for (size_t i = 0; i < in.size(); ++i)
            {
                if (in[i] == '&')
                {
                    const size_t semi = in.find(';', i + 1);
                    if (semi != std::string::npos && (semi - i) <= 10)
                    {
                        const std::string ent = to_lower_copy(in.substr(i + 1, semi - i - 1));
                        if (ent == "quot") { decoded.push_back('"'); i = semi; continue; }
                        if (ent == "apos") { decoded.push_back('\''); i = semi; continue; }
                        if (ent == "amp")  { decoded.push_back('&'); i = semi; continue; }
                        if (ent == "lt")   { decoded.push_back('<'); i = semi; continue; }
                        if (ent == "gt")   { decoded.push_back('>'); i = semi; continue; }
                        if (ent.size() >= 2 && ent[0] == '#')
                        {
                            char *endp = nullptr;
                            const long code = (ent[1] == 'x')
                                                  ? std::strtol(ent.c_str() + 2, &endp, 16)
                                                  : std::strtol(ent.c_str() + 1, &endp, 10);
                            if (endp && *endp == '\0' && code >= 1 && code <= 127)
                            {
                                decoded.push_back(static_cast<char>(code));
                                i = semi;
                                continue;
                            }
                        }
                    }
                }
                decoded.push_back(in[i]);
            }

            // Lowercase and collapse whitespace to defeat split-token DDE evasion.
            std::string norm;
            norm.reserve(decoded.size());
            bool prev_ws = false;
            for (unsigned char c : decoded)
            {
                if (std::isspace(c))
                {
                    if (!prev_ws)
                    {
                        norm.push_back(' ');
                        prev_ws = true;
                    }
                }
                else
                {
                    norm.push_back(static_cast<char>(std::tolower(c)));
                    prev_ws = false;
                }
            }
            return norm;
        }

        bool is_suspicious_entry_name(const std::string &lower_name, std::string &out_finding)
        {
            if (lower_name.find("vbaproject.bin") != std::string::npos ||
                lower_name.find("vbadata.xml") != std::string::npos)
            {
                out_finding = "Embedded VBA macro binary/metadata container identified: " + lower_name;
                return true;
            }
            if (lower_name.find("oleobject") != std::string::npos ||
                lower_name.find("word/embeddings/") != std::string::npos)
            {
                out_finding = "Embedded OLE active object container identified: " + lower_name;
                return true;
            }
            if (lower_name.find("activex/") != std::string::npos)
            {
                out_finding = "Embedded ActiveX control detected inside OOXML archive: " + lower_name;
                return true;
            }
            return false;
        }
    } // namespace

    bool DOCXSanitizer::detect_vba_macros(const uint8_t *raw_bytes, size_t size, std::string &out_finding)
    {
        if (!raw_bytes || size < 30)
            return false;

        // 1. Walk real ZIP Local File Headers (PK\x03\x04) with strict overflow/bounds checks.
        size_t pos = 0;
        size_t parsed_entries = 0;
        while (pos + 30 <= size && parsed_entries < 4096)
        {
            if (read_le32(raw_bytes + pos) != 0x04034b50U)
                break;

            const uint32_t comp_size = read_le32(raw_bytes + pos + 18);
            const uint32_t uncomp_size = read_le32(raw_bytes + pos + 22);
            const uint16_t name_len = read_le16(raw_bytes + pos + 26);
            const uint16_t extra_len = read_le16(raw_bytes + pos + 28);

            const size_t header_end = pos + 30;
            if (name_len > size - header_end)
                break;
            const std::string entry_name(reinterpret_cast<const char *>(raw_bytes + header_end), name_len);
            const std::string lower_name = to_lower_copy(entry_name);

            if (is_suspicious_entry_name(lower_name, out_finding))
                return true;

            if (comp_size >= 64U && uncomp_size >= 65536U &&
                static_cast<uint64_t>(uncomp_size) > static_cast<uint64_t>(comp_size) * 100ULL)
            {
                out_finding = "Suspicious OOXML zip-bomb compression ratio in entry: " + entry_name;
                return true;
            }

            const size_t after_name = header_end + name_len;
            if (extra_len > size - after_name)
                break;
            const size_t after_extra = after_name + extra_len;
            if (comp_size > size - after_extra)
                break;

            pos = after_extra + comp_size;
            ++parsed_entries;
        }

        // 2. Fallback scan for raw/partial archive fragments and external relationship hijacks.
        const std::string lower_blob = to_lower_copy(std::string(reinterpret_cast<const char *>(raw_bytes), size));
        if (lower_blob.find("word/vbaproject.bin") != std::string::npos ||
            lower_blob.find("vbadata.xml") != std::string::npos)
        {
            out_finding = "Embedded malicious VBA macro binary container identified";
            return true;
        }
        if (lower_blob.find("oleobject") != std::string::npos)
        {
            out_finding = "External OLE active object link embedded";
            return true;
        }
        if (lower_blob.find("targetmode=\"external\"") != std::string::npos &&
            (lower_blob.find("mhtml:") != std::string::npos ||
             lower_blob.find("ms-msdt:") != std::string::npos ||
             lower_blob.find("http://") != std::string::npos))
        {
            out_finding = "Remote external OOXML relationship target detected (potential template injection)";
            return true;
        }

        return false;
    }

    bool DOCXSanitizer::detect_dde_exploit(const std::string &xml_content, std::string &out_finding)
    {
        if (xml_content.empty())
            return false;

        const std::string norm = decode_xml_entities_and_normalize(xml_content);

        const char *const signatures[] = {
            "ddeauto",
            "dde (\"",
            "dde(\"",
            "cmd.exe",
            "powershell",
            "mshta",
            "rundll32",
            "certutil",
            "bitsadmin",
            "wscript",
            "cscript",
            "regsvr32",
            "ms-msdt:",
        };

        for (const char *sig : signatures)
        {
            if (norm.find(sig) != std::string::npos)
            {
                out_finding = std::string("Weaponized DDE/command-execution pattern detected: ") + sig;
                return true;
            }
        }

        return false;
    }

} // namespace sentinel::modules::cdr