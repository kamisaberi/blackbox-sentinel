#include "pdf_sanitizer.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

namespace sentinel::modules::cdr
{
    namespace
    {
        int hex_nibble(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
            if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
            return -1;
        }

        bool is_pdf_delimiter_or_ws(char c)
        {
            switch (c)
            {
                case ' ': case '\t': case '\r': case '\n': case '\f': case '\0':
                case '(': case ')':  case '<':  case '>':  case '[':  case ']':
                case '{': case '}':  case '/':  case '%':
                    return true;
                default:
                    return false;
            }
        }

        struct DecodedView
        {
            std::string lower;
            std::vector<size_t> orig_start;
            std::vector<size_t> orig_end;
        };

        // Decodes PDF #XX name hex-escapes while preserving exact raw byte spans.
        DecodedView decode_pdf_hex_names(const uint8_t *raw, size_t size)
        {
            DecodedView v;
            v.lower.reserve(size);
            v.orig_start.reserve(size);
            v.orig_end.reserve(size);

            for (size_t i = 0; i < size; ++i)
            {
                if (raw[i] == '#' && i + 2 < size)
                {
                    const int hi = hex_nibble(static_cast<char>(raw[i + 1]));
                    const int lo = hex_nibble(static_cast<char>(raw[i + 2]));
                    if (hi >= 0 && lo >= 0)
                    {
                        const unsigned char ch = static_cast<unsigned char>((hi << 4) | lo);
                        v.lower.push_back(static_cast<char>(std::tolower(ch)));
                        v.orig_start.push_back(i);
                        v.orig_end.push_back(i + 3);
                        i += 2;
                        continue;
                    }
                }
                const unsigned char ch = raw[i];
                v.lower.push_back(static_cast<char>(std::tolower(ch)));
                v.orig_start.push_back(i);
                v.orig_end.push_back(i + 1);
            }
            return v;
        }
    } // namespace

    SanitizationResult PDFSanitizer::sanitize_pdf_stream(const uint8_t *raw_bytes, size_t size)
    {
        SanitizationResult result;
        if (!raw_bytes || size < 8)
            return result;

        result.clean_buffer.assign(raw_bytes, raw_bytes + size);

        // Flag missing PDF header magic (polyglot/spoofed stream).
        if (std::memcmp(raw_bytes, "%PDF-", 5) != 0)
        {
            result.malicious_elements_found = true;
            result.threat_details.push_back("Missing %PDF- header magic (polyglot or malformed stream)");
        }

        const DecodedView view = decode_pdf_hex_names(raw_bytes, size);

        struct TagRule
        {
            const char *lower_tag;
            const char *description;
            bool require_delim;
        };

        const std::vector<TagRule> rules = {
            {"/javascript", "Embedded JavaScript Engine Execution", true},
            {"/js", "Raw JS Script Object", true},
            {"/launch", "External System Command Launch Directive", true},
            {"/embeddedfiles", "Hidden Embedded File Collection", true},
            {"/embeddedfile", "Hidden Embedded File Stream", true},
            {"/openaction", "Auto-Execution Action on Document Open", true},
            {"/aa", "Additional-Actions Trigger Dictionary", true},
            {"/acroform", "Dynamic Form Action Execution", true},
            {"/xfa", "XFA Dynamic XML Form Payload", true},
            {"/richmedia", "Embedded RichMedia Active Content", true},
            {"/submitform", "External Form Data Exfiltration Action", true},
            {"/importdata", "External Form Data Import Action", true},
            {"/gotor", "Cross-Document Remote Launch Action", true},
            {"/gotoe", "Embedded-Document Execution Action", true},
            {"app.launchurl", "PDF JavaScript LaunchURL Directive", false},
        };

        for (const auto &rule : rules)
        {
            const std::string tag(rule.lower_tag);
            size_t pos = 0;
            while ((pos = view.lower.find(tag, pos)) != std::string::npos)
            {
                const size_t after = pos + tag.size();
                if (rule.require_delim && after < view.lower.size() &&
                    !is_pdf_delimiter_or_ws(view.lower[after]))
                {
                    pos = after;
                    continue;
                }

                const size_t raw_begin = view.orig_start[pos];
                const size_t raw_end = view.orig_end[after - 1];

                result.malicious_elements_found = true;
                result.stripped_objects_count++;
                result.threat_details.push_back(
                    std::string(rule.description) + " at offset " + std::to_string(raw_begin));

                // Overwrite exact raw span (including #XX obfuscated bytes) with PDF comment '%'.
                for (size_t k = raw_begin; k < raw_end && k < result.clean_buffer.size(); ++k)
                {
                    result.clean_buffer[k] = '%';
                }
                pos = after;
            }
        }

        return result;
    }

} // namespace sentinel::modules::cdr