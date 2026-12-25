#include "api_logic_inspector.hpp"

#include <cctype>
#include <filesystem>
#include <string>

namespace sentinel::modules::waf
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

        bool decode_2_passes_lower(const std::string &in, std::string &out, bool &saw_bad_encoding_or_null)
        {
            saw_bad_encoding_or_null = false;
            if (in.find('\0') != std::string::npos)
            {
                saw_bad_encoding_or_null = true;
                return false;
            }
            std::string cur = in;
            for (int pass = 0; pass < 2; ++pass)
            {
                std::string next;
                next.reserve(cur.size());
                bool changed = false;
                for (size_t i = 0; i < cur.size(); ++i)
                {
                    if (cur[i] == '%')
                    {
                        if (i + 2 >= cur.size())
                        {
                            saw_bad_encoding_or_null = true;
                            return false;
                        }
                        const int hi = hex_nibble(cur[i + 1]);
                        const int lo = hex_nibble(cur[i + 2]);
                        if (hi < 0 || lo < 0)
                        {
                            saw_bad_encoding_or_null = true;
                            return false;
                        }
                        const char ch = static_cast<char>((hi << 4) | lo);
                        if (ch == '\0')
                        {
                            saw_bad_encoding_or_null = true;
                            return false;
                        }
                        next.push_back(ch);
                        i += 2;
                        changed = true;
                    }
                    else
                    {
                        next.push_back(cur[i]);
                    }
                }
                cur.swap(next);
                if (!changed) break;
            }

            out.reserve(cur.size());
            for (unsigned char c : cur)
            {
                out.push_back(static_cast<char>(std::tolower(c)));
            }
            return true;
        }
    } // namespace

    bool APILogicInspector::detect_path_traversal(const std::string &path)
    {
        std::string decoded_lower;
        bool bad_enc = false;
        if (!decode_2_passes_lower(path, decoded_lower, bad_enc))
        {
            return true;
        }

        if (decoded_lower.find('\\') != std::string::npos ||
            decoded_lower.find("..;") != std::string::npos ||
            decoded_lower.rfind("//", 0) == 0)
        {
            return true;
        }

        for (const auto &part : std::filesystem::path(decoded_lower))
        {
            if (part == "..")
            {
                return true;
            }
        }
        return false;
    }

    bool APILogicInspector::detect_bola_idor(const std::string &path, const std::string &auth_token)
    {
        if (detect_path_traversal(path))
            return true;

        std::string lower_path;
        lower_path.reserve(path.size());
        for (unsigned char c : path)
        {
            lower_path.push_back(static_cast<char>(std::tolower(c)));
        }

        const bool sensitive_route =
            lower_path.find("/api/v1/users/") != std::string::npos ||
            lower_path.find("/api/v1/accounts/") != std::string::npos ||
            lower_path.find("/api/v1/tenants/") != std::string::npos ||
            lower_path.find("/api/v1/orders/") != std::string::npos ||
            lower_path.find("/api/v1/admin/") != std::string::npos;

        if (!sensitive_route)
            return false;

        std::string lower_tok;
        lower_tok.reserve(auth_token.size());
        for (unsigned char c : auth_token)
        {
            lower_tok.push_back(static_cast<char>(std::tolower(c)));
        }

        if (lower_tok.empty() ||
            lower_tok == "bearer" ||
            lower_tok == "bearer " ||
            lower_tok == "bearer null" ||
            lower_tok == "bearer undefined" ||
            lower_tok.size() < 12)
        {
            return true;
        }

        // Flag unsigned JWT ("alg":"none" -> base64url eyJhbGciOiJub25l).
        if (auth_token.find("eyJhbGciOiJub25l") != std::string::npos)
        {
            return true;
        }

        return false;
    }

} // namespace sentinel::modules::waf