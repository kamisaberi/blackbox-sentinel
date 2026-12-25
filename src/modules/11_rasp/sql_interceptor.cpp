#include "sql_interceptor.hpp"

#include <cctype>
#include <string>

namespace sentinel::modules::rasp
{
    namespace
    {
        struct NormalizedSql
        {
            std::string code_lower; // Comments stripped, literals masked, whitespace collapsed.
            std::string full_lower; // Lowercased with single spaces (for tautology checks).
            bool has_mysql_cond_comment{false};
            bool has_line_comment{false};
            bool unclosed_quote{false};
        };

        NormalizedSql normalize_sql(const std::string &raw)
        {
            NormalizedSql out;
            out.code_lower.reserve(raw.size());
            out.full_lower.reserve(raw.size());

            bool in_sq = false;
            bool prev_ws_code = false;
            bool prev_ws_full = false;

            for (size_t i = 0; i < raw.size(); ++i)
            {
                const char c = raw[i];

                // Track single-quoted literals (handling SQL escaped '' quotes).
                if (c == '\'')
                {
                    out.full_lower.push_back(c);
                    prev_ws_full = false;
                    if (in_sq && i + 1 < raw.size() && raw[i + 1] == '\'')
                    {
                        out.full_lower.push_back('\'');
                        ++i;
                        continue;
                    }
                    in_sq = !in_sq;
                    if (!prev_ws_code)
                    {
                        out.code_lower.push_back(' ');
                        prev_ws_code = true;
                    }
                    continue;
                }

                if (!in_sq && c == '/' && i + 1 < raw.size() && raw[i + 1] == '*')
                {
                    if (i + 2 < raw.size() && raw[i + 2] == '!')
                    {
                        out.has_mysql_cond_comment = true;
                    }
                    const size_t close = raw.find("*/", i + 2);
                    if (close == std::string::npos)
                    {
                        break;
                    }
                    i = close + 1;
                    if (!prev_ws_code)
                    {
                        out.code_lower.push_back(' ');
                        prev_ws_code = true;
                    }
                    if (!prev_ws_full)
                    {
                        out.full_lower.push_back(' ');
                        prev_ws_full = true;
                    }
                    continue;
                }

                if (!in_sq && c == '-' && i + 1 < raw.size() && raw[i + 1] == '-')
                {
                    out.has_line_comment = true;
                    const size_t nl = raw.find('\n', i + 2);
                    if (nl == std::string::npos)
                        break;
                    i = nl;
                    continue;
                }

                const unsigned char uc = static_cast<unsigned char>(c);
                const bool is_ws = (std::isspace(uc) != 0);
                const char lc = is_ws ? ' ' : static_cast<char>(std::tolower(uc));

                if (is_ws)
                {
                    if (!prev_ws_full) { out.full_lower.push_back(' '); prev_ws_full = true; }
                }
                else
                {
                    out.full_lower.push_back(lc);
                    prev_ws_full = false;
                }

                if (!in_sq)
                {
                    if (is_ws)
                    {
                        if (!prev_ws_code) { out.code_lower.push_back(' '); prev_ws_code = true; }
                    }
                    else
                    {
                        out.code_lower.push_back(lc);
                        prev_ws_code = false;
                    }
                }
            }

            out.unclosed_quote = in_sq;
            return out;
        }

        bool has_placeholder(const std::string &sql)
        {
            return sql.find('?') != std::string::npos ||
                   sql.find("$1") != std::string::npos ||
                   sql.find(":id") != std::string::npos;
        }
    } // namespace

    bool SQLInterceptor::is_query_parameterized(const std::string &raw_sql, std::string &out_violation)
    {
        if (raw_sql.empty())
            return true;

        const NormalizedSql norm = normalize_sql(raw_sql);
        const std::string &code = norm.code_lower;
        const std::string &full = norm.full_lower;

        if (norm.unclosed_quote)
        {
            out_violation = "Malformed SQL string literal balance detected (possible quote-break injection)";
            return false;
        }
        if (norm.has_mysql_cond_comment)
        {
            out_violation = "Conditional SQL comment obfuscation (/*! ... */) detected";
            return false;
        }

        // Stacked destructive queries.
        const char *const stacked_ops[] = {
            "; drop ", "; delete ", "; truncate ", "; alter ", "; shutdown ", "; grant ", "; update ", "; insert "};
        for (const char *op : stacked_ops)
        {
            if (code.find(op) != std::string::npos)
            {
                out_violation = std::string("Stacked SQL statement injection detected: ") + op;
                return false;
            }
        }

        // UNION-based exfiltration.
        if (code.find("union select") != std::string::npos ||
            code.find("union all select") != std::string::npos)
        {
            out_violation = "UNION-based SQL injection pattern detected";
            return false;
        }

        // Dynamic execution & OS/file primitives.
        const char *const dangerous_funcs[] = {
            "exec(", "execute(", "sp_executesql", "xp_cmdshell",
            "into outfile", "into dumpfile", "load_file(",
            "sleep(", "pg_sleep(", "benchmark(", "waitfor delay"};
        for (const char *fn : dangerous_funcs)
        {
            if (code.find(fn) != std::string::npos)
            {
                out_violation = std::string("High-risk dynamic/blind SQL primitive detected: ") + fn;
                return false;
            }
        }

        // Tautology bypasses (e.g., OR 1=1, OR 'a'='a', AND 1=1).
        if (full.find(" or 1=1") != std::string::npos ||
            full.find(" or 1 = 1") != std::string::npos ||
            full.find(" or '1'='1'") != std::string::npos ||
            full.find(" or 'a'='a'") != std::string::npos ||
            full.find(" or true") != std::string::npos ||
            full.find(" and 1=1") != std::string::npos)
        {
            out_violation = "SQL boolean tautology injection detected";
            return false;
        }

        // Unparameterized WHERE clause with raw literal concatenation or trailing comment truncation.
        if (code.find("where ") != std::string::npos && !has_placeholder(raw_sql))
        {
            if (norm.has_line_comment ||
                (raw_sql.find('\'') != std::string::npos && code.find(" or ") != std::string::npos))
            {
                out_violation = "Non-parameterized query execution with raw concatenation detected";
                return false;
            }
        }

        return true;
    }

} // namespace sentinel::modules::rasp