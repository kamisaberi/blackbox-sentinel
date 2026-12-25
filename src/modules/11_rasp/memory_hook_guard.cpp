#include "memory_hook_guard.hpp"

namespace sentinel::modules::rasp
{

    bool MemoryHookGuard::detect_function_hook(const void *function_ptr, size_t check_len)
    {
        if (!function_ptr || check_len == 0)
            return false;

        const auto *bytes = static_cast<const uint8_t *>(function_ptr);

        // Bounds-safe INT3 (0xCC) breakpoint trap scan across the prologue slice.
        for (size_t i = 0; i < check_len; ++i)
        {
            if (bytes[i] == 0xCC)
                return true;
        }

        // Skip Intel CET ENDBR64 (F3 0F 1E FA) so post-ENDBR64 hooks are still caught.
        size_t off = 0;
        if (check_len >= 5 &&
            bytes[0] == 0xF3 && bytes[1] == 0x0F && bytes[2] == 0x1E && bytes[3] == 0xFA)
        {
            off = 4;
        }

        const size_t rem = check_len - off;
        const uint8_t *p = bytes + off;
        if (rem == 0) return false;

        // 0xE9: relative 32-bit JMP; 0xEB: short relative JMP.
        if (p[0] == 0xE9 || (rem >= 2 && p[0] == 0xEB))
        {
            return true;
        }

        // 0xFF 0x25: indirect RIP-relative 64-bit JMP (bounds-checked rem >= 2).
        if (rem >= 2 && p[0] == 0xFF && p[1] == 0x25)
        {
            return true;
        }

        // 0x68 <imm32> 0xC3: PUSH + RET detour.
        if (rem >= 6 && p[0] == 0x68 && p[5] == 0xC3)
        {
            return true;
        }

        // 0x48 0xB8 <imm64> 0xFF 0xE0: MOV RAX, imm64; JMP RAX trampoline.
        if (rem >= 12 && p[0] == 0x48 && p[1] == 0xB8 && p[10] == 0xFF && p[11] == 0xE0)
        {
            return true;
        }

        return false;
    }

} // namespace sentinel::modules::rasp