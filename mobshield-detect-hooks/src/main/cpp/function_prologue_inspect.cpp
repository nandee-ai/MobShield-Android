/*
 * Copyright 2025 MobShield Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "hooks_checks.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>

namespace {

constexpr int k_prologue_bytes = 16;

#if defined(__aarch64__)
uint32_t instruction_at(const unsigned char* bytes, int index) {
    const unsigned char* p = bytes + index * 4;
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
#endif

bool is_arm64_hook_trampoline(const unsigned char* bytes, int len) {
#if defined(__aarch64__)
    if (len < 8) {
        return false;
    }
    const uint32_t first = instruction_at(bytes, 0);
    const uint32_t second = instruction_at(bytes, 1);
    // B immediate at the entry.
    if ((first & 0xFC000000u) == 0x14000000u) {
        return true;
    }
    // BR / BLR register branch at the entry.
    if ((first & 0xFFFFFC1Fu) == 0xD61F0000u) {
        return true;
    }
    // LDR x16|x17, #8 or ADRP x16|x17, followed by BR through the same register.
    const uint32_t reg = first & 0x1Fu;
    const bool loads_scratch = (first & 0xFFFFFFE0u) == 0x58000040u || (first & 0x9F000000u) == 0x90000000u;
    if (loads_scratch && (reg == 16u || reg == 17u) && second == (0xD61F0000u | (reg << 5))) {
        return true;
    }
#endif
    (void)bytes;
    (void)len;
    return false;
}

// True when [address, address + length) lies inside one readable mapping.
bool is_readable_range(uintptr_t address, size_t length) {
    FILE* file = std::fopen("/proc/self/maps", "r");
    if (file == nullptr) {
        return false;
    }
    bool readable = false;
    bool at_line_start = true;
    char line[512];
    while (std::fgets(line, sizeof(line), file) != nullptr) {
        const bool is_line_start = at_line_start;
        at_line_start = std::strchr(line, '\n') != nullptr;
        if (!is_line_start) {
            continue;
        }
        unsigned long long start = 0;
        unsigned long long end = 0;
        char perms[5] = {0};
        if (std::sscanf(line, "%llx-%llx %4s", &start, &end, perms) != 3) {
            continue;
        }
        if (address >= start && address + length <= end) {
            readable = perms[0] == 'r';
            break;
        }
    }
    std::fclose(file);
    return readable;
}

enum class EntryState { kClean, kTrampoline, kUnreadable };

EntryState inspect_entry(void* symbol, char* evidence, int evidence_len, const char* fn_name) {
    if (symbol == nullptr || !is_readable_range(reinterpret_cast<uintptr_t>(symbol), k_prologue_bytes)) {
        return EntryState::kUnreadable;
    }
    unsigned char live[k_prologue_bytes];
    std::memcpy(live, symbol, k_prologue_bytes);

    if (is_arm64_hook_trampoline(live, k_prologue_bytes)) {
        if (evidence != nullptr && evidence_len > 0) {
            snprintf(evidence, static_cast<size_t>(evidence_len), "trampoline:%s", fn_name);
        }
        return EntryState::kTrampoline;
    }
    return EntryState::kClean;
}

}  // namespace

int mobshield_function_prologue_inspect(char* evidence, int evidence_len) {
    void* libc = dlopen("libc.so", RTLD_NOW | RTLD_NOLOAD);
    if (libc == nullptr) {
        libc = dlopen("libc.so", RTLD_NOW);
    }
    if (libc == nullptr) {
        return MOBSHIELD_HOOKS_UNAVAILABLE;
    }

    const char* const targets[] = {"open", "read", "syscall", "android_dlopen_ext"};

    int inspected = 0;
    for (const char* name : targets) {
        void* symbol = dlsym(libc, name);
        if (symbol == nullptr && std::strcmp(name, "android_dlopen_ext") == 0) {
            symbol = dlsym(libc, "dlopen");
        }
        const EntryState state = inspect_entry(symbol, evidence, evidence_len, name);
        if (state == EntryState::kTrampoline) {
            dlclose(libc);
            return MOBSHIELD_HOOKS_DETECTED;
        }
        if (state == EntryState::kClean) {
            ++inspected;
        }
    }

    dlclose(libc);
    if (inspected == 0) {
        return MOBSHIELD_HOOKS_UNAVAILABLE;
    }
    return MOBSHIELD_HOOKS_OK;
}
