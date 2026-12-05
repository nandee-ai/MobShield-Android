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

bool is_arm64_hook_trampoline(const unsigned char* bytes, int len) {
#if defined(__aarch64__)
    if (len < 4) {
        return false;
    }
    const uint32_t insn = static_cast<uint32_t>(bytes[0]) | (static_cast<uint32_t>(bytes[1]) << 8) |
                          (static_cast<uint32_t>(bytes[2]) << 16) |
                          (static_cast<uint32_t>(bytes[3]) << 24);
    // B / BL immediate branch often used by inline hooks
    if ((insn & 0xFC000000u) == 0x14000000u) {
        return true;
    }
    // BR / BLR register branch
    if ((insn & 0xFFFFFC1Fu) == 0xD61F0000u) {
        return true;
    }
#endif
    (void)bytes;
    (void)len;
    return false;
}

bool has_entry_trampoline(void* symbol, char* evidence, int evidence_len, const char* fn_name) {
    if (symbol == nullptr) {
        return false;
    }
    unsigned char live[k_prologue_bytes];
    std::memcpy(live, symbol, k_prologue_bytes);

    if (is_arm64_hook_trampoline(live, k_prologue_bytes)) {
        if (evidence != nullptr && evidence_len > 0) {
            snprintf(evidence, static_cast<size_t>(evidence_len), "trampoline:%s", fn_name);
        }
        return true;
    }
    return false;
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

    for (const char* name : targets) {
        void* symbol = dlsym(libc, name);
        if (symbol == nullptr && std::strcmp(name, "android_dlopen_ext") == 0) {
            symbol = dlsym(libc, "dlopen");
        }
        if (has_entry_trampoline(symbol, evidence, evidence_len, name)) {
            dlclose(libc);
            return MOBSHIELD_HOOKS_DETECTED;
        }
    }

    dlclose(libc);
    return MOBSHIELD_HOOKS_OK;
}
