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

#include "debug_checks.h"

int mobshield_ptrace_self(char* evidence, int evidence_len) {
    // Not evaluated in-process. Tracer state is reported by the TracerPid check.
    (void)evidence;
    (void)evidence_len;
    return MOBSHIELD_DEBUG_UNAVAILABLE;
}
