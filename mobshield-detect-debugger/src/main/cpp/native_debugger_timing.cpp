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

#include <cstdint>
#include <cstdio>
#include <ctime>

namespace {

constexpr int k_runs = 3;
constexpr int64_t k_min_delta_ns = 5000000;

int64_t monotonic_ns() {
    timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

int64_t timed_loop_ns() {
    const int64_t start = monotonic_ns();
    volatile uint64_t accumulator = 0;
    for (uint64_t i = 0; i < 50000; ++i) {
        accumulator = accumulator + i * i;
    }
    return monotonic_ns() - start;
}

}  // namespace

int mobshield_debugger_timing_check(char* evidence, int evidence_len) {
    const int64_t baseline_start = monotonic_ns();
    const int64_t baseline_end = monotonic_ns();
    const int64_t baseline_delta = baseline_end - baseline_start;

    // The fastest of several runs, so one descheduled run does not count.
    int64_t loop_delta = timed_loop_ns();
    for (int run = 1; run < k_runs; ++run) {
        const int64_t delta = timed_loop_ns();
        if (delta < loop_delta) {
            loop_delta = delta;
        }
    }

    if (loop_delta > baseline_delta * 200 && loop_delta > k_min_delta_ns) {
        if (evidence != nullptr && evidence_len > 0) {
            snprintf(
                evidence,
                static_cast<size_t>(evidence_len),
                "delta_ns:%lld",
                static_cast<long long>(loop_delta));
        }
        return MOBSHIELD_DEBUG_DETECTED;
    }
    return MOBSHIELD_DEBUG_OK;
}
