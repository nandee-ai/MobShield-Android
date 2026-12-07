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

#ifndef MOBSHIELD_JNI_TEXT_H
#define MOBSHIELD_JNI_TEXT_H

#include <jni.h>

#include <cstddef>

// Evidence strings are built from file contents and names, which are arbitrary bytes. NewStringUTF
// expects Modified UTF-8, so anything outside printable ASCII is replaced first.
inline jstring mobshield_new_ascii_string(JNIEnv* env, const char* text) {
    char clean[512];
    size_t length = 0;
    if (text != nullptr) {
        for (; text[length] != '\0' && length < sizeof(clean) - 1; ++length) {
            const unsigned char ch = static_cast<unsigned char>(text[length]);
            clean[length] = (ch >= 0x20 && ch <= 0x7E) ? static_cast<char>(ch) : '?';
        }
    }
    clean[length] = '\0';
    return env->NewStringUTF(clean);
}

#endif  // MOBSHIELD_JNI_TEXT_H
