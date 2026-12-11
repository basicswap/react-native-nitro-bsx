#pragma once

#ifdef __ANDROID__
#include <android/log.h>
#ifndef LOG_TAG
#define LOG_TAG "NitroBSXModule"
#endif
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#else
#include <cstdint>
#include <cstdio>
#include <string>
namespace bsx {
typedef enum {
    LOG_DEBUG = 1,
    LOG_INFO,
    LOG_WARNING,
    LOG_ERROR,
} LogLevel;
// Checked like printf, so a mismatch is caught here rather than only by the
// android build, where the log macros are real printfs.
void Log(int log_level, const char *text, ...) __attribute__((format(printf, 2, 3)));
// Messages below this level are dropped. Defaults to LOG_DEBUG, i.e. print everything.
void SetLogLevel(int log_level);
// Closes a file SetLogFile opened.
void SetLogStream(FILE *stream);
// Appends to path; past max_bytes (0: never) it becomes <name>_01<ext> and so on, max_files in all.
int SetLogFile(const std::string &path, int64_t max_bytes, int max_files);
// Lines start with the UTC time, as 2026-12-11T07:27:43Z, instead of unix seconds.
void SetLogUtcTimes(bool utc);
} // namespace bsx
#define LOGD(...) bsx::Log(bsx::LOG_DEBUG, __VA_ARGS__)
#define LOGI(...) bsx::Log(bsx::LOG_INFO, __VA_ARGS__)
#define LOGE(...) bsx::Log(bsx::LOG_ERROR, __VA_ARGS__)
#define LOGW(...) bsx::Log(bsx::LOG_WARNING, __VA_ARGS__)
#endif
