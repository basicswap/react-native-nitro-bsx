/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "log.h"
#include "mutex.h"
#include "str.h"
#include <atomic>
#include <cstdarg>
#include <ctime>

namespace bsx {

static std::atomic<int> g_log_level{LOG_DEBUG};
static std::atomic<bool> g_log_utc{false};
static BSX_MUTEX g_log_mutex;
static FILE *g_log_stream GUARDED_BY(g_log_mutex) = stdout;
static bool g_log_owned GUARDED_BY(g_log_mutex) = false;
static std::string g_log_path GUARDED_BY(g_log_mutex);
static int64_t g_log_bytes GUARDED_BY(g_log_mutex) = 0;
static int64_t g_log_max_bytes GUARDED_BY(g_log_mutex) = 0;
static int g_log_max_files GUARDED_BY(g_log_mutex) = 1;

void SetLogLevel(int log_level) { g_log_level = log_level; }

void SetLogUtcTimes(bool utc) { g_log_utc = utc; }

static void closeOwnedStream() REQUIRES(g_log_mutex)
{
    if (g_log_owned) {
        fclose(g_log_stream);
        g_log_owned = false;
    }
}

void SetLogStream(FILE *stream)
{
    BSX_SCOPED_LOCK lock(g_log_mutex);
    closeOwnedStream();
    g_log_stream = stream;
}

int SetLogFile(const std::string &path, int64_t max_bytes, int max_files)
{
    FILE *stream = fopen(path.c_str(), "a");
    if (!stream) {
        return 1;
    }
    fseek(stream, 0, SEEK_END);
    const long size = ftell(stream);

    BSX_SCOPED_LOCK lock(g_log_mutex);
    closeOwnedStream();
    g_log_stream = stream;
    g_log_owned = true;
    g_log_path = path;
    g_log_bytes = size < 0 ? INT64_MAX : size;
    g_log_max_bytes = max_bytes;
    g_log_max_files = max_files < 1 ? 1 : max_files;
    return 0;
}

static void writeLine(int log_level, const char *message) REQUIRES(g_log_mutex)
{
    const time_t now = time(NULL);
    const std::string at = g_log_utc ? unix_to_iso(now) + "Z" : std::to_string((long long)now);
    const int written = fprintf(g_log_stream,
                                log_level == LOG_DEBUG     ? "%s - Debug: %s\n"
                                : log_level == LOG_INFO    ? "%s - Info: %s\n"
                                : log_level == LOG_WARNING ? "%s - Warning: %s\n"
                                : log_level == LOG_ERROR   ? "%s - Error: %s\n"
                                                           : "%s - Unknown: %s\n",
                                at.c_str(), message);
    fflush(g_log_stream);
    if (written > 0) {
        g_log_bytes += written;
    }
}

static std::string rotatedPath(const std::string &path, int index)
{
    const size_t slash = path.find_last_of("/\\");
    size_t dot = path.rfind('.');
    if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) {
        dot = path.size();
    }
    char suffix[8];
    snprintf(suffix, sizeof(suffix), "_%02d", index);
    return path.substr(0, dot) + suffix + path.substr(dot);
}

static void rotateLogFile() REQUIRES(g_log_mutex)
{
    fclose(g_log_stream);
    g_log_owned = false;
    if (g_log_max_files == 1) {
        remove(g_log_path.c_str());
    } else {
        remove(rotatedPath(g_log_path, g_log_max_files - 1).c_str());
        for (int i = g_log_max_files - 2; i > 0; i--) {
            rename(rotatedPath(g_log_path, i).c_str(), rotatedPath(g_log_path, i + 1).c_str());
        }
        rename(g_log_path.c_str(), rotatedPath(g_log_path, 1).c_str());
    }

    FILE *stream = fopen(g_log_path.c_str(), "a");
    if (!stream) {
        g_log_stream = stdout;
        writeLine(LOG_ERROR, ("Could not reopen the log file " + g_log_path).c_str());
        return;
    }
    g_log_stream = stream;
    g_log_owned = true;
    g_log_bytes = 0;
    writeLine(LOG_INFO, "Log file rotated.");
}

void Log(int log_level, const char *text, ...)
{
    if (log_level < g_log_level) {
        return;
    }

    va_list arglist;
    char message[1024];

    va_start(arglist, text);
    size_t would_write = vsnprintf(message, sizeof(message), text, arglist);
    va_end(arglist);

    if (would_write > sizeof(message)) {
        for (size_t i = 2; i < 5; i++) {
            message[sizeof(message) - i] = '.';
        }
    }

    BSX_SCOPED_LOCK lock(g_log_mutex);
    writeLine(log_level, message);
    if (g_log_owned && g_log_max_bytes > 0 && g_log_bytes > g_log_max_bytes) {
        rotateLogFile();
    }
}
} // namespace bsx
