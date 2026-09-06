/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <cstring>
#include <exception>
#include <sstream>
#include <stdexcept>

#include "util/log.h"

#define MONERO_LOG(log, x)                                                                         \
    do {                                                                                           \
        std::ostringstream monero_log_ss;                                                          \
        monero_log_ss << x;                                                                        \
        log("%s", monero_log_ss.str().c_str());                                                    \
    } while (0)

#define MERROR(x) MONERO_LOG(LOGE, x)
#define MWARNING(x) MONERO_LOG(LOGW, x)
#define MINFO(x) MONERO_LOG(LOGI, x)
#define MCERROR(cat, x) MERROR(x)
#define LOG_ERROR(x) MERROR(x)
#define LOG_PRINT_L1(x) MINFO(x)

#define ASSERT_MES_AND_THROW(message)                                                              \
    {                                                                                              \
        LOG_ERROR(message);                                                                        \
        std::stringstream ss;                                                                      \
        ss << message;                                                                             \
        throw std::runtime_error(ss.str());                                                        \
    }
#define CHECK_AND_ASSERT_THROW_MES(expr, message)                                                  \
    do {                                                                                           \
        if (!(expr))                                                                               \
            ASSERT_MES_AND_THROW(message);                                                         \
    } while (0)
#define CHECK_AND_ASSERT_MES(expr, fail_ret_val, message)                                          \
    do {                                                                                           \
        if (!(expr)) {                                                                             \
            LOG_ERROR(message);                                                                    \
            return fail_ret_val;                                                                   \
        };                                                                                         \
    } while (0)

#define TRY_ENTRY() try {
#define CATCH_ENTRY(location, return_val)                                                          \
    }                                                                                              \
    catch (const std::exception &ex)                                                               \
    {                                                                                              \
        MERROR("Exception at [" << location << "], what=" << ex.what());                           \
        return return_val;                                                                         \
    }                                                                                              \
    catch (...)                                                                                    \
    {                                                                                              \
        MERROR("Exception at [" << location << "], generic exception \"...\"");                    \
        return return_val;                                                                         \
    }
#define CATCH_ENTRY_L1(location, return_val) CATCH_ENTRY(location, return_val)
