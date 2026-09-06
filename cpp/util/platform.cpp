/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "util/platform.h"

#include <mutex>

#ifdef _WIN32
#include "compat/sockets.h"

#include <mbedtls/threading.h>

#if defined(MBEDTLS_THREADING_ALT)
namespace {

static_assert(sizeof(mbedtls_platform_mutex_t) == sizeof(SRWLOCK), "srwlock shape");
static_assert(sizeof(mbedtls_platform_condition_variable_t) == sizeof(CONDITION_VARIABLE),
              "condition variable shape");

int mutex_init(mbedtls_platform_mutex_t *m)
{
    InitializeSRWLock(reinterpret_cast<PSRWLOCK>(m));
    return 0;
}

void mutex_destroy(mbedtls_platform_mutex_t *) {}

int mutex_lock(mbedtls_platform_mutex_t *m)
{
    AcquireSRWLockExclusive(reinterpret_cast<PSRWLOCK>(m));
    return 0;
}

int mutex_unlock(mbedtls_platform_mutex_t *m)
{
    ReleaseSRWLockExclusive(reinterpret_cast<PSRWLOCK>(m));
    return 0;
}

int cond_init(mbedtls_platform_condition_variable_t *c)
{
    InitializeConditionVariable(reinterpret_cast<PCONDITION_VARIABLE>(c));
    return 0;
}

void cond_destroy(mbedtls_platform_condition_variable_t *) {}

int cond_signal(mbedtls_platform_condition_variable_t *c)
{
    WakeConditionVariable(reinterpret_cast<PCONDITION_VARIABLE>(c));
    return 0;
}

int cond_broadcast(mbedtls_platform_condition_variable_t *c)
{
    WakeAllConditionVariable(reinterpret_cast<PCONDITION_VARIABLE>(c));
    return 0;
}

int cond_wait(mbedtls_platform_condition_variable_t *c, mbedtls_platform_mutex_t *m)
{
    return SleepConditionVariableSRW(reinterpret_cast<PCONDITION_VARIABLE>(c),
                                     reinterpret_cast<PSRWLOCK>(m), INFINITE, 0)
               ? 0
               : MBEDTLS_ERR_THREADING_USAGE_ERROR;
}

} // namespace
#endif
#endif

namespace bsx {

void platform_init()
{
    static std::once_flag once;
    std::call_once(once, [] {
#ifdef _WIN32
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
#if defined(MBEDTLS_THREADING_ALT)
        mbedtls_threading_set_alt(mutex_init, mutex_destroy, mutex_lock, mutex_unlock, cond_init,
                                  cond_destroy, cond_signal, cond_broadcast, cond_wait);
#endif
#endif
    });
}

} // namespace bsx
