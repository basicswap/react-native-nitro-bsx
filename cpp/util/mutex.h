/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <chrono>
#include <cstdint>
#include <mutex>
#include <thread>
#include <version>

#if defined(__clang__)
#define THREAD_ANNOTATION_ATTRIBUTE__(x) __attribute__((x))
#else
#define THREAD_ANNOTATION_ATTRIBUTE__(x) // No-op for other compilers
#endif

#define GUARDED_BY(x) THREAD_ANNOTATION_ATTRIBUTE__(guarded_by(x))
#define REQUIRES(...) THREAD_ANNOTATION_ATTRIBUTE__(requires_capability(__VA_ARGS__))
#define LOCKS_EXCLUDED(...) THREAD_ANNOTATION_ATTRIBUTE__(locks_excluded(__VA_ARGS__))
#define CAPABILITY(x) THREAD_ANNOTATION_ATTRIBUTE__(capability(x))
#define SCOPED_CAPABILITY THREAD_ANNOTATION_ATTRIBUTE__(scoped_lockable)
#define ACQUIRE(...) THREAD_ANNOTATION_ATTRIBUTE__(acquire_capability(__VA_ARGS__))
#define RELEASE(...) THREAD_ANNOTATION_ATTRIBUTE__(release_capability(__VA_ARGS__))
#define TRY_ACQUIRE(...) THREAD_ANNOTATION_ATTRIBUTE__(try_acquire_capability(__VA_ARGS__))
#define NO_THREAD_SAFETY_ANALYSIS THREAD_ANNOTATION_ATTRIBUTE__(no_thread_safety_analysis)
#define ASSERT_CAPABILITY(x) THREAD_ANNOTATION_ATTRIBUTE__(assert_capability(x))

#if defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)
// The one-thread browser build (support/coop.h).  Its std::mutex is
// emscripten's stub: lock, unlock and try_lock do nothing and try_lock always
// succeeds.  A BSX_MUTEX there is a fiber mutex instead: lock pauses the
// fiber until the holder unlocks, which is what the threaded code was
// written against.  A TLS read, for one, yields inside the lock that guards
// its mbedtls context, and the lock is what keeps a send out meanwhile.
#define BSX_COOP_LOCKS 1
namespace bsx {
void coopLock(uint64_t &owner);
bool coopTryLock(uint64_t &owner);
void coopUnlock(uint64_t &owner);
} // namespace bsx
#endif

#if defined(HAVE_CAPABILITY_ATTR) && !defined(BSX_COOP_LOCKS)
#define BSX_MUTEX std::mutex
#define BSX_SCOPED_LOCK std::scoped_lock
#else
class CAPABILITY("mutex") CapableMutex {
  public:
    CapableMutex() = default;
    CapableMutex(const CapableMutex &) = delete;
    CapableMutex &operator=(const CapableMutex &) = delete;
#if defined(BSX_COOP_LOCKS)
    void lock() ACQUIRE() { bsx::coopLock(m_owner); }
    void unlock() RELEASE() { bsx::coopUnlock(m_owner); }
    bool try_lock() TRY_ACQUIRE(true) { return bsx::coopTryLock(m_owner); }

  private:
    // The fiber holding it (CoopThread::id), 0 when free.
    uint64_t m_owner{0};
#else
    void lock() ACQUIRE() { mtx.lock(); }
    void unlock() RELEASE() { mtx.unlock(); }
    bool try_lock() TRY_ACQUIRE(true) { return mtx.try_lock(); }

  private:
    std::mutex mtx;
#endif
};

class SCOPED_CAPABILITY CapableScopedLock {
  public:
    CapableScopedLock(CapableMutex &mutex) ACQUIRE(mutex) : lock(mutex) {}

    ~CapableScopedLock() RELEASE() {}

  private:
    std::scoped_lock<CapableMutex> lock;
};

#define BSX_MUTEX CapableMutex
#define BSX_SCOPED_LOCK CapableScopedLock
#endif

// Clang can't track multiple mutexes in one scoped_lock: std::scoped_lock l(m1, m2)
#define BSX_SCOPED_LOCK2(m1, m2)                                                                   \
    BSX_SCOPED_LOCK l1(m1);                                                                        \
    BSX_SCOPED_LOCK l2(m2);
