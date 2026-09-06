/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

// One thread of control for the browser build that has no SharedArrayBuffer
// (a Firefox extension page).  The core's loops, which are threads
// everywhere else, are fibers: each keeps its own stack, and a pause returns
// to the scheduler so the page's event loop and the other fibers can run.
// With pthreads, or off the browser, CoopThread is std::thread.
//
// emscripten's std::mutex is a stub whose lock and unlock do nothing, so a
// BSX_MUTEX (util/mutex.h) is a fiber mutex here: lock pauses until the
// holder unlocks, try_lock fails while another fiber holds it, and locking
// a mutex the fiber already holds, a deadlock in every build, aborts with
// a message.  A fiber may pause while holding one, as a thread may block;
// the fibers waiting for it wait, as threads would.  coopWait takes a plain
// std::mutex and releases it before pausing, as a condition variable does.

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <thread>
#include <utility>

namespace bsx {

#if defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)

constexpr bool kCoop = true;

void coopPause(int millis);
void coopRun(std::function<void()> root);
void coopRequestStop();
// BSX_MUTEX in this build (util/mutex.h): owner is the holder's id, 0 when free.
void coopLock(uint64_t &owner);
bool coopTryLock(uint64_t &owner);
void coopUnlock(uint64_t &owner);

class CoopThread {
  public:
    class id {
      public:
        id() = default;
        explicit id(uint64_t v) : m_v(v) {}
        uint64_t value() const { return m_v; }
        bool operator==(id o) const { return m_v == o.m_v; }
        bool operator!=(id o) const { return m_v != o.m_v; }

      private:
        uint64_t m_v{0};
    };

    CoopThread() noexcept = default;
    CoopThread(CoopThread &&o) noexcept;
    CoopThread &operator=(CoopThread &&o) noexcept;
    ~CoopThread();
    CoopThread(const CoopThread &) = delete;
    CoopThread &operator=(const CoopThread &) = delete;

    // Not a forwarding constructor for CoopThread itself, or the move
    // constructor would be hidden.
    template <class F, class... Args,
              typename std::enable_if<
                  !std::is_same<typename std::decay<F>::type, CoopThread>::value, int>::type = 0>
    explicit CoopThread(F &&f, Args &&...args)
    {
        start(std::bind(std::forward<F>(f), std::forward<Args>(args)...));
    }

    bool joinable() const noexcept;
    void join();
    id get_id() const noexcept;
    static id this_id();

  private:
    struct State;
    void start(std::function<void()> fn);
    static void entry(void *p);
    static bool pumpOne();
    static void pumpUntilIdle();
    static bool anyActive();
    static void drainJs();
    std::shared_ptr<State> m_state;

    friend void coopPause(int millis);
    friend void coopRun(std::function<void()> root);
};

#else

constexpr bool kCoop = false;

using CoopThread = std::thread;

inline void coopPause(int millis)
{
    std::this_thread::sleep_for(std::chrono::milliseconds(millis));
}
inline void coopRequestStop() {}

#endif

// pred runs with the lock held.  millis < 0 waits without a deadline, 0 does
// not wait.  The lock is released while this pauses.
template <class Pred>
bool coopWait(std::unique_lock<std::mutex> &lock, std::condition_variable &cv, int millis,
              Pred pred)
{
    if constexpr (kCoop) {
        (void)cv;
        const auto start = std::chrono::steady_clock::now();
        for (;;) {
            if (pred()) {
                return true;
            }
            if (millis == 0) {
                return false;
            }
            if (millis > 0) {
                const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now() - start)
                                         .count();
                if (elapsed >= millis) {
                    return false;
                }
            }
            lock.unlock();
            int slice = 50;
            if (millis > 0) {
                const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now() - start)
                                         .count();
                const int left = millis - (int)elapsed;
                if (left < slice) {
                    slice = left;
                }
                if (slice < 1) {
                    slice = 1;
                }
            }
            coopPause(slice);
            lock.lock();
        }
    } else {
        if (millis < 0) {
            cv.wait(lock, pred);
            return true;
        }
        return cv.wait_for(lock, std::chrono::milliseconds(millis), pred);
    }
}

} // namespace bsx
