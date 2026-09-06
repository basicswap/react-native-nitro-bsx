/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "support/coop.h"
#include "util/log.h"

#if defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)

#include <emscripten.h>
#include <emscripten/fiber.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <new>
#include <stdexcept>
#include <system_error>
#include <vector>

namespace bsx {

namespace {

struct Buf {
    void *p{nullptr};
    explicit Buf(size_t n) : p(std::aligned_alloc(16, n))
    {
        if (!p) {
            throw std::bad_alloc();
        }
    }
    ~Buf() { std::free(p); }
    Buf(const Buf &) = delete;
    Buf &operator=(const Buf &) = delete;
};

const size_t C_STACK = 1024 * 1024;
const size_t A_STACK = 16 * 1024;

emscripten_fiber_t g_main;
alignas(16) char g_main_asyncify[256 * 1024];
bool g_stop{false};

EM_JS(void, mbsx_js_set_coop, (int on), { Module['mbsxCoop'] = !!on; });

// The sockets and the page queue their events while this thread is yielded;
// both are applied here, back in normal execution.
extern "C" void mbsx_ws_drain();
extern "C" void mbsx_coop_drain_calls();

void drain()
{
    mbsx_ws_drain();
    // Page calls run here, on this stack. A fresh call from JavaScript would
    // be a second async operation and abort the module.
    mbsx_coop_drain_calls();
}

} // namespace

struct CoopThread::State {
    emscripten_fiber_t fiber{};
    Buf c_stack;
    Buf a_stack;
    std::function<void()> fn;
    uint64_t id{0};
    bool done{false};
    bool runnable{true};
    bool joined{false};
    std::chrono::steady_clock::time_point ready_at{};
    State *waiter{nullptr};

    State() : c_stack(C_STACK), a_stack(A_STACK) {}
    ~State() { live.erase(std::remove(live.begin(), live.end(), this), live.end()); }

    static State *current;
    static std::vector<State *> live;
    static uint64_t next_id;
};

CoopThread::State *CoopThread::State::current = nullptr;
std::vector<CoopThread::State *> CoopThread::State::live;
uint64_t CoopThread::State::next_id = 2;

void CoopThread::entry(void *p)
{
    auto *s = static_cast<State *>(p);
    State::current = s;
    try {
        s->fn();
    } catch (const std::exception &e) {
        LOGE("fiber %llu stopped: %s", (unsigned long long)s->id, e.what());
    } catch (...) {
        LOGE("fiber %llu stopped", (unsigned long long)s->id);
    }
    s->done = true;
    s->runnable = false;
    if (s->waiter) {
        s->waiter->runnable = true;
        s->waiter = nullptr;
    }
    State::current = nullptr;
    emscripten_fiber_swap(&s->fiber, &g_main);
}

bool CoopThread::pumpOne()
{
    const auto now = std::chrono::steady_clock::now();
    State *next = nullptr;
    for (auto *s : State::live) {
        if (!s->done && !s->runnable && s->ready_at <= now) {
            s->runnable = true;
        }
        if (!next && !s->done && s->runnable) {
            next = s;
        }
    }
    // The scan finishes before the swap.  The fiber may add or remove fibers,
    // and the next scan picks that up; this pointer is not walked afterwards.
    if (!next) {
        return false;
    }
    State::current = next;
    emscripten_fiber_swap(&g_main, &next->fiber);
    State::current = nullptr;
    return true;
}

void CoopThread::pumpUntilIdle()
{
    while (pumpOne()) {
    }
}

bool CoopThread::anyActive()
{
    for (auto *s : State::live) {
        if (!s->done) {
            return true;
        }
    }
    return false;
}

void CoopThread::drainJs() { drain(); }

// The scheduler's own stack has id 1, fibers 2 and up (this_id), so a holder
// is never 0.  Locking a mutex this fiber holds would wait on itself for
// ever, as the same thread does on a std::mutex; it is said and stopped
// instead.  Unlocking is by the holder: scoped locks see to that.
void coopLock(uint64_t &owner)
{
    const uint64_t me = CoopThread::this_id().value();
    if (owner == me) {
        // Not LOGE: it takes the log's mutex, which can be the one this check failed on
        std::fprintf(stderr, "coop: fiber %llu locked a mutex it already holds\n",
                     (unsigned long long)me);
        std::abort();
    }
    while (owner != 0) {
        coopPause(1);
    }
    // Fibers only switch at a pause, so this store is exclusive.
    owner = me;
}

bool coopTryLock(uint64_t &owner)
{
    if (owner != 0) {
        return false;
    }
    owner = CoopThread::this_id().value();
    return true;
}

void coopUnlock(uint64_t &owner)
{
    const uint64_t me = CoopThread::this_id().value();
    if (owner != me) {
        // Not LOGE: it takes the log's mutex, which can be the one this check failed on
        std::fprintf(stderr, "coop: fiber %llu unlocked a mutex it does not hold\n",
                     (unsigned long long)me);
        std::abort();
    }
    owner = 0;
}

void coopPause(int millis)
{
    if (millis < 1) {
        millis = 1;
    }
    auto *self = CoopThread::State::current;
    if (!self) {
        // A wait on the scheduler's own stack: the fibers have to keep
        // running or the thing being waited for never happens.
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(millis);
        for (;;) {
            CoopThread::pumpUntilIdle();
            const auto now = std::chrono::steady_clock::now();
            if (now >= until) {
                break;
            }
            auto left = std::chrono::duration_cast<std::chrono::milliseconds>(until - now).count();
            int slice = left > 10 ? 10 : (int)left;
            if (slice < 1) {
                slice = 1;
            }
            emscripten_sleep(slice);
            CoopThread::drainJs();
        }
        return;
    }
    self->ready_at = std::chrono::steady_clock::now() + std::chrono::milliseconds(millis);
    self->runnable = false;
    emscripten_fiber_swap(&self->fiber, &g_main);
    CoopThread::State::current = self;
}

void coopRun(std::function<void()> root)
{
    emscripten_fiber_init_from_current_context(&g_main, g_main_asyncify, sizeof(g_main_asyncify));
    g_stop = false;
    mbsx_js_set_coop(1);
    CoopThread rootThread(std::move(root));
    for (;;) {
        CoopThread::pumpUntilIdle();
        if (g_stop && !CoopThread::anyActive()) {
            break;
        }
        emscripten_sleep(10);
        CoopThread::drainJs();
    }
    if (rootThread.joinable()) {
        rootThread.join();
    }
    mbsx_js_set_coop(0);
}

void coopRequestStop() { g_stop = true; }

void CoopThread::start(std::function<void()> fn)
{
    auto state = std::make_shared<State>();
    state->fn = std::move(fn);
    state->id = State::next_id++;
    emscripten_fiber_init(&state->fiber, &CoopThread::entry, state.get(), state->c_stack.p, C_STACK,
                          state->a_stack.p, A_STACK);
    State::live.push_back(state.get());
    m_state = std::move(state);
}

CoopThread::CoopThread(CoopThread &&o) noexcept : m_state(std::move(o.m_state)) {}

CoopThread &CoopThread::operator=(CoopThread &&o) noexcept
{
    if (this != &o) {
        if (joinable()) {
            std::terminate();
        }
        m_state = std::move(o.m_state);
    }
    return *this;
}

CoopThread::~CoopThread()
{
    if (joinable()) {
        std::terminate();
    }
}

bool CoopThread::joinable() const noexcept { return m_state && !m_state->joined; }

void CoopThread::join()
{
    if (!joinable()) {
        throw std::system_error(std::make_error_code(std::errc::invalid_argument), "join");
    }
    State *target = m_state.get();
    if (!target->done) {
        State *me = State::current;
        if (!me) {
            while (!target->done) {
                if (!pumpOne()) {
                    emscripten_sleep(10);
                    drainJs();
                }
            }
        } else {
            if (me == target) {
                std::terminate();
            }
            // One swap only parks until the scheduler resumes this fiber, which
            // can happen before the target has finished. Keep waiting.  No
            // wake time: the scheduler wakes a parked fiber whose time has
            // come, and one that is always due is picked ahead of the target
            // every round, so the target never runs.  The target wakes it.
            while (!target->done) {
                me->runnable = false;
                me->ready_at = std::chrono::steady_clock::time_point::max();
                target->waiter = me;
                emscripten_fiber_swap(&me->fiber, &g_main);
                State::current = me;
            }
        }
    }
    target->joined = true;
}

CoopThread::id CoopThread::get_id() const noexcept { return m_state ? id(m_state->id) : id(0); }

CoopThread::id CoopThread::this_id() { return State::current ? id(State::current->id) : id(1); }

} // namespace bsx

#endif
